// The shielded-vault service (hidden by default: every vault is a commitment). Owners keep their
// vault's state; the service collects their approvals of an action, proves it, publishes it with the
// next state sealed for them, and for a signature request has NEAR sign and the chain broadcast.
//
//   propose({ state, action, recipients, foreign? }) -> { id, digest }     recipients: box keys of
//                                                                          owners and guardians
//   approve(id, { signer, signature })              -> { approvals, threshold, status }
//   (at the threshold, the action executes by itself)
//   get(id)                                          -> the proposal (action, digest, approvals...)
//
// Adapters: starknet { chainId(), provingBlock(), blockTimestamp(block), publish(calldata, proof)
// -> { transactionHash, blockNumber }, create(commitment, blob) }, prover { prove({ block,
// virtualTx }) -> { proof, proofFacts, messages } }, relayer (core.mjs, optional: signatures).
import { recoverMessageAddress, recoverTypedDataAddress } from "viem";
import * as sh from "../shielded.mjs";
import { approvalTypedData } from "../clear_signing.mjs";
import { sealState } from "../state_box.mjs";
import * as v from "../vault.mjs";
import { evmTxHash } from "./core.mjs";
import { virtualBounds } from "./gas.mjs";

const hex = (x) => `0x${BigInt(x).toString(16)}`;
const SIGNERS = { owners: "owners", guardians: "guardians" };

/** Who approves `action` on `state`, and how many of them. */
export function approversOf(state, action) {
  const name = Object.keys(action)[0];
  if (name === "ProposeRecovery") return { who: SIGNERS.guardians, list: state.config.guardians ?? [], threshold: Number(state.config.guardianThreshold ?? 0) };
  if (name === "ApplyConfig" || name === "ApplyRecovery") return { who: "anyone", list: [], threshold: 0 };
  return { who: SIGNERS.owners, list: state.config.owners, threshold: Number(state.config.threshold) };
}

/** JSON with bigints and bytes, for the proposals file. */
export const encodeStore = (value) =>
  JSON.stringify(value, (_, x) => (typeof x === "bigint" ? { $big: x.toString(16) } : x instanceof Uint8Array ? { $bytes: Buffer.from(x).toString("hex") } : x?.type === "Buffer" && Array.isArray(x.data) ? { $bytes: Buffer.from(x.data).toString("hex") } : x));
export const decodeStore = (text) =>
  JSON.parse(text, (_, x) => (x && typeof x === "object" && "$big" in x ? BigInt(`0x${x.$big}`) : x && typeof x === "object" && "$bytes" in x ? Uint8Array.from(Buffer.from(x.$bytes, "hex")) : x));

export class ShieldedService {
  /** `store`: { load() -> text | null, save(text) } keeps the proposals across restarts (they hold
   *  vault states: keep it private, mode 0600). */
  /** `background`: approvals return at once, the proof runs in a queue (one at a time);
   *  `onPublished(proposal, nextState)`, `onFailed(proposal)`: hooks of the API layer. */
  constructor({ starknet, prover, relayer, contract, log = () => {}, store, background = false, onPublished, onFailed }) {
    Object.assign(this, { starknet, prover, relayer, contract: BigInt(contract), log, store, background, onPublished, onFailed });
    this.queue = Promise.resolve();
    this.proposals = new Map();
    this.next = 1;
    const saved = store?.load();
    if (saved) {
      const { next, proposals } = decodeStore(saved);
      this.next = next;
      for (const p of proposals) {
        // Interrupted mid-way: run again on retry.
        if (p.status === "proving" || p.status === "queued") p.status = "failed";
        this.proposals.set(p.id, p);
        // Published signature requests still waiting for NEAR: the watcher picks them up again.
        if (p.status === "published" && sh.signatureOf(p.action) && this.relayer && p.foreign && !p.result) this.watch(p);
      }
      this.log(`${this.proposals.size} proposal(s) loaded`);
    }
  }

  persist() {
    this.store?.save(encodeStore({ next: this.next, proposals: [...this.proposals.values()] }));
  }

  watch(p) {
    const { walletSecret, domain, chain, hash } = sh.signatureOf(p.action);
    const path = v.walletPath({ vault: p.state.id, walletSecret, domain, chain });
    // A message (`foreign.digest`): the signature itself is the result, nothing is broadcast.
    const { key } = p.foreign?.digest ? this.relayer.expectSignature({ path, hash }) : this.relayer.expect({ path, domain, foreign: p.foreign });
    p.requestKey = key;
    if (p.blockNumber !== undefined) this.relayer.cursor = Math.min(this.relayer.cursor ?? p.blockNumber, p.blockNumber);
  }

  async create({ state, recipients }) {
    const blob = await sealState({ state, recipients });
    return this.starknet.create(sh.stateCommitment(state), blob);
  }

  /** `after`: a proposal chained after another (its `state` is the other's next state): the owners
   *  approve both at once, they run in order. `meta`: kept as is. `recipients`: box keys the next
   *  state is sealed for, unless the API layer gives them when it is sealed (`recipientsFor`). */
  async propose({ state, action, recipients, foreign, after, meta }) {
    if (!recipients?.length && !this.recipientsFor) throw new Error("recipients: the owners' and guardians' box keys (the next state is sealed for them)");
    const commitment = sh.stateCommitment(state);
    const digest = sh.approvalDigest({ chainId: await this.starknet.chainId(), contract: this.contract, commitment, actionHash: sh.actionHash(action) });
    const asked = sh.signatureOf(action);
    // The signature request must be what the owners see.
    if (asked?.domain === 0n && foreign?.evmTx && evmTxHash(foreign.evmTx) !== asked.hash) throw new Error("evmTx does not match the payload");
    if (foreign?.digest && (asked?.domain !== 0n || BigInt(foreign.digest) !== asked.hash)) throw new Error("digest does not match the payload");
    const id = String(this.next++);
    const { who, list, threshold } = approversOf(state, action);
    if (after !== undefined) {
      const prev = this.proposals.get(String(after));
      if (!prev || ["failed", "stale", "cancelled"].includes(prev.status)) throw new Error("cannot chain after that proposal");
    }
    const createdAt = new Date().toISOString();
    this.proposals.set(id, { id, state, action, recipients, foreign, commitment, digest, approvals: [], who, approvers: list, threshold, status: "pending", createdAt, ...(after !== undefined ? { after: String(after) } : {}), ...(meta ? { meta } : {}) });
    this.persist();
    this.log(`proposal ${id}: ${Object.keys(action)[0]}, ${threshold} approval(s) needed`);
    if (threshold === 0) await this.ready(id);
    return { id, digest: hex(digest), threshold };
  }

  get(id) {
    const p = this.proposals.get(String(id));
    if (!p) throw new Error("unknown proposal");
    const { state, recipients, result, ...visible } = p;
    void state;
    void recipients;
    return { ...visible, ...(result?.broadcast ? { broadcast: result.broadcast } : {}) };
  }

  /** Proposals of the vault whose current state commits to `commitment` (or all). */
  list(commitment) {
    return [...this.proposals.values()].filter((p) => commitment === undefined || p.commitment === BigInt(commitment)).map((p) => this.get(p.id));
  }

  /** Ethereum owners' approvals are checked here (the proof checks every kind again). */
  async approve(id, { signer, signature }) {
    const p = this.proposals.get(String(id));
    if (!p) throw new Error("unknown proposal");
    if (p.status !== "pending") throw new Error(`proposal ${p.status}`);
    const s = v.owner(signer.kind, signer.id);
    if (!p.approvers.some((o) => BigInt(o.kind) === s.kind && BigInt(o.id) === s.id)) throw new Error(`not one of the ${p.who}`);
    if (p.approvals.some((a) => a.signer.kind === s.kind && a.signer.id === s.id)) throw new Error("already approved");
    if (s.kind === BigInt(v.OWNER_ETHEREUM)) {
      // Of the digest (personal_sign), or, followed by 1, of the action itself (typed data).
      const [rl, rh, sl, sh_, y, typed] = signature.map(BigInt);
      const word = (x) => x.toString(16).padStart(64, "0");
      const compact = `0x${word((rh << 128n) | rl)}${word((sh_ << 128n) | sl)}${(27 + Number(y)).toString(16)}`;
      const who = typed === 1n ? await recoverTypedDataAddress({ ...approvalTypedData(p.action, p.digest), signature: compact }) : await recoverMessageAddress({ message: { raw: `0x${word(p.digest)}` }, signature: compact });
      if (BigInt(who) !== s.id) throw new Error("signature from another key");
    }
    p.approvals.push({ signer: s, signature: signature.map(BigInt), at: new Date().toISOString() });
    this.persist();
    if (p.approvals.length >= p.threshold) await this.ready(p.id);
    return { approvals: p.approvals.length, threshold: p.threshold, status: p.status };
  }

  /** Approved: runs now, or after its predecessor (chained), in the background if configured. */
  async ready(id) {
    const p = this.proposals.get(String(id));
    const prev = p.after && this.proposals.get(p.after);
    if (prev && prev.status !== "published") {
      p.status = "approved";
      this.persist();
      return;
    }
    p.stages = { approved: new Date().toISOString() };
    if (!this.background) return this.execute(p.id);
    p.status = "queued";
    this.persist();
    this.queue = this.queue.then(() => this.execute(p.id)).catch(() => {});
  }

  /** Off the table: by an owner (cancelled) or because the vault moved on (stale). */
  drop(id, status, extra = {}) {
    const p = this.proposals.get(String(id));
    if (!p) throw new Error("unknown proposal");
    if (!["pending", "approved", "failed"].includes(p.status)) throw new Error(`proposal ${p.status}`);
    Object.assign(p, { status, ...extra });
    this.persist();
    for (const next of this.proposals.values()) if (next.after === p.id && ["pending", "approved"].includes(next.status)) this.drop(next.id, status, { reason: "its predecessor was dropped" });
  }

  /** A proposal whose proof or publication failed (prover restart, RPC, gas): run it again. */
  async retry(id) {
    const p = this.proposals.get(String(id));
    if (!p) throw new Error("unknown proposal");
    if (p.status !== "failed") throw new Error(`proposal ${p.status}`);
    if (p.approvals.length < p.threshold) throw new Error("not approved yet");
    delete p.error;
    await this.ready(p.id);
    return this.get(p.id);
  }

  async execute(id) {
    const p = this.proposals.get(String(id));
    if (!["pending", "approved", "queued", "failed"].includes(p.status)) return p;
    // The API layer may find it outdated (a nonce taken meanwhile): replaced, not proved.
    const outdated = await this.beforeExecute?.(p).catch(() => null);
    if (outdated) {
      Object.assign(p, { status: "stale", reason: outdated });
      this.persist();
      await this.onStale?.(p);
      return p;
    }
    // Published earlier, the answer lost (a crash, a node that stopped answering): the chain says so.
    if (await this.landed(p)) return this.settled(p, { transactionHash: null, blockNumber: p.provedOn });
    p.status = "proving";
    const stage = (name) => { (p.stages ??= {})[name] = new Date().toISOString(); };
    stage("proving");
    let published;
    try {
      const block = await this.starknet.provingBlock();
      this.log(`proposal ${id}: proving against block ${block}`);
      const now = BigInt(await this.starknet.blockTimestamp(block));
      const next = sh.nextState(p.state, p.action, { now });
      const blob = await sealState({ state: next, recipients: this.recipientsFor?.(p, next) ?? p.recipients });
      const request = { state: p.state, action: p.action, approvals: p.approvals, blobHash: sh.blobHash(blob) };
      const virtualTx = (l2) => ({
        type: "INVOKE", version: "0x3", sender_address: hex(this.contract), calldata: sh.authorizeActionsCalldata(this.contract, [request]).map(hex), signature: [], nonce: "0x0",
        resource_bounds: virtualBounds(l2),
        tip: "0x0", paymaster_data: [], account_deployment_data: [], nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
      });
      // The run's gas cap grows when the proved run needs more (prover.gas), none fixed.
      const proved = this.prover.gas ? await this.prover.gas.prove(`shielded:${Object.keys(p.action)[0]}`, (l2) => this.prover.prove({ block, virtualTx: virtualTx(l2) })) : await this.prover.prove({ block, virtualTx: virtualTx(1_000_000_000n) });
      const entries = sh.decodeBatchMessage(proved.messages[0].payload);
      if (entries[0].newCommitment !== sh.stateCommitment(next)) throw new Error("next state mismatch");
      stage("publishing");
      Object.assign(p, { expected: next, provedOn: block });
      this.persist();
      published = await this.starknet.publish(sh.publishBatchCalldata(entries, [blob]), proved);
    } catch (e) {
      if (!(await this.landed(p))) {
        p.status = "failed";
        p.error = String(e.message).slice(0, 2000);
        this.persist();
        this.log(`proposal ${id} failed: ${p.error}`);
        await this.onFailed?.(p);
        if (!this.background) throw e;
        return p;
      }
      published = { transactionHash: null, blockNumber: p.provedOn };
    }
    return this.settled(p, published);
  }

  /** The state it leads to is already on chain. */
  async landed(p) {
    if (!p.expected || !this.starknet.isState || p.status === "published") return false;
    return this.starknet.isState(sh.stateCommitment(p.expected)).catch(() => false);
  }

  /** On chain: the vault moves on, the signature (if any) is watched, what was chained runs. */
  async settled(p, { transactionHash, blockNumber }) {
    const next = p.expected;
    delete p.expected;
    delete p.error;
    Object.assign(p, { status: "published", transactionHash, blockNumber, next: sh.stateCommitment(next), publishedAt: new Date().toISOString() });
    this.log(`proposal ${p.id} published ${transactionHash ?? "(found on chain)"}`);
    if (sh.signatureOf(p.action) && this.relayer) this.watch(p);
    this.persist();
    await this.onPublished?.(p, next);
    // Chained proposals approved meanwhile run now.
    for (const n of this.proposals.values()) if (n.after === p.id && n.status === "approved") await this.ready(n.id);
    return p;
  }

  /** The signed transaction of an executed signature proposal (once the NEAR arm signed). */
  result(id) {
    const p = this.proposals.get(String(id));
    if (p?.result) return p.result;
    return p?.requestKey ? this.relayer.done.get(p.requestKey) ?? { status: "signing" } : { status: p?.status ?? "unknown" };
  }

  /** Keeps the signed transactions with their proposals (called after each relayer poll). */
  collect() {
    let changed = false;
    for (const p of this.proposals.values()) {
      const done = p.requestKey && !p.result && this.relayer?.done.get(p.requestKey);
      if (done) {
        p.result = done;
        (p.stages ??= {}).signed = new Date().toISOString();
        changed = true;
      }
    }
    if (changed) this.persist();
  }

  /** Proposals of one vault (its id), whatever its state since. */
  listVault(vaultId) {
    return [...this.proposals.values()].filter((p) => BigInt(p.state.id) === BigInt(vaultId)).map((p) => this.get(p.id));
  }
}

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
import { recoverMessageAddress } from "viem";
import * as sh from "../shielded.mjs";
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
  if (name === "ApplyPending") return { who: "anyone", list: [], threshold: 0 };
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
  constructor({ starknet, prover, relayer, contract, log = () => {}, salt = v.randomSecret, store, background = false, onPublished, onFailed }) {
    Object.assign(this, { starknet, prover, relayer, contract: BigInt(contract), log, salt, store, background, onPublished, onFailed });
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
        if (p.status === "published" && p.action.SignForeign && this.relayer && p.foreign && !p.result) this.watch(p);
      }
      this.log(`${this.proposals.size} proposal(s) loaded`);
    }
  }

  persist() {
    this.store?.save(encodeStore({ next: this.next, proposals: [...this.proposals.values()] }));
  }

  watch(p) {
    const { walletSecret, domain, chain } = p.action.SignForeign;
    const path = v.walletPath({ vault: sh.vaultId(p.state.idSeed), walletSecret, domain, chain });
    const { key } = this.relayer.expect({ path, domain, foreign: p.foreign });
    p.requestKey = key;
    if (p.blockNumber !== undefined) this.relayer.cursor = Math.min(this.relayer.cursor ?? p.blockNumber, p.blockNumber);
  }

  async create({ state, recipients }) {
    const blob = await sealState({ state, recipients });
    return this.starknet.create(sh.stateCommitment(state), blob);
  }

  /** `newSalt` and `after`: a proposal chained after another (its `state` is the other's next state,
   *  sealed with `newSalt`): the owners approve both at once, they run in order. `meta`: kept as is. */
  async propose({ state, action, recipients, foreign, newSalt, after, meta }) {
    if (!recipients?.length) throw new Error("recipients: the owners' and guardians' box keys (the next state is sealed for them)");
    const commitment = sh.stateCommitment(state);
    const digest = sh.approvalDigest({ chainId: await this.starknet.chainId(), contract: this.contract, commitment, actionHash: sh.actionHash(action) });
    if (action.SignForeign) {
      // The signature request must be what the owners see.
      const { domain, payload } = action.SignForeign;
      const hash = v.requestPayloadHash(domain, payload);
      if (BigInt(domain) === 0n && foreign?.evmTx && evmTxHash(foreign.evmTx) !== hash) throw new Error("evmTx does not match the payload");
    }
    const id = String(this.next++);
    const { who, list, threshold } = approversOf(state, action);
    if (after !== undefined) {
      const prev = this.proposals.get(String(after));
      if (!prev || ["failed", "stale", "cancelled"].includes(prev.status)) throw new Error("cannot chain after that proposal");
      if (newSalt === undefined) throw new Error("a chained proposal fixes its predecessor's newSalt");
    }
    const createdAt = new Date().toISOString();
    this.proposals.set(id, { id, state, action, recipients, foreign, commitment, digest, approvals: [], who, approvers: list, threshold, status: "pending", createdAt, ...(newSalt !== undefined ? { newSalt: BigInt(newSalt) } : {}), ...(after !== undefined ? { after: String(after) } : {}), ...(meta ? { meta } : {}) });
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
      const [rl, rh, sl, sh_, y] = signature.map(BigInt);
      const sig = { r: hex((rh << 128n) | rl), s: hex((sh_ << 128n) | sl), yParity: Number(y) };
      const message = { raw: `0x${p.digest.toString(16).padStart(64, "0")}` };
      const who = await recoverMessageAddress({ message, signature: `0x${sig.r.slice(2).padStart(64, "0")}${sig.s.slice(2).padStart(64, "0")}${(27 + sig.yParity).toString(16)}` });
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
    p.status = "proving";
    const stage = (name) => { (p.stages ??= {})[name] = new Date().toISOString(); };
    stage("proving");
    try {
      const block = await this.starknet.provingBlock();
      this.log(`proposal ${id}: proving against block ${block}`);
      const now = BigInt(await this.starknet.blockTimestamp(block));
      const newSalt = p.newSalt ?? this.salt();
      const next = sh.nextState(p.state, p.action, { newSalt, now });
      const blob = await sealState({ state: next, recipients: p.recipients });
      const request = { state: p.state, action: p.action, approvals: p.approvals, newSalt, blobHash: sh.blobHash(blob) };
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
      const published = await this.starknet.publish(sh.publishBatchCalldata(entries, [blob]), proved);
      Object.assign(p, { status: "published", transactionHash: published.transactionHash, blockNumber: published.blockNumber, next: sh.stateCommitment(next) });
      this.log(`proposal ${id} published ${published.transactionHash}`);
      if (p.action.SignForeign && this.relayer) this.watch(p);
      p.publishedAt = new Date().toISOString();
      this.persist();
      await this.onPublished?.(p, next);
      // Chained proposals approved meanwhile run now.
      for (const n of this.proposals.values()) if (n.after === p.id && n.status === "approved") await this.ready(n.id);
      return p;
    } catch (e) {
      p.status = "failed";
      p.error = String(e.message).slice(0, 2000);
      this.persist();
      this.log(`proposal ${id} failed: ${p.error}`);
      await this.onFailed?.(p);
      if (!this.background) throw e;
      return p;
    }
  }

  /** The signed transaction of an executed SignForeign proposal (once the NEAR arm signed). */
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
    return [...this.proposals.values()].filter((p) => sh.vaultId(p.state.idSeed) === BigInt(vaultId)).map((p) => this.get(p.id));
  }
}

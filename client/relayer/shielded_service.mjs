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

const hex = (x) => `0x${BigInt(x).toString(16)}`;
const SIGNERS = { owners: "owners", guardians: "guardians" };

/** Who approves `action` on `state`, and how many of them. */
export function approversOf(state, action) {
  const name = Object.keys(action)[0];
  if (name === "ProposeRecovery") return { who: SIGNERS.guardians, list: state.config.guardians ?? [], threshold: Number(state.config.guardianThreshold ?? 0) };
  if (name === "ApplyPending") return { who: "anyone", list: [], threshold: 0 };
  return { who: SIGNERS.owners, list: state.config.owners, threshold: Number(state.config.threshold) };
}

export class ShieldedService {
  constructor({ starknet, prover, relayer, contract, log = () => {}, salt = v.randomSecret }) {
    Object.assign(this, { starknet, prover, relayer, contract: BigInt(contract), log, salt });
    this.proposals = new Map();
    this.next = 1;
  }

  async create({ state, recipients }) {
    const blob = await sealState({ state, recipients });
    return this.starknet.create(sh.stateCommitment(state), blob);
  }

  async propose({ state, action, recipients, foreign }) {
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
    this.proposals.set(id, { id, state, action, recipients, foreign, commitment, digest, approvals: [], who, approvers: list, threshold, status: "pending" });
    this.log(`proposal ${id}: ${Object.keys(action)[0]}, ${threshold} approval(s) needed`);
    if (threshold === 0) await this.execute(id);
    return { id, digest: hex(digest), threshold };
  }

  get(id) {
    const p = this.proposals.get(String(id));
    if (!p) throw new Error("unknown proposal");
    const { state, recipients, ...visible } = p;
    void state;
    void recipients;
    return visible;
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
    p.approvals.push({ signer: s, signature: signature.map(BigInt) });
    if (p.approvals.length >= p.threshold) await this.execute(p.id);
    return { approvals: p.approvals.length, threshold: p.threshold, status: p.status };
  }

  async execute(id) {
    const p = this.proposals.get(String(id));
    p.status = "proving";
    try {
      const block = await this.starknet.provingBlock();
      const now = BigInt(await this.starknet.blockTimestamp(block));
      const newSalt = this.salt();
      const next = sh.nextState(p.state, p.action, { newSalt, now });
      const blob = await sealState({ state: next, recipients: p.recipients });
      const request = { state: p.state, action: p.action, approvals: p.approvals, newSalt, blobHash: sh.blobHash(blob) };
      const virtualTx = {
        type: "INVOKE", version: "0x3", sender_address: hex(this.contract), calldata: sh.authorizeActionsCalldata(this.contract, [request]).map(hex), signature: [], nonce: "0x0",
        resource_bounds: { l1_gas: { max_amount: "0x0", max_price_per_unit: "0x0" }, l2_gas: { max_amount: "0x3b9aca00", max_price_per_unit: "0x0" }, l1_data_gas: { max_amount: "0x0", max_price_per_unit: "0x0" } },
        tip: "0x0", paymaster_data: [], account_deployment_data: [], nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
      };
      const proved = await this.prover.prove({ block, virtualTx });
      const entries = sh.decodeBatchMessage(proved.messages[0].payload);
      if (entries[0].newCommitment !== sh.stateCommitment(next)) throw new Error("next state mismatch");
      const published = await this.starknet.publish(sh.publishBatchCalldata(entries, [blob]), proved);
      Object.assign(p, { status: "published", transactionHash: published.transactionHash, next: sh.stateCommitment(next) });
      this.log(`proposal ${id} published ${published.transactionHash}`);
      if (p.action.SignForeign && this.relayer) {
        const { walletSecret, domain, chain } = p.action.SignForeign;
        const path = v.walletPath({ vault: sh.vaultId(p.state.idSeed), walletSecret, domain, chain });
        const { key } = this.relayer.expect({ path, domain, foreign: p.foreign });
        p.requestKey = key;
        this.relayer.cursor = Math.min(this.relayer.cursor ?? published.blockNumber, published.blockNumber);
      }
      return p;
    } catch (e) {
      p.status = "failed";
      p.error = String(e.message).slice(0, 300);
      this.log(`proposal ${id} failed: ${p.error}`);
      throw e;
    }
  }

  /** The signed transaction of an executed SignForeign proposal (once the NEAR arm signed). */
  result(id) {
    const p = this.proposals.get(String(id));
    return p?.requestKey ? this.relayer.done.get(p.requestKey) ?? { status: "signing" } : { status: p?.status ?? "unknown" };
  }
}

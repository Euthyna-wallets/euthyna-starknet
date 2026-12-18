// Euthyna bundler: batches role requests (agents, employees) of every vault into one proof and one
// publication on the shared gate, like an ERC-4337 bundler batches user operations.
//
//   submit(request)  -> Promise<entry>   (resolved once the batch holding it is published)
//   flush()          -> closes the current batch now
//
// A batch closes after `windowMs` or at `maxBatch` requests. Before proving, each request is checked
// against its role (pre-check below, same rules as the gate); if proving still fails, the batch is
// split in two and each half retried, so one bad request never blocks the others.
// Adapters: prover.prove({ block, virtualTx }) -> { proof, proofFacts, messages },
//           starknet.publish(calldata, { proof, proofFacts }) -> { transactionHash, receipt },
//           starknet.isKnownRoot(root) -> bool (the shared gate's current or recent roots),
//           starknet.provingBlock() -> block number to prove against,
//           starknet.blockTimestamp(block) -> its timestamp (budget windows roll at it).
import { num } from "starknet";
import * as g from "../gate.mjs";

const ERC20_TRANSFER = "a9059cbb";

/** Off-chain mirror of the gate's per-request checks. `rootKnown`: whether the gate knows the root
 *  the request's leaf opens to (a role revoked, updated or never inserted opens to none). */
export function precheck(request, rootKnown, now) {
  const { tx, policy, opening } = request;
  const inner = g.roleInner({ ...opening, policyCommitment: g.policyCommitment(policy) });
  const root = g.merkleRoot(g.roleLeaf(opening.vault, inner), opening.index, opening.siblings);
  if (root !== BigInt(request.root) || !rootKnown) return "unknown role";
  if (BigInt(now) > BigInt(policy.expiresAt)) return "role expired";
  if (!policy.chainIds.map(Number).includes(Number(tx.chainId))) return "chain not allowed";
  if (BigInt(tx.value) > BigInt(policy.maxValue)) return "value over limit";
  if (BigInt(tx.gas) * BigInt(tx.maxFeePerGas) > BigInt(policy.maxGasCost)) return "gas over limit";
  const to = BigInt(tx.to);
  if (request.permission) {
    // The permission it opens: in the role's tree, for this chain, target and function (the
    // conditions are evaluated by the proof).
    const { permission, index, siblings } = request.permission;
    let node = g.permissionLeaf(permission);
    let position = BigInt(index);
    for (const sibling of siblings) {
      node = position % 2n === 0n ? g.hashPair(node, sibling) : g.hashPair(sibling, node);
      position /= 2n;
    }
    if (siblings.length !== Number(policy.permissionsDepth ?? 0) || node !== BigInt(policy.permissionsRoot ?? 0)) return "permission not in the role";
    if (Number(permission.chainId) !== Number(tx.chainId) || BigInt(permission.target) !== to) return "function not allowed";
    if (BigInt(tx.value) > BigInt(permission.maxValue ?? 0)) return "value over limit";
    if (!permission.anyFunction && !String(tx.data ?? "0x").replace(/^0x/, "").startsWith(Number(permission.selector).toString(16).padStart(8, "0"))) return "function not allowed";
    return null;
  }
  if (policy.allowedTargets.some((t) => BigInt(t) === to)) return null;
  const limit = policy.erc20Limits.find((l) => BigInt(l.token) === to);
  if (!limit) return "target not allowed";
  const data = String(tx.data ?? "0x").replace(/^0x/, "");
  if (BigInt(tx.value) !== 0n || data.length !== 136 || !data.startsWith(ERC20_TRANSFER)) return "call not allowed";
  const recipient = BigInt(`0x${data.slice(8, 72)}`);
  const amount = BigInt(`0x${data.slice(72)}`);
  if (!policy.erc20Recipients.some((r) => BigInt(r) === recipient)) return "recipient not allowed";
  if (amount > BigInt(limit.maxAmount)) return "amount over limit";
  return null;
}

export class Bundler {
  constructor({ prover, starknet, gate, maxBatch = 20, windowMs = 5000, now = () => Math.floor(Date.now() / 1000), log = () => {} }) {
    Object.assign(this, { prover, starknet, gate: BigInt(gate), maxBatch, windowMs, now, log });
    this.queue = [];
    this.timer = null;
    this.stats = [];
  }

  async submit(request) {
    const refused = precheck(request, await this.starknet.isKnownRoot(request.root), this.now());
    if (refused) throw new Error(`refused: ${refused}`);
    return new Promise((resolve, reject) => {
      this.queue.push({ request, resolve, reject });
      if (this.queue.length >= this.maxBatch) this.flush();
      else if (!this.timer) this.timer = setTimeout(() => this.flush(), this.windowMs);
    });
  }

  flush() {
    clearTimeout(this.timer);
    this.timer = null;
    const batch = this.queue.splice(0, this.maxBatch);
    if (!batch.length) return Promise.resolve();
    const run = this.run(batch);
    if (this.queue.length) this.flush();
    return run;
  }

  async run(items) {
    try {
      const block = await this.starknet.provingBlock();
      // The gate rolls budget windows at this block's timestamp: roles need it to rebuild their note.
      const provedAt = await this.starknet.blockTimestamp(block);
      const virtualTx = {
        type: "INVOKE", version: "0x3", sender_address: num.toHex(this.gate),
        calldata: g.authorizeBatchExecuteCalldata(this.gate, items.map((i) => i.request)).map((x) => num.toHex(x)),
        signature: [], nonce: "0x0",
        resource_bounds: { l1_gas: { max_amount: "0x0", max_price_per_unit: "0x0" }, l2_gas: { max_amount: "0x3b9aca00", max_price_per_unit: "0x0" }, l1_data_gas: { max_amount: "0x0", max_price_per_unit: "0x0" } },
        tip: "0x0", paymaster_data: [], account_deployment_data: [], nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
      };
      const t0 = Date.now();
      let proved;
      try {
        proved = await this.prover.prove({ block, virtualTx });
      } catch (e) {
        e.fromProver = true;
        throw e;
      }
      const { proof, proofFacts, messages } = proved;
      const provingMs = Date.now() - t0;
      const entries = g.decodeBatchMessage(messages[0].payload);
      const published = await this.starknet.publish(g.publishBatchCalldata(entries), { proof, proofFacts });
      this.stats.push({ size: items.length, provingMs, transactionHash: published.transactionHash, receipt: published.receipt });
      this.log(`batch of ${items.length} published ${published.transactionHash} (proof ${(provingMs / 1000).toFixed(0)} s)`);
      items.forEach((item, k) => item.resolve({ ...entries[k], provedAt, transactionHash: published.transactionHash }));
    } catch (e) {
      // Only a proving failure points at a bad request; a publication failure (expired proof,
      // fees...) fails the whole batch, which the roles may resubmit.
      if (items.length === 1 || !e.fromProver) {
        items.forEach((item) => item.reject(e));
        return;
      }
      if (items.length === 1) {
        items[0].reject(e);
        return;
      }
      this.log(`batch of ${items.length} failed (${String(e.message).slice(0, 120)}), splitting`);
      const half = Math.ceil(items.length / 2);
      await this.run(items.slice(0, half));
      await this.run(items.slice(half));
    }
  }
}

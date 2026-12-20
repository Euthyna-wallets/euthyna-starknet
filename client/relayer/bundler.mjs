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
//           starknet.currentRoot() -> the gate's root (dummies of an idle batch open it),
//           starknet.provingBlock() -> block number to prove against,
//           starknet.blockTimestamp(block) -> its timestamp (budget windows roll at it).
import { num } from "starknet";
import * as g from "../gate.mjs";
import { virtualBounds } from "./gas.mjs";

const ERC20_TRANSFER = "a9059cbb";

function inTree({ permission, index, siblings }, policy) {
  let node = g.permissionLeaf(permission);
  let position = BigInt(index);
  for (const sibling of siblings) {
    node = position % 2n === 0n ? g.hashPair(node, sibling) : g.hashPair(sibling, node);
    position /= 2n;
  }
  return siblings.length === Number(policy.permissionsDepth ?? 0) && node === BigInt(policy.permissionsRoot ?? 0);
}

/** Off-chain mirror of the gate's per-request checks. `rootKnown`: whether the gate knows the root
 *  the request's leaf opens to (a role revoked, updated or never inserted opens to none). */
export function precheck(request, rootKnown, now) {
  const { tx, policy, opening } = request;
  const inner = g.roleInner({ ...opening, policyCommitment: g.policyCommitment(policy) });
  const root = g.merkleRoot(g.roleLeaf(opening.vault, inner), opening.index, opening.siblings);
  if (root !== BigInt(request.root) || !rootKnown) return "unknown role";
  if (BigInt(now) > BigInt(policy.expiresAt)) return "role expired";
  if (request.payload && !request.payload.evm) {
    // Typed data, messages, Solana, Bitcoin: each needs permissions of the role's tree (the proof
    // checks them; here only that they are in the tree).
    const ws = request.permissions ?? [];
    if (!ws.length) return "permission required";
    for (const w of ws) if (!inTree(w, policy)) return "permission not in the role";
    return null;
  }
  if (!policy.chainIds.map(Number).includes(Number(tx.chainId))) return "chain not allowed";
  if (BigInt(tx.value) > BigInt(policy.maxValue)) return "value over limit";
  if (BigInt(tx.gas) * BigInt(tx.maxFeePerGas) > BigInt(policy.maxGasCost)) return "gas over limit";
  const to = BigInt(tx.to);
  if (request.permission) {
    // The permission it opens: in the role's tree, for this chain, target and function (the
    // conditions are evaluated by the proof).
    const { permission } = request.permission;
    if (!inTree(request.permission, policy)) return "permission not in the role";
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

const randomFelt = () => BigInt(`0x${Buffer.from(crypto.getRandomValues(new Uint8Array(31))).toString("hex")}`);
const randomInt = (n) => crypto.getRandomValues(new Uint32Array(1))[0] % n;

/** Positions of `dummies` dummies among `total` entries, uniformly at random (true: dummy). */
export function randomLayout(total, dummies, rand = randomInt) {
  const layout = Array(total).fill(false);
  const free = [...Array(total).keys()];
  for (let k = 0; k < dummies; k++) layout[free.splice(rand(free.length), 1)[0]] = true;
  return layout;
}

export class Bundler {
  /**
   * Privacy (phase 3), off by default so tests and small setups keep their behaviour:
   * - `batchSize`: every published batch has exactly this many entries, padded with dummies that
   *   are placed at random (`randomLayout`) and look like payments (`dummyEntry`);
   * - `intervalMs`: batches close only on a fixed clock (`start()`), never when a request arrives,
   *   so publication times say nothing about when requests came; `publishIdle`: publish an
   *   all-dummy batch when nothing came;
   * - `dummyChains`: chains the dummies pretend to pay on (default: the batch's chains);
   * - `onDummies(entries)`: the dummies published (the relayer signs them on NEAR like the others).
   */
  constructor({ prover, starknet, gate, maxBatch = 20, windowMs = 5000, now = () => Math.floor(Date.now() / 1000), log = () => {}, batchSize = 0, intervalMs = 0, publishIdle = false, dummyChains = [], onDummies = () => {}, random = { felt: randomFelt, int: randomInt } }) {
    Object.assign(this, { prover, starknet, gate: BigInt(gate), maxBatch: batchSize || maxBatch, windowMs, now, log, batchSize, intervalMs, publishIdle, dummyChains, onDummies, random });
    this.queue = [];
    this.timer = null;
    this.clock = null;
    this.stats = [];
  }

  /** Fixed-clock mode: closes a batch every `intervalMs`. */
  start() {
    if (!this.intervalMs) throw new Error("start() needs intervalMs");
    this.clock = setInterval(() => this.tick(), this.intervalMs);
  }

  stop() {
    clearInterval(this.clock);
    this.clock = null;
  }

  tick() {
    if (this.queue.length) return this.flush();
    if (this.publishIdle && this.batchSize) return this.run([]);
    return Promise.resolve();
  }

  async submit(request) {
    const refused = precheck(request, await this.starknet.isKnownRoot(request.root), this.now());
    if (refused) throw new Error(`refused: ${refused}`);
    return new Promise((resolve, reject) => {
      this.queue.push({ request, resolve, reject });
      if (this.intervalMs) return; // the clock closes batches
      if (this.queue.length >= this.maxBatch) this.flush();
      else if (!this.timer) this.timer = setTimeout(() => this.flush(), this.windowMs);
    });
  }

  flush() {
    clearTimeout(this.timer);
    this.timer = null;
    const batch = this.queue.splice(0, this.maxBatch);
    if (!batch.length) return Promise.resolve();
    // Batches are proved one after another: a prover holds one proof in memory at a time.
    const run = (this.chain = (this.chain ?? Promise.resolve()).then(() => this.run(batch)));
    if (this.queue.length && !this.intervalMs) this.flush();
    return run;
  }

  async run(items) {
    try {
      const block = await this.starknet.provingBlock();
      // The gate rolls budget windows at this block's timestamp: roles need it to rebuild their note.
      const provedAt = await this.starknet.blockTimestamp(block);
      const padding = this.batchSize ? Math.max(this.batchSize - items.length, 0) : 0;
      if (!items.length && !padding) return;
      const roots = items.map((i) => BigInt(i.request.root));
      if (!roots.length) roots.push(BigInt(await this.starknet.currentRoot()));
      // Dummies pretend to sign on the curves and chains of the batch (or the configured ones).
      const targets = this.dummyChains.length
        ? this.dummyChains.map((c) => (typeof c === "object" ? c : { domain: 0n, chain: BigInt(c) }))
        : items.flatMap((i) => i.request.targets ?? [{ domain: 0n, chain: BigInt(i.request.tx.chainId) }]);
      const dummies = Array.from({ length: padding }, () => {
        const t = targets[this.random.int(targets.length)] ?? { domain: 0n, chain: 8453n };
        return { seed: this.random.felt(), root: roots[this.random.int(roots.length)], domain: BigInt(t.domain), chain: BigInt(t.chain) };
      });
      const layout = randomLayout(items.length + padding, padding, this.random.int);
      const virtualTx = (l2) => ({
        type: "INVOKE", version: "0x3", sender_address: num.toHex(this.gate),
        calldata: g.authorizeBatchExecuteCalldata(this.gate, items.map((i) => i.request), { dummies, layout }).map((x) => num.toHex(x)),
        signature: [], nonce: "0x0",
        resource_bounds: virtualBounds(l2),
        tip: "0x0", paymaster_data: [], account_deployment_data: [], nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
      });
      const t0 = Date.now();
      let proved;
      try {
        proved = this.prover.gas ? await this.prover.gas.prove(`gate:${items.length}`, (l2) => this.prover.prove({ block, virtualTx: virtualTx(l2) })) : await this.prover.prove({ block, virtualTx: virtualTx(1_000_000_000n) });
      } catch (e) {
        e.fromProver = true;
        throw e;
      }
      const { proof, proofFacts, messages } = proved;
      const provingMs = Date.now() - t0;
      const entries = g.decodeBatchMessage(messages[0].payload);
      const published = await this.starknet.publish(g.publishBatchCalldata(entries), { proof, proofFacts });
      this.stats.push({ size: items.length, provingMs, transactionHash: published.transactionHash, receipt: published.receipt });
      this.log(`batch of ${items.length} (+${padding} dummies) published ${published.transactionHash} (proof ${(provingMs / 1000).toFixed(0)} s)`);
      // `layout` places each request's entries (several for a Bitcoin transaction) as one block.
      const real = [];
      const padded = [];
      let at = 0;
      for (let k = 0, r = 0; k < layout.length; k++) {
        if (layout[k]) padded.push(entries[at++]);
        else {
          const n = items[r++].request.targets?.length ?? 1;
          real.push(entries.slice(at, at + n));
          at += n;
        }
      }
      items.forEach((item, k) => item.resolve({ ...real[k][0], entries: real[k], provedAt, transactionHash: published.transactionHash }));
      if (padded.length) this.onDummies(padded.map((e) => ({ ...e, transactionHash: published.transactionHash })));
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

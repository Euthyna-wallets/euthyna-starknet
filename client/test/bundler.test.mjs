// Bundler logic with a mocked prover and Starknet: batching window, size cap, pre-check, and
// splitting a failing batch so one bad request never blocks the others.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Bundler, precheck, randomLayout } from "../relayer/bundler.mjs";
import * as g from "../gate.mjs";

const GATE = 0x6a7en;
const USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";
const SUPPLIER = "0x2222222222222222222222222222222222222222";
const policy = {
  expiresAt: 2_000_000_000, chains: [{ id: 8453, native: 0 }], prices: [{ pair: null, reference: 3000n * 10n ** 18n }], maxValue: 0, maxGasCost: 10n ** 16n, allowedTargets: [],
  erc20Limits: [{ token: USDC, maxAmount: 10_000_000n, countsInBudget: true, decimals: 6 }],
  erc20Recipients: [SUPPLIER], budget: { period: 86400, limit: 15_000_000n }, conditions: [], salt: 7n,
};
const transferData = (to, amount) => `0xa9059cbb${BigInt(to).toString(16).padStart(64, "0")}${amount.toString(16).padStart(64, "0")}`;
const tx = (nonce, to = SUPPLIER, amount = 5_000_000n) => ({ chainId: 8453, nonce, to: USDC, value: 0n, data: transferData(to, amount), gas: 60000n, maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 1_000_000n });
const VAULT = 0xa11cen;
const role = g.newRole({ gate: GATE, vault: VAULT, roleKey: "0x1234", policy, walletSecret: 0x5ecn, roleSecret: 0x7n });
const tree = new g.RoleTree();
tree.set(0, role.leaf);
const ROOT = tree.root;
const request = (salt, t) => g.roleRequest({ chainId: 0x534e5f5345504f4c4941n, gate: GATE, role, index: 0, tree, tx: t, note: { windowStart: 0n, spent: 0n, salt }, newSalt: salt + 100n });

function mocks({ failNonce } = {}) {
  const proofs = [];
  const publishes = [];
  const prover = {
    async prove({ virtualTx }) {
      const felts = virtualTx.calldata.map(BigInt);
      // Requests are in the calldata; the mock "gate" fails on a poisoned nonce, as the real one would.
      const n = Number(felts[4]);
      proofs.push(n);
      const nonces = [];
      // nonce is the 3rd felt of each request (roleId, chainId, nonce, ...): find by scanning.
      for (let i = 5; i < felts.length - 1; i++) if (felts[i] === 8453n && felts[i + 5] === BigInt(USDC)) nonces.push(Number(felts[i + 1]));
      if (failNonce !== undefined && nonces.includes(failNonce)) throw new Error("prover: RECIPIENT_NOT_ALLOWED");
      const payload = [0x1n, g.BATCH_TAG, BigInt(n), ...nonces.flatMap((nonce) => [ROOT, BigInt(nonce), 0n, 8453n, BigInt(nonce), 0n, 0n, 0n, 0n])];
      return { proof: "p", proofFacts: [1n], messages: [{ payload }] };
    },
  };
  const starknet = {
    isKnownRoot: async (root) => BigInt(root) === ROOT,
    provingBlock: async () => 100,
    blockTimestamp: async () => 1_900_000_000,
    async publish(calldata) {
      publishes.push(calldata);
      return { transactionHash: `0x${publishes.length}`, receipt: {} };
    },
  };
  return { prover, starknet, proofs, publishes };
}

test("pre-check mirrors the gate rules", () => {
  assert.equal(precheck(request(1n, tx(1)), true, 1_900_000_000), null);
  assert.equal(precheck(request(1n, tx(1, "0x6666666666666666666666666666666666666666")), true, 1_900_000_000), "recipient not allowed");
  assert.equal(precheck(request(1n, tx(1, SUPPLIER, 11_000_000n)), true, 1_900_000_000), "amount over limit");
  assert.equal(precheck(request(1n, { ...tx(1), chainId: 1 }), true, 1_900_000_000), "chain not allowed");
  assert.equal(precheck(request(1n, tx(1)), true, 2_100_000_000), "role expired");
  // A root the gate does not know (role revoked or updated long ago), or a policy that is not the
  // leaf's: refused before proving.
  assert.equal(precheck(request(1n, tx(1)), false, 1_900_000_000), "unknown role");
  assert.equal(precheck({ ...request(1n, tx(1)), policy: { ...policy, salt: 8n } }, true, 1_900_000_000), "unknown role");
});

test("requests within the window share one proof and one publication", async () => {
  const m = mocks();
  const bundler = new Bundler({ ...m, gate: GATE, windowMs: 20, now: () => 1_900_000_000 });
  const results = await Promise.all([1, 2, 3, 4, 5].map((k) => bundler.submit(request(BigInt(k), tx(k)))));
  assert.deepEqual(m.proofs, [5]);
  assert.equal(m.publishes.length, 1);
  assert.equal(results[4].payloadHash, 5n);
  assert.ok(results.every((r) => r.transactionHash === "0x1"));
});

test("a full batch closes at maxBatch without waiting", async () => {
  const m = mocks();
  const bundler = new Bundler({ ...m, gate: GATE, windowMs: 60_000, maxBatch: 3, now: () => 1_900_000_000 });
  const results = await Promise.all([1, 2, 3].map((k) => bundler.submit(request(BigInt(k), tx(k)))));
  assert.equal(results.length, 3);
  assert.deepEqual(m.proofs, [3]);
});

test("pre-check refuses before queueing", async () => {
  const m = mocks();
  const bundler = new Bundler({ ...m, gate: GATE, windowMs: 20, now: () => 1_900_000_000 });
  await assert.rejects(bundler.submit(request(1n, tx(1, "0x6666666666666666666666666666666666666666"))), /recipient not allowed/);
  assert.equal(m.proofs.length, 0);
});

test("a failing batch is split: the bad request fails alone, the others are published", async () => {
  const m = mocks({ failNonce: 3 });
  const bundler = new Bundler({ ...m, gate: GATE, windowMs: 20, now: () => 1_900_000_000 });
  const results = await Promise.allSettled([1, 2, 3, 4].map((k) => bundler.submit(request(BigInt(k), tx(k)))));
  assert.deepEqual(results.map((r) => r.status), ["fulfilled", "fulfilled", "rejected", "fulfilled"]);
  // 4 -> [1,2] ok, [3,4] fails -> [3] fails, [4] ok
  assert.deepEqual(m.proofs, [4, 2, 2, 1, 1]);
  assert.equal(m.publishes.length, 2); // [1,2] and [4]
});

test("batch calldata layout: one call to authorize_batch with every request", () => {
  const calldata = g.authorizeBatchExecuteCalldata(GATE, [request(1n, tx(1)), request(2n, tx(2))]);
  assert.equal(calldata[0], 1n);
  assert.equal(calldata[1], GATE);
  assert.equal(calldata[2], g.AUTHORIZE_BATCH_SELECTOR);
  assert.equal(calldata[3], BigInt(calldata.length - 4));
  assert.equal(calldata[4], 2n);
  const entries = g.decodeBatchMessage([1n, g.BATCH_TAG, 1n, 9n, 7n, 0n, 8453n, 4n, 3n, 2n, 1n, 1n]);
  assert.deepEqual(entries[0], { root: 9n, path: 7n, domain: 0n, chain: 8453n, chainId: 8453n, payloadHash: (3n << 128n) | 4n, budgetNullifier: 2n, newBudgetNote: 1n, finalL1: true });
  assert.deepEqual(g.publishBatchCalldata(entries), [1n, 9n, 7n, 0n, 8453n, 4n, 3n, 2n, 1n, 1n]);
  assert.throws(() => g.decodeBatchMessage([1n, g.BATCH_TAG, 2n, 9n, 8n, 7n]), /malformed/);
});

test("a publication failure fails the batch without re-proving halves", async () => {
  const m = mocks();
  m.starknet.publish = async () => { throw new Error("publish reverted: PROOF_EXPIRED"); };
  const bundler = new Bundler({ ...m, gate: GATE, windowMs: 20, now: () => 1_900_000_000 });
  const results = await Promise.allSettled([1, 2, 3].map((k) => bundler.submit(request(BigInt(k), tx(k)))));
  assert.ok(results.every((r) => r.status === "rejected"));
  assert.deepEqual(m.proofs, [3]);
});

test("pre-check: a request opening a permission is checked against it", () => {
  const approve = { chainId: 8453, target: USDC, selector: 0x095ea7b3, maxValue: 0n, conditions: [{ parent: 0, op: g.OP.EQ, param: 0, value: BigInt(SUPPLIER) }] };
  const tree = g.permissionTree([approve]);
  const zodiacPolicy = { ...policy, permissionsRoot: tree.root, permissionsDepth: tree.depth };
  const r = g.newRole({ gate: GATE, vault: VAULT, roleKey: "0x99", policy: zodiacPolicy, walletSecret: 1n, roleSecret: 2n });
  const t = new g.RoleTree();
  t.set(0, r.leaf);
  const data = `0x095ea7b3${BigInt(SUPPLIER).toString(16).padStart(64, "0")}${(1n).toString(16).padStart(64, "0")}`;
  const call = { ...tx(1), data };
  const q = g.roleRequest({ chainId: 1n, gate: GATE, role: r, index: 0, tree: t, tx: call, note: { windowStart: 0n, spent: 0n, salt: 1n }, newSalt: 2n, permission: tree.witness(0) });
  assert.equal(precheck(q, true, 1_900_000_000), null);
  assert.equal(precheck({ ...q, tx: { ...call, data: `0xa9059cbb${data.slice(10)}` } }, true, 1_900_000_000), "function not allowed");
  assert.equal(precheck({ ...q, permission: { ...q.permission, permission: { ...approve, maxValue: 1n } } }, true, 1_900_000_000), "permission not in the role");
});

// ---------------------------------------------------------------- padding and fixed clock (phase 3)

function paddedMocks() {
  const m = mocks();
  const batches = [];
  m.prover.prove = async ({ virtualTx }) => {
    const felts = virtualTx.calldata.map(BigInt);
    // Tail: [nd, (seed, root, chain) * nd, L, layout * L]
    const parse = (n) => {
      if (felts[felts.length - 1 - n] !== BigInt(n) || !felts.slice(felts.length - n).every((x) => x <= 1n)) return null;
      const layout = felts.slice(felts.length - n).map((x) => x === 1n);
      const nd = layout.filter(Boolean).length;
      const dStart = felts.length - n - 1 - 4 * nd;
      return felts[dStart - 1] === BigInt(nd) ? { layout, nd, dStart } : null;
    };
    let found = null;
    for (let n = Math.min(64, felts.length - 6); n >= 1 && !found; n--) found = parse(n);
    const { layout, nd, dStart } = found;
    const dummies = Array.from({ length: nd }, (_, k) => ({ seed: felts[dStart + 4 * k], root: felts[dStart + 4 * k + 1], domain: felts[dStart + 4 * k + 2], chain: felts[dStart + 4 * k + 3] }));
    const nonces = [];
    for (let i = 5; i < dStart; i++) if (felts[i] === 8453n && felts[i + 5] === BigInt(USDC)) nonces.push(Number(felts[i + 1]));
    let r = 0;
    let d = 0;
    const entries = layout.map((isDummy) => {
      if (isDummy) {
        const e = g.dummyEntry(dummies[d++]);
        return [e.root, e.path, e.domain, e.chain, ...g.u256(e.payloadHash), e.budgetNullifier, e.newBudgetNote, 0n];
      }
      const nonce = BigInt(nonces[r++]);
      return [ROOT, nonce, 0n, 8453n, nonce, 0n, 1n, 1n, 0n];
    });
    batches.push({ layout, nonces });
    return { proof: "p", proofFacts: [1n], messages: [{ payload: [0x1n, g.BATCH_TAG, BigInt(layout.length), ...entries.flat()] }] };
  };
  m.starknet.currentRoot = async () => ROOT;
  return { ...m, batches };
}

test("padding: every batch has batchSize entries, dummies at random places, results map back", async () => {
  const m = paddedMocks();
  const dummies = [];
  const bundler = new Bundler({ ...m, gate: GATE, windowMs: 20, batchSize: 8, onDummies: (d) => dummies.push(...d), now: () => 1_900_000_000 });
  const results = await Promise.all([1, 2, 3].map((k) => bundler.submit(request(BigInt(k), tx(k)))));
  assert.equal(m.batches.length, 1);
  assert.equal(m.batches[0].layout.length, 8);
  assert.equal(m.batches[0].layout.filter(Boolean).length, 5);
  assert.deepEqual(results.map((x) => x.payloadHash), [1n, 2n, 3n]);
  assert.equal(dummies.length, 5);
  assert.ok(dummies.every((e) => e.chainId === 8453n && e.root === ROOT));
});

test("padding: layouts are uniformly random", () => {
  const counts = Array(4).fill(0);
  for (let i = 0; i < 4000; i++) counts[randomLayout(4, 1).indexOf(true)]++;
  assert.ok(counts.every((c) => c > 850 && c < 1150), String(counts));
});

test("fixed clock: requests wait for the tick; an idle tick publishes dummies only", async () => {
  const m = paddedMocks();
  const bundler = new Bundler({ ...m, gate: GATE, intervalMs: 1_000_000, batchSize: 4, publishIdle: true, now: () => 1_900_000_000 });
  const pending = bundler.submit(request(1n, tx(1)));
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(m.batches.length, 0);
  await bundler.tick();
  assert.equal((await pending).payloadHash, 1n);
  await bundler.tick();
  assert.equal(m.batches.length, 2);
  assert.deepEqual(m.batches[1].layout, [true, true, true, true]);
});

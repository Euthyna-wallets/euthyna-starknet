// The phase-3 attacks on simulated activity: they link an organisation's wallets without the
// rules (dummies, fixed clock, random delays, solver funding, split amounts, uniform parameters)
// and find nothing with them.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as atk from "../attack.mjs";
import * as pv from "../privacy.mjs";

// Deterministic randomness.
let seed = 7;
const rand = (n) => {
  seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
  return (seed >>> 8) % n;
};

/** 50 payments of one organisation and 200 of others, over a day. */
function activity({ rules }) {
  const publications = [];
  const broadcasts = [];
  const day = 86_400_000;
  const payments = Array.from({ length: 250 }, (_, i) => ({ tx: `t${i}`, org: i < 50 ? "A" : "other", atMs: rand(day) })).sort((a, b) => a.atMs - b.atMs);
  if (!rules) {
    // A batch as soon as a request arrives (often alone), broadcast seconds later.
    for (const p of payments) {
      publications.push({ id: `p-${p.tx}`, atMs: p.atMs + 30_000, entries: 1 });
      broadcasts.push({ tx: p.tx, atMs: p.atMs + 30_000 + 5_000 + rand(10_000) });
    }
  } else {
    // Fixed clock (every 10 min), batches of 16, broadcasts delayed 0-60 min.
    const interval = 600_000;
    for (let t = 0; t < day + interval; t += interval) publications.push({ id: `p${t}`, atMs: t, entries: 16 });
    for (const p of payments) {
      const published = Math.ceil(p.atMs / interval) * interval;
      broadcasts.push({ tx: p.tx, atMs: published + rand(3_600_000) });
    }
  }
  return { publications, broadcasts };
}

test("timing: pinned down without the rules, not with them", () => {
  const without = activity({ rules: false });
  const withRules = activity({ rules: true });
  assert.ok(atk.timingPrecision(without.publications, without.broadcasts, { windowMs: 20_000 }) > 0.6);
  assert.equal(atk.timingPrecision(withRules.publications, withRules.broadcasts, { windowMs: 3_600_000 }), 0);
  // And each broadcast has several candidate publications.
  const links = atk.linkByTiming(withRules.publications, withRules.broadcasts, { windowMs: 3_600_000 });
  assert.ok(links.every((l) => l.candidates.length >= 2));
});

test("funding: a treasury that funds its wallets links them all; solvers do not", () => {
  const wallets = ["w1", "w2", "w3", "w4"];
  const naive = wallets.map((w) => ({ from: "treasury", to: w, amount: 10n ** 16n }));
  assert.deepEqual(atk.linkByFunding(naive).map((g) => g.length), [5]);
  // Solvers pay from their own, shared inventory addresses to many organisations' wallets.
  const solvers = ["solverX", "solverY"];
  const viaSolvers = [...wallets, ...Array.from({ length: 40 }, (_, i) => `other${i}`)].map((w) => ({ from: solvers[rand(2)], to: w }));
  const clusters = atk.linkByFunding(viaSolvers);
  // Clusters exist (around each solver), but each holds dozens of unrelated wallets: no signal.
  for (const c of clusters) {
    const ours = c.filter((w) => wallets.includes(w)).length;
    assert.ok(c.length - ours >= 10);
  }
});

test("amounts: a unique amount links funding and spending; split round amounts do not", () => {
  const naive = [{ from: "solverX", to: "w1", amount: 1_234_567n }, { from: "w1", to: "w2", amount: 1_234_567n }];
  assert.equal(atk.linkByAmount(naive).length, 1);
  const parts = pv.splitAmount(1_234_567n, { unit: 1000n, maxParts: 4, rand });
  const others = Array.from({ length: 30 }, () => ({ from: "x", to: "y", amount: [1000n, 2000n, 5000n, 10000n, 200000n, 1000000n][rand(6)] }));
  const split = parts.map((amount) => ({ from: "solverX", to: "w1", amount }));
  // Only the sub-unit remainder could be unique; round parts are shared with everybody.
  const pairs = atk.linkByAmount([...split, ...others]);
  assert.ok(pairs.length === 0, JSON.stringify(pairs));
});

test("parameters: custom fees fingerprint an organisation; uniform ones do not", () => {
  const ours = Array.from({ length: 5 }, (_, i) => ({ tx: `a${i}`, gas: 61_234n, maxFeePerGas: 3_141_592n, maxPriorityFeePerGas: 77n }));
  const theirs = Array.from({ length: 20 }, (_, i) => ({ tx: `o${i}`, gas: BigInt(21_000 + rand(80_000)), maxFeePerGas: BigInt(1_000_000 + rand(9_000_000)), maxPriorityFeePerGas: 1_000_000n }));
  const groups = atk.linkByParameters([...ours, ...theirs]);
  assert.ok(groups.some((g) => g.length === 5 && g.every((t) => t.startsWith("a"))));
  const uniform = [...ours, ...theirs].map((t) => ({ tx: t.tx, ...pv.uniformEvmTx({ ...t, chainId: 8453, to: "0x", value: 0n, gas: t.gas }, { baseFee: 2_000_000n }) }));
  const g2 = atk.linkByParameters(uniform);
  assert.ok(g2.every((g) => !g.every((t) => t.startsWith("a")) || g.length > 5 || g.some((t) => t.startsWith("o"))));
  assert.ok(g2.find((g) => g.includes("a0")).some((t) => t.startsWith("o")));
});

// Offline tests: encoders match the Cairo vectors (cairo/tests/test_client_vectors.cairo), budget
// state machine matches `next_budget_note`, amount splitting.
import { test } from "node:test";
import assert from "node:assert/strict";
import { hash, shortString } from "starknet";
import * as g from "../gate.mjs";
import { splitAmount } from "../route.mjs";
import { gatePath } from "../identities.mjs";
import { policy, tx } from "../scripts/vectors.mjs";

const s = (x) => BigInt(shortString.encodeShortString(x));
const USDC = 1_000_000n;

test("policy, tx, request and budget hashes match Cairo", () => {
  assert.equal(g.policyCommitment(policy), 0x33bad2b3b92eb68b627ab20366b44e75fdd69fd1cbf84d8af7f336fdb92084bn);
  assert.equal(BigInt(hash.computePoseidonHashOnElements(g.encodeTx(tx))), 0x20a81025e40f645e8a1a654396bc14d21f96dbe750336e19b0d49466a49ade6n);
  assert.equal(g.ethSigningHash(tx), 0x7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7n);
  const agentId = s("agent-treasury-1");
  assert.equal(
    g.agentRequestHash({ chainId: s("TEST"), gate: 0x1234n, agentId, payloadHash: g.ethSigningHash(tx) }),
    0x6509ce384867dba9d290b7b12a1f7699df32c407024bebd4f180e5c9f51996dn,
  );
  const note = { windowStart: 1_800_000_000n, spent: 6n * USDC, salt: s("s1") };
  assert.equal(g.budgetNoteCommitment({ gate: 0x1234n, agentId, note }), 0x6f35856cf5cbad694c8a700405ec52e42dfc01f83abf779acc8f29f75de6f51n);
  assert.equal(g.budgetNullifier({ gate: 0x1234n, agentId, salt: s("s1") }), 0x37474a84960648adb6d0ab95aac1f00f900ebd514bce968bf362c3e8281aef1n);
});

test("budget note rolls over and refuses overspending", () => {
  const day = 86400n;
  const limit = 15n * USDC;
  const t0 = 1_800_000_000n;
  let note = { windowStart: 0n, spent: 0n, salt: 1n }; // initial note: opens a window on first use
  note = g.nextBudgetNote({ note, period: day, limit, amount: 6n * USDC, now: t0, newSalt: 2n });
  assert.deepEqual(note, { windowStart: t0, spent: 6n * USDC, salt: 2n });
  note = g.nextBudgetNote({ note, period: day, limit, amount: 6n * USDC, now: t0 + 60n, newSalt: 3n });
  assert.equal(note.spent, 12n * USDC);
  assert.throws(() => g.nextBudgetNote({ note, period: day, limit, amount: 6n * USDC, now: t0 + 120n, newSalt: 4n }), /budget exceeded/);
  note = g.nextBudgetNote({ note, period: day, limit, amount: 6n * USDC, now: t0 + day, newSalt: 4n });
  assert.deepEqual(note, { windowStart: t0 + day, spent: 6n * USDC, salt: 4n });
});

test("authorize calldata layout: agent, tx, policy, witness, blocks, signature", () => {
  const { calldata } = g.authorizeCalldata({
    chainId: s("TEST"),
    gate: 0x1234n,
    agentId: 7n,
    tx,
    policy,
    budget: { note: { windowStart: 1n, spent: 2n, salt: 3n }, newSalt: 4n },
    stateBlocks: [21_000_000n],
    agentPrivateKey: "0x1234567",
  });
  const head = 1 + g.encodeTx(tx).length + g.encodePolicy(policy).length;
  assert.deepEqual(calldata.slice(head, head + 5), [1n, 2n, 0n, 3n, 4n]);
  assert.deepEqual(calldata.slice(head + 5, head + 8), [1n, 21_000_000n, 0n]);
  assert.equal(calldata.length, head + 10);
});

test("split amounts are uneven and sum up", () => {
  const parts = splitAmount(1_000_000n, 3, () => 0.37);
  assert.equal(parts.reduce((a, b) => a + b, 0n), 1_000_000n);
  const random = splitAmount(1_000_000n, 4);
  assert.equal(random.length, 4);
  assert.equal(random.reduce((a, b) => a + b, 0n), 1_000_000n);
});

test("relay derivation path matches the NEAR contract format", () => {
  assert.equal(gatePath(0x6167656e74n, 0x70617468n), `euthyna-sn-gate/${"0".repeat(54)}6167656e74/${"0".repeat(56)}70617468`);
});

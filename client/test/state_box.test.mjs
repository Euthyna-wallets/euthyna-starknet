// Phase 4: the shielded vault's state sealed for its owners (client/state_box.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import * as box from "../state_box.mjs";
import * as sh from "../shielded.mjs";
import * as v from "../vault.mjs";

const first = {
  idSeed: 0x1d5eedn,
  config: { owners: [v.owner(v.OWNER_ETHEREUM, "0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A"), v.owner(v.OWNER_STARKNET, 0x123n)], threshold: 2, guardians: [v.owner(v.OWNER_STARKNET, 0x456n)], guardianThreshold: 1, adminDelay: 3600, recoveryDelay: 86400 },
  nonce: 0n, pendingKind: 0n, pendingHash: 0n, pendingAfter: 0n, salt: 0x5a17n,
};

test("owners and guardians open the sealed state; others do not; size is fixed", async () => {
  const alice = await box.boxKeyFromSeed(new Uint8Array(32).fill(1));
  const bob = await box.boxKeyFromSeed(new Uint8Array(32).fill(2));
  const guardian = await box.randomBoxKey();
  const eve = await box.randomBoxKey();
  // Same seed, same key (an owner re-derives it from the same signature).
  assert.deepEqual((await box.boxKeyFromSeed(new Uint8Array(32).fill(1))).publicKey, alice.publicKey);
  const extra = { labels: { "0xabc": "payroll" }, walletSecrets: [123n] };
  const blob = await box.sealState({ state: first, extra, recipients: [alice.publicKey, bob.publicKey, guardian.publicKey] });
  for (const k of [alice, bob, guardian]) {
    const opened = await box.openState({ blob, boxKey: k });
    assert.equal(sh.stateCommitment(opened.state), sh.stateCommitment(first));
    const { boxKeys, ...rest } = opened.extra;
    assert.deepEqual(rest, extra);
    // Whoever opens it knows whom to seal the next state for.
    assert.deepEqual(box.recipientsOf(opened.extra).map((x) => [...x]), [alice, bob, guardian].map((x) => [...x.publicKey]));
    assert.equal(boxKeys.length, 3);
  }
  assert.equal(await box.openState({ blob, boxKey: eve }), null);
  // Fixed size whatever the number of recipients and the state's size.
  const one = await box.sealState({ state: first, recipients: [alice.publicKey] });
  assert.equal(one.length, blob.length);
  assert.ok(blob.length <= 120, `${blob.length} felts`);
  assert.ok(blob.every((f) => f < 2n ** 248n));
  await assert.rejects(box.sealState({ state: first, extra: { big: "x".repeat(3000) }, recipients: [alice.publicKey] }), /too large/);
});

test("bytes <-> felts", () => {
  for (const n of [0, 1, 30, 31, 32, 62, 100]) {
    const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 7 + 1) % 256);
    assert.deepEqual(box.feltsToBytes(box.bytesToFelts(bytes)), bytes);
  }
});

test("sync: the latest unspent state, checked against its commitment", async () => {
  const alice = await box.randomBoxKey();
  const second = sh.nextState(first, { CancelPending: true }, { newSalt: 0x77n, now: 0n });
  const events = [];
  for (const st of [first, second]) events.push({ commitment: sh.stateCommitment(st), blob: await box.sealState({ state: st, recipients: [alice.publicKey] }) });
  // A blob whose content is not the state its commitment says is ignored.
  const forged = { ...second, nonce: 5n };
  events.push({ commitment: sh.stateCommitment(second), blob: await box.sealState({ state: forged, recipients: [alice.publicKey] }) });
  // Someone else's vault in the same stream.
  events.push({ commitment: 1n, blob: await box.sealState({ state: first, recipients: [(await box.randomBoxKey()).publicKey] }) });
  const spent = new Set([sh.stateNullifier(first.idSeed, 0n)]);
  const vaults = await box.syncVault({ events, boxKey: alice, isSpent: async (nf) => spent.has(nf) });
  assert.equal(vaults.length, 1);
  assert.equal(vaults[0].state.nonce, 1n);
  assert.equal(vaults[0].commitment, sh.stateCommitment(second));
  // Once the latest state is spent too (an action published without a readable blob), nothing.
  spent.add(sh.stateNullifier(first.idSeed, 1n));
  assert.equal((await box.syncVault({ events, boxKey: alice, isSpent: async (nf) => spent.has(nf) })).length, 0);
});

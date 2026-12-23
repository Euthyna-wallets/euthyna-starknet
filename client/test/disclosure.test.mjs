// Disclosure (client/disclosure.mjs): property statements, viewing keys by scope, receipts.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as d from "../disclosure.mjs";
import * as box from "../state_box.mjs";
import * as sh from "../shielded.mjs";
import * as v from "../vault.mjs";

test("statement and tag match Cairo (test_js_disclosure_matches_cairo)", () => {
  assert.equal(d.propertyStatement(5n, 1800000000n, [[1, 2], [7, 9]]), 0x3968ecc9f114e0764f0aa78dd32a1d7b49759535307e0a11b2a0f96ddb8208bn);
  assert.equal(d.disclosureTag(3n, 4n), 0x59912208dab10234e968767036f57a172e822e00095b320e554c8fba735b9c5n);
});

const first = sh.firstState({ seed: 0x1dn, config: { owners: [v.owner(v.OWNER_STARKNET, 0x1n), v.owner(v.OWNER_STARKNET, 0x2n)], threshold: 2, guardians: [], guardianThreshold: 0, adminDelay: 3600, recoveryDelay: 0 } });

test("an auditor verifies attested properties for the vault it was told about", async () => {
  const id = first.id;
  const props = [[d.PROP.THRESHOLD_GTE, 2], [d.PROP.ADMIN_DELAY_GTE, 3600]];
  const attested = new Map([[d.propertyStatement(d.disclosureTag(id, 0xc4a1n), 100n, props), 77n]]);
  const ok = await d.verifyProperties({ vaultId: id, challenge: 0xc4a1n, at: 100n, properties: props, attestedAt: async (s) => attested.get(s) ?? 0n });
  assert.deepEqual([ok.attested, ok.block], [true, 77]);
  const other = await d.verifyProperties({ vaultId: id + 1n, challenge: 0xc4a1n, at: 100n, properties: props, attestedAt: async (s) => attested.get(s) ?? 0n });
  assert.equal(other.attested, false);
  const calldata = d.provePropertiesCalldata(0x5n, first, 0xc4a1n, props);
  assert.equal(calldata[2], d.PROVE_PROPERTIES_SELECTOR);
});

test("past states over a period, re-sealed to an auditor and checked against the chain", async () => {
  const owner = await box.randomBoxKey();
  const auditor = await box.randomBoxKey();
  const states = [first, { ...first, nonce: 1n }, { ...first, nonce: 2n }];
  const events = [];
  for (const [k, st] of states.entries()) events.push({ commitment: sh.stateCommitment(st), block: 100 + k, blob: await box.sealState({ state: st, recipients: [owner.publicKey] }) });
  const items = await d.discloseStates({ events, boxKey: owner, auditorPub: auditor.publicKey, fromBlock: 101, toBlock: 102 });
  assert.equal(items.length, 2);
  const onChain = new Set(events.map((e) => e.commitment));
  const seen = await d.verifyDisclosedStates({ items, auditorKey: auditor, isState: async (c) => onChain.has(c) });
  assert.deepEqual(seen.map((s) => s.state.nonce), [1n, 2n]);
  // The auditor cannot open the owners' own blobs.
  assert.equal(await box.openState({ blob: events[0].blob, boxKey: auditor }), null);
  // A disclosed state that is not on chain is refused.
  await assert.rejects(d.verifyDisclosedStates({ items, auditorKey: auditor, isState: async () => false }), /does not match/);
  // A first state needs no list: it proves itself, or is refused.
  const forged = { ...first, config: { ...first.config, threshold: 1 } };
  const one = async (st) => [{ commitment: sh.stateCommitment(st), block: 1, blob: await box.sealState({ state: st, recipients: [auditor.publicKey] }) }];
  assert.equal((await d.verifyDisclosedStates({ items: await one(first), auditorKey: auditor, isState: async () => false })).length, 1);
  await assert.rejects(d.verifyDisclosedStates({ items: await one(forged), auditorKey: auditor, isState: async () => false }), /does not match/);
});

test("one wallet and a payment receipt", async () => {
  const w = d.walletDisclosure({ vaultId: first.id, walletSecret: 0x5ecn, chain: 8453 });
  assert.ok(d.verifyWalletDisclosure(w));
  assert.ok(!d.verifyWalletDisclosure({ ...w, walletSecret: 0x5edn }));
  const tx = { chainId: 8453, nonce: 0, to: "0x2222222222222222222222222222222222222222", value: 1n, data: "0x", gas: 21000n, maxFeePerGas: 2n, maxPriorityFeePerGas: 1n };
  const { targets } = (await import("../role_payloads.mjs")).payloadTargets({ evm: tx });
  const receipt = d.paymentReceipt({ payload: { evm: tx }, entry: { path: w.path, payloadHash: targets[0].hash }, wallet: w });
  assert.ok(d.verifyReceipt(receipt));
  assert.ok(!d.verifyReceipt({ ...receipt, entry: { ...receipt.entry, path: w.path + 1n } }));
});

test("role statements match Cairo (test_js_role_disclosure_matches_cairo)", () => {
  assert.equal(d.roleStatement(5n, 9n, [[1, 2]]), 0x40c10c02d664bcc593cd2b048315564067beeb5227f354e9cde01ad2f6b32c2n);
  assert.equal(d.roleDisclosureTag(1n, 2n, 3n), 0x6d8c9e2fe77c0b51a3fbd12c38530c505ea166e93a56cf43da066bff24900en);
  const calldata = d.proveRolePropertiesCalldata(0x6a7en, { vault: 1n, publicKey: 2n, walletSecret: 3n, roleSecret: 4n, epoch: 0n, index: 0n, siblings: [5n] }, { expiresAt: 1, chains: [{ id: 8453, native: 0 }], maxValue: 0, maxGasCost: 0, allowedTargets: [], erc20Limits: [], erc20Recipients: [], salt: 1n }, 7n, [[d.RPROP.BUDGET_LTE, 15_000_000]]);
  assert.equal(calldata[2], d.PROVE_ROLE_PROPERTIES_SELECTOR);
});

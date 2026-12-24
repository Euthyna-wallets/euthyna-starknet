// An owner who acts alone (exit/, docs/EXIT.md) moves the account on outside the service: the service
// catches up from the chain with its own box key, and what waited comes back on the new state.
import { test } from "node:test";
import assert from "node:assert/strict";
import { EuthynaClient, generateMemberKey } from "../api/client.mjs";
import * as sh from "../shielded.mjs";
import { randomBoxKey, sealState } from "../state_box.mjs";
import { owners, setup } from "./helpers/api.mjs";

test("an owner acted alone: the service catches up from the chain, or says it cannot read the account", async () => {
  const t = await setup();
  try {
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl: t.baseUrl, account: a });
    const mine = await randomBoxKey();
    const vault = await A.vaults.create({ name: "Acme", owners: [{ address: a.address, name: "Alex" }], threshold: 1, boxKey: Buffer.from(mine.publicKey).toString("hex") });
    const role = await A.roles(vault.id).create({ name: "Payments", permissions: [{ type: "transfer", chain: 84532, tokens: ["USDC"], recipients: ["0x41a3000000000000000000000000000000000007"] }], limits: { budget: { amountUsd: "10" } } });
    const waiting = await A.members(vault.id).add(role.id, { name: "Agent", publicKey: generateMemberKey().publicKey });
    const doc = t.store.get("vaults", vault.id);
    // The owner's own publication: one change later, sealed for them and the service.
    const next = { ...doc.state, nonce: BigInt(doc.state.nonce) + 1n };
    const commitment = sh.stateCommitment(next);
    t.published.states.add(commitment);
    const events = [{ commitment, blob: await sealState({ state: next, recipients: [mine.publicKey, t.api.boxKey.publicKey] }) }];
    const spent = new Set([sh.stateNullifier(doc.state)]);
    Object.assign(t.shielded.starknet, { isSpent: async (nf) => spent.has(BigInt(nf)), stateEvents: async () => ({ events }) });
    assert.equal((await t.api.catchUp(vault.id)).nonce, next.nonce);
    assert.equal(BigInt(t.store.get("vaults", vault.id).state.nonce), next.nonce);
    const old = await A.proposals(vault.id).get(waiting.proposal.id);
    assert.equal(old.status, "stale");
    assert.ok(old.replacedBy, "the waiting proposal came back on the new state");
    // Still the chain's state: nothing to do.
    assert.equal(await t.api.catchUp(vault.id), null);
    // Then sealed for the owner alone: the service cannot read the account, and says so instead of
    // proposing on a used-up state.
    const lone = { ...next, nonce: next.nonce + 1n };
    t.published.states.add(sh.stateCommitment(lone));
    events.push({ commitment: sh.stateCommitment(lone), blob: await sealState({ state: lone, recipients: [mine.publicKey] }) });
    spent.add(sh.stateNullifier(next));
    await assert.rejects(A.members(vault.id).add(role.id, { name: "Other", publicKey: generateMemberKey().publicKey }), /moved on outside the service/);
  } finally {
    t.server.close();
  }
});

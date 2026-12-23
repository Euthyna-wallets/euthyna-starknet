// Connecting an agent with one code: under a role (the claim becomes the proposal the owners sign),
// or with an API key (an owner confirms, the agent picks its key up once).
import { test } from "node:test";
import assert from "node:assert/strict";
import { EuthynaClient, generateMemberKey } from "../api/client.mjs";
import { randomBoxKey } from "../state_box.mjs";
import { normalCode, newCode } from "../api/pairings.mjs";
import { idle, owners, setup } from "./helpers/api.mjs";

const SHOP = "0x41a3000000000000000000000000000000000007";
async function account(t) {
  const [a] = owners();
  const A = await EuthynaClient.signIn({ baseUrl: t.baseUrl, account: a });
  const box = await randomBoxKey();
  const vault = await A.vaults.create({ name: "Acme", owners: [{ address: a.address, name: "Alex" }], threshold: 1, boxKey: Buffer.from(box.publicKey).toString("hex") });
  return { a, A, vault, anon: new EuthynaClient({ baseUrl: t.baseUrl }) };
}

test("codes: 8 characters nobody misreads, typed any way", () => {
  const c = newCode();
  assert.match(c, /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{8}$/);
  assert.equal(normalCode(` ${c.slice(0, 4).toLowerCase()}-${c.slice(4)} `), c);
});

test("an agent under a role: one code, one command, one signature", async () => {
  const t = await setup();
  try {
    const { a, A, vault, anon } = await account(t);
    await assert.rejects(A.pairings(vault.id).create({ template: "payments", name: "Billing bot", budgetUsd: "50", chain: 84532 }), (e) => e.status === 400 && /recipients/.test(e.message));
    await assert.rejects(A.pairings(vault.id).create({ template: "trading", budgetUsd: "0", chain: 84532 }), (e) => e.status === 400);
    const made = await A.pairings(vault.id).create({ template: "payments", name: "Billing bot", budgetUsd: "50", chain: 84532, tokens: ["USDC", "ETH"], recipients: [SHOP] });
    assert.match(made.code, /^[2-9A-Z]{4}-[2-9A-Z]{4}$/);
    assert.equal(made.pairing.status, "open");
    assert.equal(made.pairing.role.name, "Billing bot · Payments");
    assert.equal((await A.roles(vault.id).list()).data.length, 0, "no role until an agent claims the code");
    const key = generateMemberKey();
    await assert.rejects(anon.post("/v1/pairings/claim", { code: "ZZZZ-ZZZZ", publicKey: key.publicKey }), (e) => e.status === 404);
    const claim = await anon.post("/v1/pairings/claim", { code: made.code.toLowerCase(), name: "Claude Code", publicKey: key.publicKey, client: "euthyna-agent/1.0.0 (test)" });
    assert.equal(claim.status, "approving");
    assert.equal(claim.account, "Acme");
    await assert.rejects(anon.post("/v1/pairings/claim", { code: made.code, publicKey: generateMemberKey().publicKey }), (e) => e.status === 404, "a code is claimed once");
    const seen = await A.pairings(vault.id).get(made.pairing.id);
    assert.equal(seen.agent.name, "Claude Code");
    assert.equal(seen.agent.publicKey, key.publicKey.toLowerCase().replace(/^0x0*/, "0x"));
    const proposal = await A.proposals(vault.id).get(seen.proposalId);
    assert.equal(proposal.kind, "member.add");
    assert.equal((await anon.post(`/v1/pairings/${claim.id}/status`, { secret: claim.secret })).status, "approving");
    await assert.rejects(anon.post(`/v1/pairings/${claim.id}/status`, { secret: "eps_wrong" }), (e) => e.status === 404);
    // The owner signs once: the agent is a member, its key works.
    await A.proposals(vault.id).approve(seen.proposalId, a);
    await idle(t.api);
    const now = await anon.post(`/v1/pairings/${claim.id}/status`, { secret: claim.secret });
    assert.equal(now.status, "active");
    assert.equal(now.member.role, "Billing bot · Payments");
    assert.equal(now.vault, undefined, "the account's id is not a member's business");
    const agent = new EuthynaClient({ baseUrl: t.baseUrl, memberKey: key.privateKey });
    assert.equal((await agent.member.me()).role.name, "Billing bot · Payments");
  } finally {
    t.server.close();
  }
});

test("refused: the agent's proposal, its member and its role go away", async () => {
  const t = await setup();
  try {
    const { A, vault, anon } = await account(t);
    const made = await A.pairings(vault.id).create({ template: "trading", name: "Trader", budgetUsd: "20", chain: 84532 });
    const claim = await anon.post("/v1/pairings/claim", { code: made.code, publicKey: generateMemberKey().publicKey });
    const role = (await A.roles(vault.id).list()).data[0];
    assert.equal(role.name, "Trader · Trading");
    const out = await A.pairings(vault.id).cancel(made.pairing.id);
    assert.equal(out.status, "cancelled");
    assert.equal((await A.proposals(vault.id).get(out.proposalId)).status, "cancelled");
    assert.equal((await A.roles(vault.id).list()).data.filter((r) => r.status !== "deleted").length, 0);
    assert.equal((await anon.post(`/v1/pairings/${claim.id}/status`, { secret: claim.secret })).status, "cancelled");
  } finally {
    t.server.close();
  }
});

test("an admin agent: an owner confirms it, it picks its API key up once", async () => {
  const t = await setup();
  try {
    const { A, vault, anon } = await account(t);
    const made = await A.pairings(vault.id).create({ template: "admin", name: "Ops agent" });
    const claim = await anon.post("/v1/pairings/claim", { code: made.code, name: "Codex" });
    assert.equal(claim.status, "claimed");
    assert.equal((await anon.post(`/v1/pairings/${claim.id}/status`, { secret: claim.secret })).apiKey, undefined);
    // An API key cannot make another one.
    const { secret } = await A.apiKeys(vault.id).create({ name: "Manager", scopes: ["read", "propose", "manage"] });
    const K = new EuthynaClient({ baseUrl: t.baseUrl, apiKey: secret });
    await assert.rejects(K.pairings(vault.id).create({ template: "admin" }), (e) => e.status === 403);
    await assert.rejects(K.pairings(vault.id).accept(made.pairing.id), (e) => e.status === 403);
    await A.pairings(vault.id).accept(made.pairing.id);
    const got = await anon.post(`/v1/pairings/${claim.id}/status`, { secret: claim.secret });
    assert.equal(got.status, "active");
    assert.equal(got.vault, vault.id);
    assert.deepEqual(got.scopes, ["read", "propose", "manage"]);
    assert.match(got.apiKey, /^eu_/);
    assert.equal((await anon.post(`/v1/pairings/${claim.id}/status`, { secret: claim.secret })).apiKey, undefined, "shown once");
    const agent = new EuthynaClient({ baseUrl: t.baseUrl, apiKey: got.apiKey });
    assert.equal((await agent.vaults.get(vault.id)).name, "Acme");
    assert.equal((await A.pairings(vault.id).get(made.pairing.id)).status, "active");
  } finally {
    t.server.close();
  }
});

test("codes cannot be guessed: 20 tries, then wait", async () => {
  const t = await setup();
  try {
    const anon = new EuthynaClient({ baseUrl: t.baseUrl });
    for (let i = 0; i < 20; i++) await assert.rejects(anon.post("/v1/pairings/claim", { code: newCode() }), (e) => e.status === 404);
    await assert.rejects(anon.post("/v1/pairings/claim", { code: newCode() }), (e) => e.status === 429);
  } finally {
    t.server.close();
  }
});

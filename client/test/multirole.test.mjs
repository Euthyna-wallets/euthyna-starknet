// One agent, several roles: one key, a leaf per role (a role's signature is worth nothing for
// another), separate budgets; its MCP server acts under the role whose rules allow each request.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { EuthynaClient, generateMemberKey } from "../api/client.mjs";
import { randomBoxKey } from "../state_box.mjs";
import { idle, owners, setup } from "./helpers/api.mjs";

const SHOP = "0x41a3000000000000000000000000000000000007";

test("one agent, two roles: chosen by what each allows", async () => {
  const t = await setup();
  let mcp;
  try {
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl: t.baseUrl, account: a });
    const box = await randomBoxKey();
    const vault = await A.vaults.create({ name: "Acme", owners: [{ address: a.address, name: "Alex" }], threshold: 1, boxKey: Buffer.from(box.publicKey).toString("hex") });
    const pay = await A.roles(vault.id).create({ name: "Payments", permissions: [{ type: "transfer", chain: 84532, tokens: ["USDC", "ETH"], recipients: [SHOP] }], limits: { budget: { amountUsd: "100" } } });
    const trade = await A.roles(vault.id).create({ name: "Trading", permissions: [{ protocol: "uniswap", chain: 84532, params: { tokensIn: ["USDC", "ETH"], tokensOut: ["USDC", "ETH"] } }], limits: { budget: { amountUsd: "50" } } });
    const key = generateMemberKey();
    const m1 = await A.members(vault.id).add(pay.id, { name: "Agent", publicKey: key.publicKey });
    const m2 = await A.members(vault.id).add(trade.id, { name: "Agent", publicKey: key.publicKey });
    await assert.rejects(A.members(vault.id).add(pay.id, { name: "Agent again", publicKey: key.publicKey }), (e) => e.status === 409 && /already has this role/.test(e.message));
    await A.proposals(vault.id).approve(m1.proposal.id, a);
    await idle(t.api);
    // The account moved on: the second one comes back as a new proposal.
    const again = (await A.proposals(vault.id).get(m2.proposal.id)).replacedBy ?? m2.proposal.id;
    await A.proposals(vault.id).approve(again, a);
    await idle(t.api);
    const agent = new EuthynaClient({ baseUrl: t.baseUrl, memberKey: key.privateKey });
    const roles = (await agent.member.roles()).data;
    assert.deepEqual(roles.map((r) => r.role.name).sort(), ["Payments", "Trading"]);
    assert.ok(roles.every((r) => r.member.status === "active"));
    await assert.rejects(agent.member.me(), (e) => e.status === 400 && /several roles/.test(e.message));
    assert.equal((await agent.as(m2.member.id).member.me()).role.name, "Trading");
    assert.equal((await agent.as(m1.member.id).member.me()).member.budget.limitUsd, "100");

    // Its MCP server: both roles; a payment to the shop goes under Payments by itself.
    mcp = new Client({ name: "t", version: "1" });
    await mcp.connect(new StdioClientTransport({ command: "node", args: [new URL("../mcp/server.mjs", import.meta.url).pathname], env: { PATH: process.env.PATH, EUTHYNA_API_URL: t.baseUrl, EUTHYNA_MEMBER_KEY: key.privateKey } }));
    const call = async (name, args = {}) => { const o = await mcp.callTool({ name, arguments: args }); if (o.isError) throw new Error(o.content[0].text); return JSON.parse(o.content[0].text); };
    const mine = await call("euthyna_role");
    assert.deepEqual(mine.roles.map((r) => r.role.name).sort(), ["Payments", "Trading"]);
    const payment = { type: "transfer", chain: 84532, asset: "ETH", amount: "0.002", to: SHOP };
    const checked = await call("euthyna_check", payment);
    assert.deepEqual(checked.map((c) => [c.role, c.status]).sort(), [["Payments", "awaiting_signature"], ["Trading", "refused"]]);
    const sent = await call("euthyna_send", payment);
    assert.equal(sent.role, "Payments");
    assert.ok(["queued", "proving", "published", "executed"].includes(sent.status), sent.status);
    // Named, it goes where it is told (and Trading may not pay the shop).
    const named = await call("euthyna_check", { ...payment, role: "Trading" });
    assert.equal(named.status, "refused");
    await assert.rejects(call("euthyna_send", { ...payment, role: "Nope" }), /no role "Nope"/);
    const listed = await call("euthyna_requests");
    assert.equal(listed.data[0].role, "Payments");
  } finally {
    await mcp?.close().catch(() => null);
    t.server.close();
  }
});

test("an agent that already has a role takes another with a new code, with the same key", async () => {
  const t = await setup();
  try {
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl: t.baseUrl, account: a });
    const box = await randomBoxKey();
    const vault = await A.vaults.create({ name: "Acme", owners: [{ address: a.address, name: "Alex" }], threshold: 1, boxKey: Buffer.from(box.publicKey).toString("hex") });
    const anon = new EuthynaClient({ baseUrl: t.baseUrl });
    const key = generateMemberKey();
    for (const [template, extra] of [["trading", {}], ["payments", { recipients: [SHOP] }]]) {
      const made = await A.pairings(vault.id).create({ template, name: "Agent", budgetUsd: "20", chain: 84532, ...extra });
      const claim = await anon.post("/v1/pairings/claim", { code: made.code, publicKey: key.publicKey });
      assert.equal(claim.status, "approving");
      await A.proposals(vault.id).approve((await A.pairings(vault.id).get(made.pairing.id)).proposalId, a);
      await idle(t.api);
    }
    const agent = new EuthynaClient({ baseUrl: t.baseUrl, memberKey: key.privateKey });
    assert.deepEqual((await agent.member.roles()).data.map((r) => r.role.name).sort(), ["Agent · Payments", "Agent · Trading"]);
  } finally {
    t.server.close();
  }
});

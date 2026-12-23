// The agent's command line, as npx runs it (dist/agent, scripts/build_agent.mjs): connect with a
// code, the owners approve, the MCP server serves the account's tools, added as approvals arrive.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { EuthynaClient } from "../api/client.mjs";
import { randomBoxKey } from "../state_box.mjs";
import { idle, owners, setup, wait } from "./helpers/api.mjs";

const CLI = new URL("../dist/agent/package/cli.mjs", import.meta.url).pathname;
const run = promisify(execFile);
const built = fs.existsSync(CLI);

test("connect with a code, approved with one signature, served over MCP", { skip: !built && "node scripts/build_agent.mjs first" }, async () => {
  const t = await setup();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "euthyna-agent-"));
  const env = { PATH: process.env.PATH, EUTHYNA_API_URL: t.baseUrl, EUTHYNA_HOME: dir, EUTHYNA_AGENT_NAME: "Test agent" };
  let mcp;
  try {
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl: t.baseUrl, account: a });
    const box = await randomBoxKey();
    const vault = await A.vaults.create({ name: "Acme", owners: [{ address: a.address, name: "Alex" }], threshold: 1, boxKey: Buffer.from(box.publicKey).toString("hex") });
    const made = await A.pairings(vault.id).create({ template: "trading", name: "Trader", budgetUsd: "25", chain: 84532 });
    const { stdout } = await run("node", [CLI, "connect", made.code, "--wait", "1", "--json"], { env });
    const out = JSON.parse(stdout);
    assert.equal(out.connection.status, "approving");
    assert.equal(out.connection.account, "Acme");
    const saved = JSON.parse(fs.readFileSync(path.join(dir, "agent.json"), "utf8"));
    assert.equal(fs.statSync(path.join(dir, "agent.json")).mode & 0o077, 0, "the key file is the user's only");
    const seen = await A.pairings(vault.id).get(made.pairing.id);
    assert.equal(seen.agent.name, "Test agent");
    assert.equal(BigInt(seen.agent.publicKey), BigInt(saved.key.publicKey));
    // Its MCP server starts before the approval: connect and status only.
    mcp = new Client({ name: "test", version: "1.0.0" });
    await mcp.connect(new StdioClientTransport({ command: "node", args: [CLI, "mcp"], env }));
    const names = async () => (await mcp.listTools()).tools.map((x) => x.name);
    assert.deepEqual((await names()).sort(), ["euthyna_connect", "euthyna_status"]);
    await A.proposals(vault.id).approve(seen.proposalId, a);
    await idle(t.api);
    const status = JSON.parse((await mcp.callTool({ name: "euthyna_status", arguments: {} })).content[0].text);
    assert.equal(status.connections[0].status, "active");
    assert.equal(status.connections[0].role, "Trader · Trading");
    assert.ok(!JSON.stringify(status).includes(saved.key.privateKey));
    assert.ok((await names()).includes("euthyna_swap"), "its tools under the role");
    const role = JSON.parse((await mcp.callTool({ name: "euthyna_role", arguments: {} })).content[0].text);
    assert.equal(role.role.name, "Trader · Trading");
    // The same agent becomes the account's admin, from its MCP tool.
    const admin = await A.pairings(vault.id).create({ template: "admin", name: "Ops" });
    const asked = JSON.parse((await mcp.callTool({ name: "euthyna_connect", arguments: { code: admin.code } })).content[0].text);
    assert.equal(asked.status, "claimed");
    await A.pairings(vault.id).accept(admin.pairing.id);
    await wait(async () => (await names()).includes("euthyna_vault"), 15_000);
    const v = JSON.parse((await mcp.callTool({ name: "euthyna_vault", arguments: {} })).content[0].text);
    assert.equal(v.name, "Acme");
    const { stdout: st } = await run("node", [CLI, "status", "--json"], { env });
    assert.deepEqual(JSON.parse(st).connections.map((c) => [c.template, c.status, c.kind]), [["trading", "active", "member"], ["admin", "active", "key"]]);
  } finally {
    await mcp?.close().catch(() => null);
    t.server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

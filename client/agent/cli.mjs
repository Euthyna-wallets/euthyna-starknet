// euthyna-agent: connects an AI agent to an Euthyna account with the code an owner gives it, and
// serves the account to the agent (MCP). The agent's key is made here and never leaves this machine
// (~/.euthyna/agent.json, readable by this user only).
//
//   npx -y <package> connect ABCD-EFGH [--name "Claude Code"] [--wait 90] [--json]
//   npx -y <package> mcp        the MCP server (stdio): add it to the agent once
//   npx -y <package> status     connections, and whether the owners approved them
//   npx -y <package> forget     deletes this machine's agent key and connections
//   EUTHYNA_API_URL (default https://api.euthyna.io), EUTHYNA_HOME (default ~/.euthyna),
//   EUTHYNA_AGENT_NAME (how the owners see this agent)
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { EuthynaClient, generateMemberKey } from "../api/client.mjs";
import { euthynaServer } from "../mcp/tools.mjs";

/* global __AGENT_VERSION__ */
const VERSION = typeof __AGENT_VERSION__ === "string" ? __AGENT_VERSION__ : "dev";
const env = process.env;
const home = () => env.EUTHYNA_HOME ?? path.join(os.homedir(), ".euthyna");
const file = () => path.join(home(), "agent.json");
const FINAL = new Set(["active", "refused", "expired", "cancelled"]);
const short = (k) => `${String(k).slice(0, 8)}…${String(k).slice(-4)}`;

export function load() {
  try {
    return JSON.parse(fs.readFileSync(file(), "utf8"));
  } catch {
    return { version: 1, apiUrl: null, key: null, connections: [] };
  }
}

export function save(cfg) {
  fs.mkdirSync(home(), { recursive: true, mode: 0o700 });
  const tmp = `${file()}.${process.pid}`;
  fs.writeFileSync(tmp, `${JSON.stringify(cfg, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, file());
}

const apiOf = (cfg) => (env.EUTHYNA_API_URL ?? cfg.apiUrl ?? "https://api.euthyna.io").replace(/\/$/, "");

async function call(base, route, body) {
  const res = await fetch(`${base}${route}`, body === undefined ? {} : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(out.error?.message ?? `HTTP ${res.status}`), { status: res.status, code: out.error?.code });
  return out;
}

function defaultName() {
  const host = env.CLAUDECODE ? "Claude Code" : env.CODEX_SANDBOX || env.CODEX_HOME ? "Codex" : env.CURSOR_TRACE_ID ? "Cursor" : "AI agent";
  return env.EUTHYNA_AGENT_NAME ?? `${host} on ${os.hostname()}`;
}

/** Claims a code with this machine's agent key: the connection, saved. */
export async function connect(code, { name } = {}) {
  const cfg = load();
  cfg.apiUrl = apiOf(cfg);
  cfg.connections ??= [];
  cfg.key ??= generateMemberKey();
  save(cfg);
  const claim = await call(cfg.apiUrl, "/v1/pairings/claim", { code, name: name ?? defaultName(), publicKey: cfg.key.publicKey, client: `euthyna-agent/${VERSION} (${os.platform()}; ${os.hostname()})` });
  const c = { id: claim.id, secret: claim.secret, template: claim.template, account: claim.account, status: claim.status, next: claim.next, at: new Date().toISOString() };
  cfg.connections = [...cfg.connections.filter((x) => x.id !== c.id), c];
  save(cfg);
  return { ...c, publicKey: cfg.key.publicKey };
}

/** Asks where each waiting connection is, and keeps what an approval brings (an API key, the member). */
export async function refresh(cfg = load()) {
  let changed = false;
  for (const c of cfg.connections ?? []) {
    if (FINAL.has(c.status) && c.kind) continue;
    const st = await call(apiOf(cfg), `/v1/pairings/${c.id}/status`, { secret: c.secret }).catch((e) => (e.status === 404 ? { status: "cancelled", next: "Unknown to the service." } : null));
    if (!st) continue;
    Object.assign(c, { status: st.status, next: st.next });
    if (st.apiKey) Object.assign(c, { kind: "key", apiKey: st.apiKey, vault: st.vault, scopes: st.scopes });
    if (st.member) Object.assign(c, { kind: "member", member: st.member.id, role: st.member.role });
    if (FINAL.has(st.status)) c.kind ??= st.vault ? "key" : st.member ? "member" : "none";
    changed = true;
  }
  if (changed) save(cfg);
  return cfg;
}

const visible = (cfg) => ({
  agentKey: cfg.key?.publicKey ?? null,
  api: apiOf(cfg),
  connections: (cfg.connections ?? []).map(({ secret: _s, apiKey: _k, ...c }) => c),
});

async function packageUrl(base) {
  return (await call(base, "/v1/agent").catch(() => ({}))).package ?? null;
}

function setupText(pkg) {
  const p = pkg ?? "euthyna-agent";
  return [
    "Add Euthyna to your agent (once):",
    `  Claude Code    claude mcp add euthyna -- npx -y ${p} mcp`,
    `  Codex          codex mcp add euthyna -- npx -y ${p} mcp`,
    `  Others (JSON)  ${JSON.stringify({ mcpServers: { euthyna: { command: "npx", args: ["-y", p, "mcp"] } } })}`,
  ].join("\n");
}

/** The MCP server: the tools of each approved connection; tools are added as approvals arrive. */
async function mcp() {
  let cfg = await refresh().catch(() => load());
  const baseUrl = apiOf(cfg);
  const pkg = await packageUrl(baseUrl);
  const { server, addMember, addAdmin, safe, z, forgetRoles } = euthynaServer({
    baseUrl,
    version: VERSION,
    memberConfig: (privateKey) => ({ command: "npx", args: ["-y", pkg ?? "euthyna-agent", "mcp"], env: { EUTHYNA_API_URL: baseUrl, EUTHYNA_MEMBER_KEY: privateKey, EUTHYNA_HOME: path.join(home(), "agents", short(privateKey).replace(/…/, "-")) } }),
  });
  let activeRoles = -1;
  const activate = () => {
    // Every role this agent holds, with its one key; new ones are found when it asks (fresh).
    const members = (cfg.connections ?? []).filter((c) => c.kind === "member" && c.status === "active");
    if (members.length !== activeRoles) {
      activeRoles = members.length;
      forgetRoles();
    }
    if (env.EUTHYNA_MEMBER_KEY || members.length) addMember(new EuthynaClient({ baseUrl, memberKey: env.EUTHYNA_MEMBER_KEY ?? cfg.key.privateKey, ...(env.EUTHYNA_MEMBER ? { member: env.EUTHYNA_MEMBER } : {}) }));
    const k = (cfg.connections ?? []).find((c) => c.kind === "key" && c.status === "active" && c.apiKey);
    if (env.EUTHYNA_ADMIN_KEY || k) addAdmin(new EuthynaClient({ baseUrl, apiKey: env.EUTHYNA_ADMIN_KEY ?? k.apiKey }), env.EUTHYNA_VAULT ?? k?.vault);
  };
  let timer = null;
  const watch = () => {
    if (timer) return;
    timer = setInterval(async () => {
      cfg = await refresh(load()).catch(() => cfg);
      activate();
      if ((cfg.connections ?? []).every((c) => FINAL.has(c.status))) {
        clearInterval(timer);
        timer = null;
      }
    }, 5000);
    timer.unref?.();
  };
  server.tool(
    "euthyna_connect",
    "Connect to an Euthyna account with the code its owner gave you (e.g. ABCD-EFGH). Under a role, the owners then approve you with one signature; as an assistant or admin, an owner confirms you. Your account tools appear here once they do (euthyna_status tells where it is).",
    { code: z.string().describe("the code, e.g. ABCD-EFGH"), name: z.string().optional().describe("how the owners will see you, e.g. \"Claude Code on Alex's laptop\"") },
    safe(async ({ code, name }) => {
      const c = await connect(code, { name });
      cfg = load();
      watch();
      return { account: c.account, template: c.template, status: c.status, next: c.next, yourKey: c.publicKey, note: "Your key stays on this machine." };
    }),
  );
  server.tool("euthyna_status", "Your connections to Euthyna accounts and whether the owners approved them (your tools appear once they do)", {}, safe(async () => {
    cfg = await refresh(load());
    activate();
    return visible(cfg);
  }));
  activate();
  if ((cfg.connections ?? []).some((c) => !FINAL.has(c.status))) watch();
  await server.connect(new StdioServerTransport());
}

async function main(argv) {
  const [command, ...rest] = argv;
  const flag = (name) => {
    const i = rest.indexOf(`--${name}`);
    return i < 0 ? undefined : rest[i + 1] && !rest[i + 1].startsWith("--") ? rest[i + 1] : true;
  };
  const json = Boolean(flag("json"));
  if (command === "mcp") return mcp();
  if (command === "connect") {
    const code = rest.find((x, i) => !x.startsWith("--") && !(i > 0 && ["--name", "--wait"].includes(rest[i - 1])));
    if (!code) throw new Error("usage: connect ABCD-EFGH (the code an owner made at app.euthyna.io, Agents)");
    const c = await connect(code, { name: typeof flag("name") === "string" ? flag("name") : undefined });
    const say = (line) => !json && console.log(line);
    say(`✓ Code accepted by “${c.account ?? "the account"}” (${c.template}).`);
    say(`  This agent's key: ${short(c.publicKey)} (it stays on this machine: ${file()})`);
    say(`  ${c.next}`);
    const until = Date.now() + Number(flag("wait") ?? 90) * 1000;
    let cfg = load();
    let mine = cfg.connections.find((x) => x.id === c.id);
    while (!FINAL.has(mine.status) && Date.now() < until) {
      await new Promise((r) => setTimeout(r, 3000));
      cfg = await refresh(load()).catch(() => cfg);
      mine = cfg.connections.find((x) => x.id === c.id);
    }
    const pkg = await packageUrl(apiOf(cfg));
    if (json) return console.log(JSON.stringify({ ...visible(cfg), connection: (({ secret: _s, apiKey: _k, ...x }) => x)(mine), mcp: { command: "npx", args: ["-y", pkg ?? "euthyna-agent", "mcp"] } }, null, 2));
    console.log(mine.status === "active" ? "✓ Approved: this agent is connected." : FINAL.has(mine.status) ? `✗ ${mine.next}` : "  Still waiting: the MCP server picks the approval up by itself (or run `status`).");
    console.log(`\n${setupText(pkg)}`);
    return;
  }
  if (command === "status") {
    const cfg = await refresh();
    if (json) return console.log(JSON.stringify(visible(cfg), null, 2));
    if (!cfg.key) return console.log("Not connected: run `connect ABCD-EFGH` with the code an owner made at app.euthyna.io (Agents).");
    console.log(`Agent key ${short(cfg.key.publicKey)} · ${apiOf(cfg)}`);
    for (const c of cfg.connections ?? []) console.log(`  ${c.account ?? "?"} · ${c.template}${c.role ? ` (${c.role})` : ""} · ${c.status}${FINAL.has(c.status) ? "" : ` · ${c.next}`}`);
    return;
  }
  if (command === "forget") {
    if (!flag("yes")) return console.log(`This deletes ${file()}: the agent's key and its connections (the account keeps its members: remove them in the console). Run again with --yes.`);
    fs.rmSync(file(), { force: true });
    return console.log("Deleted.");
  }
  if (command === "--version" || command === "version") return console.log(VERSION);
  console.log(`euthyna-agent ${VERSION}
  connect ABCD-EFGH [--name "…"] [--wait 90] [--json]   connect with the code an owner made at app.euthyna.io
  mcp                                                    the MCP server (stdio)
  status [--json]                                        connections and approvals
  forget --yes                                           delete this machine's agent key`);
}

main(process.argv.slice(2)).catch((e) => {
  console.error(`✗ ${e.message}`);
  process.exit(1);
});

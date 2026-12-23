#!/usr/bin/env node
// Euthyna MCP server, for an AI agent. Simplest: `npx -y <package> connect CODE` with the code an
// owner gives (agent/cli.mjs), which serves the same tools. Here, from environment variables, with
// two profiles, one or both at once:
//
//   user    EUTHYNA_MEMBER_KEY=0x…   acts under its role: swaps, payments, calls. Outside its rules,
//                                    the owners decide. The key signs here and never leaves.
//   admin   EUTHYNA_ADMIN_KEY=eu_live_…   (an API key: read, propose, manage) runs the account: roles,
//                                    members, payees, owners. It proposes; the owners approve.
//
//   EUTHYNA_API_URL  default https://api.euthyna.io
//   EUTHYNA_MEMBER   which membership, when one key has several roles
//   EUTHYNA_API_KEY  the agent's API key (optional with EUTHYNA_MEMBER_KEY, which signs in by itself);
//                    with EUTHYNA_VAULT and no EUTHYNA_ADMIN_KEY, it is read as the admin key
//   node mcp/server.mjs   (stdio)
import { fileURLToPath } from "node:url";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { EuthynaClient } from "../api/client.mjs";
import { euthynaServer } from "./tools.mjs";

const env = process.env;
const baseUrl = env.EUTHYNA_API_URL ?? "https://api.euthyna.io";
const adminKey = env.EUTHYNA_ADMIN_KEY ?? (env.EUTHYNA_VAULT ? env.EUTHYNA_API_KEY : undefined);
const agentKey = env.EUTHYNA_API_KEY !== adminKey ? env.EUTHYNA_API_KEY : undefined;
const me = env.EUTHYNA_MEMBER_KEY || agentKey ? new EuthynaClient({ baseUrl, apiKey: agentKey, memberKey: env.EUTHYNA_MEMBER_KEY, member: env.EUTHYNA_MEMBER }) : null;
const admin = adminKey ? new EuthynaClient({ baseUrl, apiKey: adminKey }) : null;
if (!me && !admin) {
  console.error("Set EUTHYNA_MEMBER_KEY (an agent under a role) and/or EUTHYNA_ADMIN_KEY (an admin agent), or connect with a code: npx -y <package> connect CODE (see app.euthyna.io, Agents).");
  process.exit(1);
}
const memberConfig = (privateKey) => ({ command: "node", args: [fileURLToPath(import.meta.url)], env: { EUTHYNA_API_URL: baseUrl, EUTHYNA_MEMBER_KEY: privateKey } });
const { server, addMember, addAdmin } = euthynaServer({ baseUrl, memberConfig });
if (me) addMember(me);
if (admin) addAdmin(admin, env.EUTHYNA_VAULT);
await server.connect(new StdioServerTransport());

#!/usr/bin/env node
// Euthyna MCP server: an AI agent acts under its role (and, with a back-office key, proposes to the
// owners) through the Euthyna API. It never approves: owners do, and the proofs check its key.
//
//   EUTHYNA_API_URL=https://api.euthyna.io
//   EUTHYNA_API_KEY=eu_live_…        the agent's key (from "Add an agent") or a back-office key
//   EUTHYNA_MEMBER_KEY=0x…           the agent's own key (signs its requests; stays on this machine)
//   EUTHYNA_VAULT=0x…                with a back-office key (scopes read, propose): proposals tools
//   node mcp/server.mjs              (stdio)
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { EuthynaClient } from "../api/client.mjs";

const env = process.env;
const eu = new EuthynaClient({ baseUrl: env.EUTHYNA_API_URL ?? "https://api.euthyna.io", apiKey: env.EUTHYNA_API_KEY, memberKey: env.EUTHYNA_MEMBER_KEY, member: env.EUTHYNA_MEMBER });
const server = new McpServer({ name: "euthyna", version: "1.0.0" });
const out = (value) => ({ content: [{ type: "text", text: JSON.stringify(value, null, 2) }] });
const safe = (fn) => async (args) => {
  try {
    return out(await fn(args ?? {}));
  } catch (e) {
    return { isError: true, content: [{ type: "text", text: `${e.code ?? "error"}: ${e.message}` }] };
  }
};

const intent = {
  type: z.enum(["transfer", "call", "transaction"]).describe("transfer: send a token; call: a contract function; transaction: raw to/data/value"),
  chain: z.number().int().describe("EVM chain id, e.g. 8453 (Base)"),
  asset: z.string().optional().describe("transfer: ETH, a token symbol (USDC) or its address"),
  amount: z.string().optional().describe('transfer: decimal amount, e.g. "12.5"'),
  to: z.string().optional().describe("recipient or contract address, or a payee id (pay_…)"),
  function: z.string().optional().describe('call: signature with names, e.g. "deposit(address token,uint256 amount)"'),
  args: z.array(z.any()).optional().describe("call: arguments in order (numbers as strings)"),
  data: z.string().optional().describe("call: raw calldata instead of function/args"),
  value: z.string().optional().describe("call: ETH sent, decimal"),
  transaction: z.object({ to: z.string(), data: z.string().optional(), value: z.string().optional(), gas: z.string().optional() }).optional(),
};
const pick = (a) => Object.fromEntries(Object.entries(a).filter(([k, v]) => v !== undefined && k in intent));

if (env.EUTHYNA_MEMBER_KEY || !env.EUTHYNA_VAULT) {
  server.tool("euthyna_role", "What I may do: my role's permissions, limits, budget left and the wallet I act on", {}, safe(() => eu.member.me()));
  server.tool("euthyna_balances", "Balances of the wallet I act on (every served chain, or one)", { chain: z.number().int().optional() }, safe(({ chain }) => eu.member.balances(chain)));
  server.tool("euthyna_check", "Check a transaction against my role without sending it: every check the proof makes", intent, safe((a) => eu.member.check(pick(a))));
  server.tool(
    "euthyna_send",
    "Send a transaction under my role: checked, signed with my key, proved, signed on its chain and broadcast. Outside my rules it goes to the owners for approval (status awaiting_approval), or is refused if my role says so.",
    { ...intent, note: z.string().optional(), wait: z.boolean().optional().describe("wait up to 45 s for the result (a proof takes about a minute: then poll euthyna_request)") },
    safe(async (a) => {
      const r = await eu.member.send(pick(a), { note: a.note });
      if (!a.wait || ["refused", "rejected", "failed", "awaiting_approval"].includes(r.status)) return r;
      return eu.member.wait(r.id, { timeoutMs: 45_000 }).catch(async () => ({ ...(await eu.member.get(r.id)), hint: "still running: call euthyna_request with this id" }));
    }),
  );
  server.tool("euthyna_request", "Status of one of my requests (executed: has the transaction hash)", { id: z.string() }, safe(({ id }) => eu.member.get(id)));
  server.tool("euthyna_requests", "My recent requests", { limit: z.number().int().optional() }, safe(({ limit }) => eu.member.requests({ limit })));
}

if (env.EUTHYNA_VAULT) {
  const vault = env.EUTHYNA_VAULT;
  server.tool("euthyna_vault", "The vault: owners, threshold, wallets", {}, safe(() => eu.vaults.get(vault)));
  server.tool("euthyna_vault_balances", "The vault's balances", { chain: z.number().int().optional() }, safe(({ chain }) => eu.vaults.balances(vault, chain)));
  server.tool("euthyna_payees", "Payees of the vault", {}, safe(() => eu.payees(vault).list()));
  server.tool("euthyna_propose", "Propose a payment or a call to the owners (they approve in the console or through the API)", { ...intent, note: z.string().optional() }, safe((a) => eu.proposals(vault).create({ ...pick(a), note: a.note })));
  server.tool("euthyna_proposals", "Proposals and their status (pending, published...)", { status: z.string().optional() }, safe(({ status }) => eu.proposals(vault).list({ status })));
  server.tool("euthyna_proposal", "One proposal: decoded transaction, approvals, result", { id: z.string() }, safe(({ id }) => eu.proposals(vault).get(id)));
}

await server.connect(new StdioServerTransport());

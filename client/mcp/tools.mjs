// The Euthyna MCP tools for an AI agent: acting under a role (`addMember`), running the account
// with an API key (`addAdmin`). mcp/server.mjs serves them from environment variables; the agent's
// command line (agent/cli.mjs) from what `connect` saved, and adds tools as its connections are
// approved (the client is told the list changed).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { generateMemberKey } from "../api/client.mjs";

/** `memberConfig(privateKey)`: the MCP server entry a new member agent gets (euthyna_member_add). */
export function euthynaServer({ baseUrl, version = "1.3.0", memberConfig }) {
  const server = new McpServer({ name: "euthyna", version }, { capabilities: { tools: { listChanged: true } } });
  const out = (value) => ({ content: [{ type: "text", text: JSON.stringify(value, null, 2) }] });
  const safe = (fn) => async (args) => {
    try {
      return out(await fn(args ?? {}));
    } catch (e) {
      return { isError: true, content: [{ type: "text", text: `${e.code ?? "error"}: ${e.message}` }] };
    }
  };
  const defined = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));

  const intent = {
    type: z.enum(["transfer", "call", "transaction"]).describe("transfer: send a token; call: a contract function; transaction: raw to/data/value"),
    chain: z.union([z.number().int(), z.enum(["solana", "solana-devnet"])]).describe("EVM chain id, e.g. 8453 (Base), or a Solana cluster: solana, solana-devnet"),
    asset: z.string().optional().describe("transfer: ETH or SOL, a token symbol (USDC) or its address (a mint on Solana)"),
    amount: z.string().optional().describe('transfer: decimal amount, e.g. "12.5"'),
    to: z.string().optional().describe("recipient or contract address, or a payee id (pay_…)"),
    function: z.string().optional().describe('call: signature with names, e.g. "deposit(address token,uint256 amount)"'),
    args: z.array(z.any()).optional().describe("call: arguments in order (numbers as strings)"),
    data: z.string().optional().describe("call: raw calldata instead of function/args"),
    value: z.string().optional().describe("call: ETH sent, decimal"),
    transaction: z.object({ to: z.string(), data: z.string().optional(), value: z.string().optional(), gas: z.string().optional() }).optional(),
  };
  const pick = (a) => Object.fromEntries(Object.entries(a).filter(([k, v]) => v !== undefined && k in intent));
  const added = { member: false, admin: false };
  /** Forgets the roles found (a new one was approved): they are asked again. */
  let forget = () => {};

  /** Tools of an agent under its roles. `me`: an EuthynaClient with its member key (every role the
   *  key holds is found: GET /v1/member/roles), or [{ id, client }]: its memberships. Without a
   *  `role` argument, a request goes under the role whose rules allow it. */
  function addMember(me) {
    if (added.member) return;
    added.member = true;
    let known = null;
    forget = () => { known = null; };
    const roles = async (fresh = false) => {
      if (known && !fresh) return known;
      if (Array.isArray(me)) known = await Promise.all(me.map(async (x) => ({ id: x.id, client: x.client, about: await x.client.member.me() })));
      else if (me.memberId) known = [{ id: me.memberId, client: me, about: await me.member.me() }];
      else known = (await me.member.roles()).data.map((about) => ({ id: about.member.id, client: me.as(about.member.id), about }));
      return known;
    };
    const nameOf = (r) => r.about.role?.name ?? r.id;
    const roleArg = { role: z.string().optional().describe("which of my roles (its name or mem_… id); without it, the role whose rules allow this is used") };
    /** The role to act under: the one named, the only one, or the first whose rules allow `test`. */
    const choose = async (role, test) => {
      const list = (await roles()).filter((r) => r.about.member?.status === "active");
      if (!list.length) throw new Error("no active role yet: the owners have not approved one (or it is paused)");
      if (role) {
        const want = String(role).toLowerCase();
        const r = list.find((x) => x.id === role || nameOf(x).toLowerCase() === want);
        if (!r) throw new Error(`no role "${role}": mine are ${list.map((x) => `${nameOf(x)} (${x.id})`).join(", ")}`);
        return r;
      }
      if (list.length === 1 || !test) return list[0];
      const tried = [];
      for (const r of list) {
        const out = await test(r).catch((e) => ({ allowed: false, error: e.message }));
        if (out.allowed) return r;
        tried.push(`${nameOf(r)}: ${out.error ?? out.reason ?? "outside its rules"}`);
      }
      throw new Error(`none of my roles allows this (${tried.join("; ")}). Name one with role=… and askOwners to ask the owners.`);
    };
    const allows = (intentArgs) => async (r) => {
      const d = await r.client.member.check(intentArgs);
      return { allowed: d.status === "awaiting_signature", reason: d.reason };
    };
    const isSol = (chain) => typeof chain === "string" && chain.startsWith("solana");
    const swapAllows = (swap) => async (r) => {
      if (isSol(swap.chain)) {
        const d = await r.client.member.check({ type: "swap", ...swap });
        return { allowed: d.status === "awaiting_signature", reason: d.reason };
      }
      const q = await r.client.member.quoteSwap(swap);
      const b = await r.client.post("/v1/member/batches", { intents: q.steps.map((s) => s.intent), dryRun: true });
      return { allowed: b.status !== "refused", reason: b.reason };
    };

    server.tool("euthyna_role", "What I may do: each of my roles, its permissions, limits, budget left and the wallet it acts on", { fresh: z.boolean().optional().describe("ask again (a role was just added or changed)") }, safe(async ({ fresh }) => {
      const list = await roles(Boolean(fresh));
      return list.length === 1 ? list[0].about : { roles: list.map((r) => ({ id: r.id, ...r.about })) };
    }));
    server.tool("euthyna_balances", "Balances of the wallet(s) I act on (every served chain, or one)", { chain: z.number().int().optional(), ...roleArg }, safe(async ({ chain, role }) => {
      const list = role ? [await choose(role)] : await roles();
      const out = await Promise.all(list.map(async (r) => ({ role: nameOf(r), id: r.id, balances: await r.client.member.balances(chain) })));
      return out.length === 1 ? out[0].balances : out;
    }));

    // Swaps take one to four transactions, about a minute each: they run here, the agent follows.
    const swaps = new Map();
    const brief = (id) => {
      const { quote, ...s } = swaps.get(id).state;
      return { swap: id, ...s, minimum: `${quote.buy.minimum} ${quote.buy.symbol}`, ...(s.status === "running" ? { next: "call euthyna_swap_status with this id until it is done" } : {}) };
    };
    const follow = async (id, ms = 45_000) => {
      const job = swaps.get(id);
      if (!job) throw new Error("unknown swap (this server restarted?): see euthyna_requests");
      await Promise.race([job.done, new Promise((r) => setTimeout(r, ms))]);
      if (job.error) throw job.error;
      return job.state ? { ...brief(id), role: job.role } : { swap: id, status: "running", role: job.role, next: "call euthyna_swap_status with this id" };
    };
    server.tool(
      "euthyna_swap",
      'Swap a token for another from my wallet, e.g. sell "100" USDC for ETH: on EVM chains, Uniswap v3 (the approval, the swap, ETH wrapped or unwrapped); on Solana, Jupiter on mainnet and Orca on devnet (one transaction). It must fit one of my roles. Returns within 45 s, done or running: then follow it with euthyna_swap_status.',
      {
        chain: z.union([z.number().int(), z.enum(["solana", "solana-devnet"])]).describe("EVM chain id, e.g. 8453 (Base), or solana (Jupiter)"),
        sell: z.string().describe("token sold: ETH, USDC, or an address"),
        buy: z.string().describe("token bought"),
        amount: z.string().describe('how much is sold, decimal, e.g. "100"'),
        slippagePercent: z.number().optional().describe("how far the price may move, default 1"),
        quoteOnly: z.boolean().optional().describe("only the price and the steps, nothing sent"),
        askOwners: z.boolean().optional().describe("if it is outside my role, ask the owners to approve it instead of stopping"),
        note: z.string().optional(),
        ...roleArg,
      },
      safe(async ({ quoteOnly, askOwners, note, role, ...swap }) => {
        const r = await choose(role, quoteOnly || askOwners ? null : swapAllows(defined(swap)));
        if (isSol(swap.chain)) {
          // Solana: Jupiter's route in one transaction, checked, signed here, proved and sent.
          const intentSol = { type: "swap", ...defined(swap) };
          if (quoteOnly) return r.client.member.check(intentSol);
          const sent = await r.client.member.send(intentSol, { note });
          if (["refused", "failed"].includes(sent.status)) return { role: nameOf(r), ...sent };
          return r.client.member.wait(sent.id, { timeoutMs: 45_000 }).then((x) => ({ role: nameOf(r), ...x })).catch(async () => ({ role: nameOf(r), ...(await r.client.member.get(sent.id)), hint: "still running: call euthyna_request with this id" }));
        }
        if (quoteOnly) return r.client.member.quoteSwap(defined(swap));
        const id = `swap_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
        const job = { state: null, error: null, role: nameOf(r) };
        swaps.set(id, job);
        job.done = r.client.member.swap(defined(swap), { note, askOwners, onProgress: (s) => { job.state = s; } }).catch((e) => { job.error = e; });
        return follow(id);
      }),
    );
    server.tool(
      "euthyna_stake",
      "Solana: stake SOL for mSOL with Marinade (liquid staking), or unstake mSOL back to SOL. It must fit one of my roles. Returns within 45 s, done or running.",
      { chain: z.enum(["solana", "solana-devnet"]), amount: z.string().describe('SOL to stake, or mSOL to unstake, e.g. "0.5"'), unstake: z.boolean().optional(), note: z.string().optional(), ...roleArg },
      safe(async ({ chain, amount, unstake, note, role }) => {
        const asked = { type: unstake ? "unstake" : "stake", chain, protocol: "marinade", amount };
        const r = await choose(role, allows(asked));
        const sent = await r.client.member.send(asked, { note });
        if (["refused", "failed"].includes(sent.status)) return { role: nameOf(r), ...sent };
        return r.client.member.wait(sent.id, { timeoutMs: 45_000 }).then((x) => ({ role: nameOf(r), ...x })).catch(async () => ({ role: nameOf(r), ...(await r.client.member.get(sent.id)), hint: "still running: call euthyna_request with this id" }));
      }),
    );
    server.tool("euthyna_swap_status", "Where a swap is (waits up to 45 s for it to finish): the step running, then what was bought", { id: z.string().describe("swap_…") }, safe(({ id }) => follow(id)));

    server.tool("euthyna_check", "Check a transaction against my roles without sending it: every check the proof makes (under the role named, or each of mine)", { ...intent, ...roleArg }, safe(async ({ role, ...a }) => {
      if (role) return (await choose(role)).client.member.check(pick(a));
      const list = await roles();
      const out = await Promise.all(list.map(async (r) => ({ role: nameOf(r), id: r.id, ...(await r.client.member.check(pick(a)).catch((e) => ({ error: e.message }))) })));
      return out.length === 1 ? out[0] : out;
    }));
    server.tool(
      "euthyna_send",
      "Send a payment or a contract call under one of my roles: checked, signed with my key, proved, signed on its chain and broadcast. Without role=…, the role whose rules allow it is used. Outside my rules it goes to the owners for approval (status awaiting_approval), or is refused if my role says so. For a swap, use euthyna_swap.",
      { ...intent, note: z.string().optional(), wait: z.boolean().optional().describe("wait up to 45 s for the result (a proof takes about a minute: then poll euthyna_request)"), ...roleArg },
      safe(async ({ role, ...a }) => {
        // Outside every role, the first one (or the one named) asks the owners.
        const r = await choose(role, allows(pick(a))).catch(async (e) => {
          if (role) throw e;
          return (await roles())[0];
        });
        const sent = await r.client.member.send(pick(a), { note: a.note });
        const out = { role: nameOf(r), ...sent };
        if (!a.wait || ["refused", "rejected", "failed", "awaiting_approval"].includes(sent.status)) return out;
        return r.client.member.wait(sent.id, { timeoutMs: 45_000 }).then((x) => ({ role: nameOf(r), ...x })).catch(async () => ({ role: nameOf(r), ...(await r.client.member.get(sent.id)), hint: "still running: call euthyna_request with this id" }));
      }),
    );
    server.tool("euthyna_request", "Status of one of my requests (executed: has the transaction hash)", { id: z.string() }, safe(async ({ id }) => {
      for (const r of await roles()) {
        const found = await r.client.member.get(id).catch(() => null);
        if (found) return { role: nameOf(r), ...found };
      }
      throw new Error(`no request ${id} under my roles`);
    }));
    server.tool("euthyna_requests", "My recent requests (every role, or one)", { limit: z.number().int().optional(), ...roleArg }, safe(async ({ limit, role }) => {
      const list = role ? [await choose(role)] : await roles();
      const all = (await Promise.all(list.map(async (r) => ((await r.client.member.requests({ limit })).data ?? []).map((x) => ({ role: nameOf(r), ...x }))))).flat();
      return { data: all.sort((x, y) => String(y.createdAt).localeCompare(String(x.createdAt))).slice(0, limit ?? 50) };
    }));
  }

  /** Tools of an admin agent (`admin`: EuthynaClient with its API key; `vaultId`: the account). */
  function addAdmin(admin, vaultId) {
    if (added.admin) return;
    added.admin = true;
    let found = vaultId ?? undefined;
    const vault = async () => (found ??= (await admin.me()).vaults[0]);
    const on = (fn) => safe(async (a) => fn(await vault(), a));
    const approve = "It becomes a proposal: the owners approve it in the console.";
    const proposal = (p) => p && { id: p.id, title: p.title, status: p.status, threshold: p.threshold, next: "the owners approve it at app.euthyna.io (Approvals)" };

    server.tool("euthyna_vault", "The account: owners, threshold, guardians, wallets", {}, on((v) => admin.vaults.get(v)));
    server.tool("euthyna_vault_balances", "The account's balances", { chain: z.number().int().optional() }, on((v, { chain }) => admin.vaults.balances(v, chain)));
    server.tool("euthyna_transactions", "What moved on the account, latest first: payments, swaps, calls; by whom, status, amounts, links", { limit: z.number().int().optional() }, on((v, { limit }) => admin.transactions(v, { limit: limit ?? 20 })));
    server.tool("euthyna_activity", "The account's log, latest first (proposals, approvals, roles, members...)", { limit: z.number().int().optional() }, on((v, { limit }) => admin.events(v, { limit: limit ?? 30 })));

    server.tool("euthyna_propose", `Propose a payment or a contract call from the account. ${approve}`, { ...intent, note: z.string().optional() }, on((v, a) => admin.proposals(v).create({ ...pick(a), note: a.note })));
    server.tool("euthyna_proposals", "Proposals and their status (pending, published...)", { status: z.string().optional() }, on((v, { status }) => admin.proposals(v).list({ status })));
    server.tool("euthyna_proposal", "One proposal: what it does in words, the decoded transaction, approvals, result", { id: z.string() }, on(async (v, { id }) => { const [p, explanation] = await Promise.all([admin.proposals(v).get(id), admin.proposals(v).explain(id).catch(() => null)]); return { explanation, ...p }; }));
    server.tool("euthyna_proposal_cancel", "Withdraw a proposal the owners have not executed", { id: z.string() }, on((v, { id }) => admin.proposals(v).cancel(id)));

    // Roles: what an agent or a person may do on its own.
    const spec = {
      name: z.string().optional(),
      description: z.string().optional(),
      permissions: z.array(z.record(z.string(), z.any())).optional().describe(
        'What the role may do. A protocol: { "protocol": "uniswap", "chain": 8453, "params": { "tokensIn": ["USDC","ETH"], "tokensOut": ["USDC","ETH"] } } (see euthyna_protocols for ids and params); on Solana { "protocol": "jupiter", "chain": "solana", "params": { "tokensIn": ["USDC","SOL"], "tokensOut": ["USDC","SOL"] } }, { "protocol": "orca", "chain": "solana-devnet", "params": { "tokensIn": ["SOL","devUSDC"] } }, { "protocol": "marinade", "chain": "solana-devnet" }. Transfers: { "type": "transfer", "chain": 8453, "tokens": ["USDC"], "recipients": ["pay_…" or "0x…"] }, or on Solana { "type": "transfer", "chain": "solana-devnet", "tokens": ["SOL","USDC"], "recipients": ["<base58 wallet>"] }. Any contract: { "type": "call", "chain": 8453, "to": "0x…", "function": "deposit(address token,uint256 amount)", "where": { "token": { "oneOf": ["USDC"] }, "amount": { "lte": "100", "token": "USDC" } } }.',
      ),
      limits: z.record(z.string(), z.any()).optional().describe('{ "budget": { "amountUsd": "500", "periodDays": 1 }, "prices": { "WETH": "3000" }, "maxValuePerTx": "0.1", "maxNetworkFee": "0.01", "expiresAt": "2027-03-18T00:00:00Z" }. prices: USD per token that is not a stablecoin (ETH uses WETH\'s). maxValuePerTx: ETH sent per transaction, needed to sell ETH.'),
      outsideRules: z.enum(["ask_owners", "refuse"]).optional().describe("what happens outside the rules (default: the owners are asked)"),
    };
    server.tool("euthyna_protocols", "Protocols a role can be given, their chains, parameters and known tokens", { chain: z.number().int().optional() }, safe(async ({ chain }) => {
      const p = await admin.protocols();
      const data = p.data.filter((x) => x.available !== false && (!chain || x.chains.includes(chain))).map(({ logo: _l, ...x }) => x);
      return { protocols: data, tokens: Object.fromEntries(Object.entries(p.tokens).filter(([c]) => !chain || Number(c) === chain).map(([c, t]) => [c, t.map((x) => x.symbol)])), chainNames: p.chainNames };
    }));
    server.tool("euthyna_roles", "The account's roles: permissions, limits, members, unpublished changes (or one role with id)", { id: z.string().optional() }, on((v, { id }) => (id ? admin.roles(v).get(id) : admin.roles(v).list())));
    server.tool("euthyna_role_create", "Create a role (a draft: it gives nothing to anyone until a member is added and the owners approve)", { ...spec, name: z.string(), separateWallet: z.boolean().optional().describe("its own wallet instead of the account's") }, on((v, { separateWallet, ...s }) => admin.roles(v).create({ ...defined(s), ...(separateWallet ? { wallet: "separate" } : {}) })));
    server.tool("euthyna_role_update", `Change a role's rules (only the fields given; permissions and limits are replaced whole), then publish it to its members. ${approve}`, { id: z.string(), ...spec }, on(async (v, { id, ...s }) => {
      const role = await admin.roles(v).update(id, defined(s));
      if (!role.changes.length) return { role, proposals: [], note: "nothing changes" };
      const { role: after, proposals } = await admin.roles(v).publish(id);
      return { role: after, proposals: proposals.map(proposal) };
    }));
    server.tool("euthyna_role_test", "Would this role allow this transaction? Every check the proof makes, nothing sent", { role: z.string(), ...intent }, on((v, { role, ...a }) => admin.roles(v).simulate(role, { intent: pick(a) })));
    server.tool("euthyna_role_delete", "Delete a role that has no member left", { id: z.string() }, on((v, { id }) => admin.roles(v).delete(id)));

    // Members: agents and people under a role.
    server.tool("euthyna_members", "Owners, guardians, and the agents and people under a role (status, budget used)", {}, on((v) => admin.members(v).list()));
    server.tool(
      "euthyna_member_add",
      `Give a role to an agent or a person. For a new agent, its key is made on this machine and saved to a file with its MCP configuration: the key itself is never shown. ${approve}`,
      { role: z.string().describe("rol_…"), name: z.string(), kind: z.enum(["agent", "person"]).optional(), publicKey: z.string().optional().describe("the member's own public key, if it already has one (a person gets it at app.euthyna.io/member)") },
      on(async (v, { role, name, kind = "agent", publicKey }) => {
        if (kind === "person" && !publicKey) throw new Error("a person gives their public key (app.euthyna.io/member)");
        const key = publicKey ? null : generateMemberKey();
        const r = await admin.members(v).add(role, { name, kind, publicKey: publicKey ?? key.publicKey });
        let saved = null;
        if (key) {
          const dir = process.env.EUTHYNA_AGENTS_DIR ?? path.join(os.homedir(), ".euthyna", "agents");
          fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
          saved = path.join(dir, `${r.member.id}.json`);
          const config = { mcpServers: { euthyna: memberConfig(key.privateKey) } };
          fs.writeFileSync(saved, JSON.stringify(config, null, 2), { mode: 0o600 });
        }
        return { member: r.member, proposal: proposal(r.proposal), ...(saved ? { configFile: saved, hint: "the agent's MCP configuration, with its key: put it in the agent's host. It works once the owners approve." } : {}) };
      }),
    );
    server.tool(
      "euthyna_agent_invite",
      `A code for another agent to join under a role (simplest way to add an agent): give it the code and the command returned; it makes its own key and claims the code, which proposes its role. ${approve}`,
      {
        template: z.enum(["payments", "trading", "role"]).describe("payments: pays the recipients given; trading: swaps on Uniswap between the tokens given; role: an existing role (role)"),
        name: z.string().describe("the agent's name, as the owners will see it"),
        budgetUsd: z.string().optional().describe('payments and trading: what it may spend per period, USD, e.g. "50"'),
        periodDays: z.number().int().optional().describe("the budget's period in days (default 1)"),
        chain: z.number().int().optional().describe("EVM chain id (default: the first served)"),
        tokens: z.array(z.string()).optional().describe('tokens it may pay or trade (default USDC; trading: USDC and ETH)'),
        recipients: z.array(z.string()).optional().describe("payments: payee ids (pay_…) or addresses"),
        role: z.string().optional().describe("role: the role's id (rol_…)"),
      },
      on((v, a) => admin.pairings(v).create(defined(a))),
    );
    server.tool("euthyna_member_pause", "Stop a member at once (its requests are refused). Only an owner can resume it.", { id: z.string() }, on((v, { id }) => admin.members(v).pause(id)));
    server.tool("euthyna_member_remove", `Take a member's role away. ${approve}`, { id: z.string() }, on(async (v, { id }) => { const r = await admin.members(v).remove(id); return { member: r.member, proposal: proposal(r.proposal) }; }));
    server.tool("euthyna_member_requests", "What members asked for, and what happened (all, or one member)", { member: z.string().optional() }, on((v, { member }) => admin.members(v).requests(member)));

    // Payees: names for addresses and IBANs. An owner confirms what comes from here.
    server.tool("euthyna_payees", "Payees of the account (unconfirmed: waits for an owner)", {}, on((v) => admin.payees(v).list()));
    const payee = { name: z.string().optional(), address: z.string().optional().describe("0x… address"), iban: z.string().optional().describe("or a bank account"), holderType: z.enum(["Business", "Individual"]).optional(), chains: z.array(z.number().int()).optional(), email: z.string().optional(), reference: z.string().optional() };
    server.tool("euthyna_payee_save", "Add a payee, or change one (id). An owner confirms it in the console before it can be used; until then a changed payee keeps its current name and address.", { id: z.string().optional(), ...payee }, on((v, { id, ...b }) => (id ? admin.payees(v).update(id, defined(b)) : admin.payees(v).create(defined(b)))));
    server.tool("euthyna_payee_delete", "Delete a payee", { id: z.string() }, on((v, { id }) => admin.payees(v).delete(id)));

    // Owners.
    const person = z.object({ identity: z.string().optional().describe("someone already there: the identity given by euthyna_vault"), address: z.string().optional().describe("a new Ethereum owner"), name: z.string().optional() });
    server.tool("euthyna_owners_change", `Change the owners, the signatures needed, the guardians or the delays (only the fields given; the lists are replaced whole). ${approve} It then waits the account's delay.`, {
      owners: z.array(person).optional(), threshold: z.number().int().optional(), guardians: z.array(person).optional(), guardianThreshold: z.number().int().optional(), adminDelayHours: z.number().optional(), recoveryDelayDays: z.number().optional(),
    }, on(async (v, a) => proposal(await admin.owners(v).change(defined(a)))));
  }

  return { server, addMember, addAdmin, added, safe, out, z, forgetRoles: () => forget() };
}

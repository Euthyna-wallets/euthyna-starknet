const readRaw = (req, limit = 1_000_000) =>
  new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    req.on("data", (c) => {
      n += c.length;
      if (n > limit) reject(new ApiError(413, "too_large", "body too large"));
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });

// The Euthyna API over HTTP: every route, who may call it, and the OpenAPI document built from the
// same table (GET /v1/openapi.json). See docs/API.md.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Pairings, TEMPLATES } from "./pairings.mjs";
import { Auth, need, publicKey, scopesOn, identityOf } from "./auth.mjs";
import { publicChain } from "./chains.mjs";
import { EVENT_TYPES, publicWebhook } from "./events.mjs";
import { ApiError, Idempotency, Router, bad, forbidden, notFound, paginate, readBody, send, unauthorized } from "./http.mjs";
import { NOT_OFFERED, PROTOCOLS, protocolFunctions } from "./roles.mjs";
import { TOKENS } from "../protocols/tokens.mjs";
import { SOLANA_TOKENS } from "../protocols/solana.mjs";
import { recoveryHash } from "../shielded.mjs";
import { toWire } from "../verify.mjs";

/** Tokens the protocol presets know, per chain (with the served chains' own). */
const catalogTokens = (chains) => {
  const out = {};
  for (const [id, list] of Object.entries(TOKENS)) out[id] = Object.entries(list).map(([symbol, t]) => ({ symbol, ...t }));
  for (const c of Object.values(chains)) out[c.id] ??= Object.values(c.tokens);
  // Solana clusters: tokens by symbol, mints as addresses.
  for (const [cluster, list] of Object.entries(SOLANA_TOKENS)) out[cluster] = Object.entries(list).map(([symbol, t]) => ({ symbol, ...t }));
  return out;
};
const CHAIN_NAMES = { 1: "Ethereum", 8453: "Base", 42161: "Arbitrum", 11155111: "Ethereum Sepolia", 84532: "Base Sepolia", 421614: "Arbitrum Sepolia", solana: "Solana", "solana-devnet": "Solana devnet" };
import { openapi } from "./openapi.mjs";
import { contractAbi } from "./abi.mjs";

/** `api`: VaultApi; `auth`: Auth; `events`: Events; `cors`: allowed origin(s). */
/** The agent's command line, as built by scripts/build_agent.mjs: { version, file } or null. */
export function agentBuild(dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "agent")) {
  try {
    const { version } = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
    const file = path.join(dir, `euthyna-agent-${version}.tgz`);
    return fs.existsSync(file) ? { version, file } : null;
  } catch {
    return null;
  }
}

/** The client's address (through Cloudflare, the one it saw): claims are counted per address. */
const clientIp = (req) => String(req.headers["cf-connecting-ip"] ?? req.headers["fly-client-ip"] ?? req.socket?.remoteAddress ?? "?");

export function createApp({ api, auth, events, guardians = null, inboundSecret = null, recoveryAddress = "proof@recover.euthyna.io", cors = "*", version = "1.0.0", publicUrl = "https://api.euthyna.io", agent = agentBuild() }) {
  const r = new Router();
  const agentPackage = agent ? { version: agent.version, url: `${publicUrl}/v1/agent/${path.basename(agent.file)}`, file: agent.file } : null;
  const idem = new Idempotency();
  const store = api.store;

  // ---------- helpers
  const vaultFor = (ctx, scope) => {
    const doc = store.get("vaults", ctx.params.vault?.toLowerCase());
    const scopes = doc ? scopesOn(ctx.principal, doc, store.list("members", (m) => ["active", "paused"].includes(m.status))) : new Set();
    // Members' keys act under their role only: the vault itself stays out of sight.
    if (!doc || ![...scopes].some((x) => x !== "agent")) throw notFound("vault");
    // Approving takes the signer's own signature: owners (read) and guardians may relay it.
    if (scope === "approve" ? !(scopes.has("read") || scopes.has("guardian")) : scope === "propose_or_guardian" ? !(scopes.has("manage") || scopes.has("guardian")) : !scopes.has(scope)) need(scopes, scope === "propose_or_guardian" || scope === "approve" ? "read" : scope);
    ctx.scopes = scopes;
    return doc;
  };
  /** Only a person's own session (not an API key), as an owner or a guardian of the vault. */
  const person = (ctx) => {
    if (ctx.principal.kind !== "session" || !(ctx.scopes.has("owner") || ctx.scopes.has("guardian"))) throw forbidden("an owner's or a guardian's own session");
    return ctx.principal.identity;
  };
  const by = (ctx) => (ctx.principal.kind === "key" ? `key:${ctx.principal.key.id}` : ctx.principal.identity);
  /** Every role the signed-in member key holds (or the one of a member's API key). */
  const membershipsOf = (ctx) => {
    const p = ctx.principal;
    if (p.kind === "key") {
      if (!p.key.memberId) throw forbidden("this key is not a member's key");
      return [store.get("members", p.key.memberId)].filter(Boolean);
    }
    if (p.identity.startsWith("stark:")) return store.list("members", (m) => ["active", "paused", "pending"].includes(m.status) && `stark:0x${BigInt(m.publicKey).toString(16)}` === p.identity);
    throw forbidden("sign in with the member's key, or use its API key");
  };
  const memberFor = (ctx) => {
    const list = membershipsOf(ctx);
    const wanted = ctx.req.headers["euthyna-member"] ?? ctx.query.get("member");
    const m = wanted ? list.find((x) => x.id === wanted) : list.length === 1 ? list[0] : null;
    if (!m) throw list.length > 1 ? bad(`several roles under this key: set the \`Euthyna-Member\` header (${list.map((x) => x.id).join(", ")}), see GET /v1/member/roles`) : forbidden("not a member");
    return m;
  };
  const page = (ctx, items) => paginate(items, ctx.query);

  // ---------- public
  r.add("GET", "/v1/health", () => ({ ok: true, version }), { auth: "public", tag: "Service", summary: "Health" });
  r.add("GET", "/v1/openapi.json", () => openapi(r.routes, version), { auth: "public", tag: "Service", summary: "This API's OpenAPI document" });
  r.add("GET", "/v1/chains", () => ({ data: Object.values(api.chains).map(publicChain), solana: api.solanaApi ? Object.keys(api.solanaApi.rpc).map((id) => ({ id, name: CHAIN_NAMES[id] ?? id, symbol: "SOL", testnet: id !== "solana", tokens: Object.entries(SOLANA_TOKENS[id] ?? {}).map(([symbol, t]) => ({ symbol, address: t.address, decimals: t.decimals, ...(t.stable ? { stable: true } : {}) })) })) : [] }), { auth: "public", tag: "Service", summary: "Chains and tokens served (EVM chains, and Solana clusters)" });
  r.add("GET", "/v1/protocols", () => ({ data: PROTOCOLS, notOffered: NOT_OFFERED, tokens: catalogTokens(api.chains), chainNames: CHAIN_NAMES }), { auth: "public", tag: "Roles", summary: "Protocol catalog for role permissions" });
  r.add("POST", "/v1/protocols/:id/functions", (ctx) => protocolFunctions({ ...ctx.body, protocol: ctx.params.id }, { chains: api.chains }), { auth: "any", tag: "Roles", summary: "A protocol's functions for these parameters: what each enforces, its parameters", body: { chain: 8453, params: { tokensIn: ["USDC"], tokensOut: ["WETH"] }, functions: ["exactInputSingle"] } });
  r.add("GET", "/v1/abi/:chain/:address", async (ctx) => {
    if (!/^0x[0-9a-fA-F]{40}$/.test(ctx.params.address)) throw bad("address: an EVM address");
    return contractAbi(ctx.params.chain, ctx.params.address, { raw: ctx.query.get("abi") === "1" });
  }, { auth: "any", tag: "Roles", summary: "A verified contract's functions (Sourcify, through proxies), for custom permissions" });
  r.add("GET", "/v1/events/types", () => ({ data: EVENT_TYPES }), { auth: "public", tag: "Webhooks", summary: "Event types" });
  r.add("POST", "/v1/auth/challenge", (ctx) => auth.challenge(ctx.body), { auth: "public", tag: "Auth", summary: "Get a sign-in message", body: { address: "0x… (owner, Ethereum)", bitcoinAddress: "bc1q… (owner, Bitcoin)", starknetAddress: "0x… (owner, Starknet wallet)", starkKey: "0x… (member)" } });
  r.add("POST", "/v1/auth/token", (ctx) => auth.token(ctx.body), { auth: "public", tag: "Auth", summary: "Exchange the signed message for a session token", body: { message: "the challenge", signature: "0x… (EIP-191), base64 (Bitcoin), [felts] (Starknet typed data `typedData`) or { r, s } (member key)" } });

  // ---------- caller
  r.add("GET", "/v1/me", (ctx) => {
    const p = ctx.principal;
    if (p.kind === "key") return { type: "api_key", key: publicKey(p.key), vaults: [p.key.vaultId] };
    const vaults = store.list("vaults", (d) => scopesOn(p, d, store.list("members")).size > 0).map((d) => ({ id: d.id, name: d.name, access: [...scopesOn(p, d, store.list("members"))] }));
    return { type: "session", identity: p.identity, vaults };
  }, { auth: "any", tag: "Auth", summary: "Who am I, and which vaults" });

  // ---------- vaults
  r.add("GET", "/v1/vaults", (ctx) => page(ctx, store.list("vaults", (d) => scopesOn(ctx.principal, d, store.list("members")).has("read")).map((d) => api.vaultView(d))), { auth: "any", tag: "Vaults", summary: "Vaults I can read" });
  r.add("POST", "/v1/vaults", async (ctx) => {
    if (ctx.principal.kind !== "session" || !ctx.principal.identity.startsWith("eth:")) throw forbidden("an owner creates a vault from their own session");
    return { status: 201, body: await api.createVault(ctx.body, ctx.principal.identity) };
  }, { auth: "any", tag: "Vaults", summary: "Create a vault (hidden: only its commitment goes on chain)", body: { name: "Treasury", owners: [{ address: "0x…", name: "Alex" }], threshold: 2, guardians: [{ address: "0x…" }], guardianThreshold: 1, adminDelayHours: 24, recoveryDelayDays: 7, boxKey: "0x… your own box key (reads the state from the chain)" } });
  r.add("GET", "/v1/vaults/:vault", (ctx) => api.vaultView(vaultFor(ctx, "read")), { tag: "Vaults", scope: "read", summary: "A vault: owners, threshold, guardians, wallets" });
  r.add("PATCH", "/v1/vaults/:vault", (ctx) => { const doc = vaultFor(ctx, "manage"); return api.rename(doc.id, ctx.body, { owner: ctx.scopes.has("owner") }); }, { tag: "Vaults", scope: "manage", summary: "Rename, name owners (labels only)", body: { name: "Treasury", names: { "eth:0x…": "Alex" } } });
  r.add("GET", "/v1/vaults/:vault/state", (ctx) => { const doc = vaultFor(ctx, "approve"); person(ctx); return { state: toWire(doc.state) }; }, { tag: "Vaults", scope: "owner", summary: "The account's current state (owners and guardians, their own session): the device checks its wallets and owners itself (verify.mjs isWalletOf)" });
  r.add("GET", "/v1/vaults/:vault/box-keys/mine", (ctx) => { const doc = vaultFor(ctx, "approve"); return { registered: Boolean(doc.boxKeys?.[person(ctx)]) }; }, { tag: "Vaults", scope: "owner", summary: "Whether I gave my box key: without it, I cannot read the account from the chain without this service (docs/EXIT.md)" });
  r.add("POST", "/v1/vaults/:vault/box-keys", (ctx) => { const doc = vaultFor(ctx, "approve"); return api.addBoxKey(doc.id, person(ctx), ctx.body.boxKey); }, { tag: "Vaults", scope: "owner", summary: "Give my own box key: the next states are sealed for it too", body: { boxKey: "0x…" } });
  r.add("GET", "/v1/vaults/:vault/balances", (ctx) => ({ data: api.balances(vaultFor(ctx, "read").id, { chain: ctx.query.get("chain") ?? undefined }) }), { tag: "Vaults", scope: "read", summary: "Balances of the vault's wallet, per chain" });

  // ---------- proposals
  r.add("GET", "/v1/vaults/:vault/proposals", (ctx) => page(ctx, api.listProposals(vaultFor(ctx, "read").id, { status: ctx.query.get("status") ?? undefined })), { tag: "Proposals", scope: "read", summary: "Proposals (filter: ?status=pending,approved)" });
  r.add("POST", "/v1/vaults/:vault/proposals", async (ctx) => ({ status: 201, body: await api.proposeTransaction(vaultFor(ctx, "propose").id, ctx.body, by(ctx)) }), { tag: "Proposals", scope: "propose", summary: "Propose a payment, a contract call or a bank payout (the owners approve)", body: { type: "transfer", chain: 8453, asset: "USDC", amount: "2000", to: "0x… or pay_…", note: "Invoice INK-2041", "or a bank payout": { type: "bank_payout", payee: "pay_… (with an IBAN)", amount: "500" } } });
  r.add("GET", "/v1/vaults/:vault/proposals/:id", (ctx) => api.proposalView(api.rawProposal(vaultFor(ctx, "read").id, ctx.params.id)), { tag: "Proposals", scope: "read", summary: "A proposal: decoded transaction, digest to sign, approvals, result" });
  r.add("GET", "/v1/vaults/:vault/proposals/:id/explanation", (ctx) => api.explain(vaultFor(ctx, "read").id, ctx.params.id), { tag: "Proposals", scope: "read", summary: "What it does, in words, read from the transaction itself (transfer, approval, swap, contract call…), warnings, and why the owners are asked" });
  r.add("GET", "/v1/vaults/:vault/proposals/:id/signing", async (ctx) => {
    const doc = vaultFor(ctx, "approve");
    const chainId = await api.shielded.starknet.chainId();
    return toWire({ chainId, ...api.signing(doc.id, ctx.params.id, person(ctx)) });
  }, { tag: "Proposals", scope: "read", summary: "All an approval commits to (state, action, what a role's hash stands for): your device recomputes the digest and what you read (verify.mjs), instead of trusting this answer" });
  r.add("POST", "/v1/vaults/:vault/proposals/:id/approvals", (ctx) => api.approve(vaultFor(ctx, "approve").id, ctx.params.id, ctx.body), { tag: "Proposals", scope: "read", summary: "Add an owner's (or guardian's) approval: Ethereum personal_sign of `digest`, or a Bitcoin message signature of it", body: { address: "0x… owner", signature: "0x… 65 bytes", typed: "true: signed as typed data (the action itself, EIP-712)", bitcoin: { signature: "base64 BIP-137 of \"0x<digest>\"" }, starknet: { address: "0x… account", signature: ["felts of the typed data Approval { digest }"] } } });
  r.add("POST", "/v1/vaults/:vault/proposals/:id/cancel", (ctx) => api.cancel(vaultFor(ctx, "propose").id, ctx.params.id, by(ctx)), { tag: "Proposals", scope: "propose", summary: "Cancel" });
  r.add("POST", "/v1/vaults/:vault/proposals/:id/retry", (ctx) => api.retry(vaultFor(ctx, "propose").id, ctx.params.id), { tag: "Proposals", scope: "propose", summary: "Run a failed (approved) proposal again" });

  // ---------- owners and recovery
  r.add("POST", "/v1/vaults/:vault/owners/changes", async (ctx) => ({ status: 201, body: await api.proposeOwners(vaultFor(ctx, "manage").id, ctx.body, by(ctx)) }), { tag: "Owners", scope: "manage", summary: "Propose new owners, threshold, guardians or delays (applies after the delay)", body: { owners: [{ address: "0x…", name: "Maya" }], threshold: 2, guardians: [], guardianThreshold: 0, adminDelayHours: 24, recoveryDelayDays: 7 } });
  r.add("POST", "/v1/vaults/:vault/owners/changes/cancel", async (ctx) => ({ status: 201, body: await api.cancelPending(vaultFor(ctx, "manage").id, by(ctx), ctx.body.what) }), { tag: "Owners", scope: "manage", summary: "Propose to cancel what waits: the owners' change, or the guardians' recovery", body: { what: "change | recovery" } });
  r.add("POST", "/v1/vaults/:vault/recovery", async (ctx) => ({ status: 201, body: await api.proposeRecovery(vaultFor(ctx, "propose_or_guardian").id, ctx.body, by(ctx)) }), { tag: "Owners", scope: "guardian", summary: "Guardians propose new owners (applies after the recovery delay)", body: { owners: [{ address: "0x…" }], threshold: 1 } });

  // ---------- email guardians (ZK Email) and recovery by the guardians
  const eg = () => {
    if (!guardians) throw notFound("email guardians");
    return guardians;
  };
  r.add("POST", "/v1/vaults/:vault/guardians/email", (ctx) => ({ status: 201, body: eg().start(vaultFor(ctx, "owner").id, by(ctx)) }), { tag: "Owners", scope: "owner", summary: "Enroll a mailbox as guardian: it sends one email (to, subject returned); then propose it in the guardians" });
  r.add("GET", "/v1/vaults/:vault/guardians/email", (ctx) => ({ data: eg().list(vaultFor(ctx, "read").id) }), { tag: "Owners", scope: "read", summary: "Mailbox guardians enrolled (provider and a masked hint only)" });
  r.add("GET", "/v1/vaults/:vault/guardians/email/:id", (ctx) => eg().view(eg().get(vaultFor(ctx, "read").id, ctx.params.id)), { tag: "Owners", scope: "read", summary: "One enrollment's status" });
  r.add("POST", "/v1/inbound/email", async (ctx) => {
    const given = String(ctx.req.headers["x-euthyna-inbound"] ?? "");
    if (!inboundSecret || given.length !== inboundSecret.length || !crypto.timingSafeEqual(Buffer.from(given), Buffer.from(inboundSecret))) throw unauthorized();
    try {
      const out = await eg().receive(ctx.raw);
      api.log?.(`inbound email: ${JSON.stringify(out)}`);
      return out;
    } catch (e) {
      api.log?.(`inbound email refused: ${e.stack ?? e.message}`);
      throw e;
    }
  }, { auth: "public", raw: true, tag: "Owners", summary: "Emails to the recovery address (from its mail worker)" });
  // Open to anyone who knows an account's id: it asks, and changes nothing until the guardians
  // approve. The answer says nothing about the account (not even who its guardians are).
  r.add("POST", "/v1/recoveries", async (ctx) => {
    const vaultId = String(ctx.body.vault ?? "").toLowerCase();
    if (!store.get("vaults", vaultId)) throw notFound("vault");
    const p = await api.proposeRecovery(vaultId, ctx.body, "recovery", { open: true });
    const raw = api.rawProposal(vaultId, p.id);
    return { status: 201, body: { proposal: p.id, digest: p.digest, threshold: p.threshold, emailGuardians: raw.approvers.some((o) => BigInt(o.kind) === 3n) ? { to: recoveryAddress, subject: `euthyna approve ${p.digest}` } : null } };
  }, { auth: "public", tag: "Owners", summary: "Whoever lost the keys asks the guardians: new owners (applied after the recovery delay unless the owners cancel)", body: { vault: "0x… (the account's id)", owners: [{ address: "0x…" }], threshold: 1 } });
  r.add("GET", "/v1/recoveries/:vault/:id", (ctx) => {
    const p = api.rawProposal(ctx.params.vault.toLowerCase(), ctx.params.id);
    if (!p.action.ProposeRecovery) throw notFound("recovery");
    const doc = store.get("vaults", ctx.params.vault.toLowerCase());
    const waits = doc && p.next !== undefined && BigInt(doc.state.recovery) === recoveryHash(p.action.ProposeRecovery.owners, p.action.ProposeRecovery.threshold);
    return { status: p.status, approvals: p.approvals.length, threshold: p.threshold, appliesAt: waits ? new Date(Number(doc.state.recoveryAfter) * 1000).toISOString() : null };
  }, { auth: "public", tag: "Owners", summary: "A recovery's progress" });

  // ---------- roles and members
  r.add("GET", "/v1/vaults/:vault/roles", (ctx) => page(ctx, api.listRoles(vaultFor(ctx, "read").id)), { tag: "Roles", scope: "read", summary: "Roles" });
  r.add("POST", "/v1/vaults/:vault/roles", async (ctx) => ({ status: 201, body: await api.createRole(vaultFor(ctx, "manage").id, ctx.body, by(ctx)) }), { tag: "Roles", scope: "manage", summary: "Create a role (draft)", body: { name: "Treasury · DeFi", wallet: "vault | separate", permissions: [{ protocol: "uniswap", chain: 8453, params: { tokensIn: ["USDC", "WETH"], tokensOut: ["USDC", "WETH"] } }], limits: { budget: { amountUsd: "1000", periodDays: 1 }, expiresAt: "2027-03-18T00:00:00Z" } } });
  r.add("GET", "/v1/vaults/:vault/roles/:role", (ctx) => api.roleView(api.role(vaultFor(ctx, "read").id, ctx.params.role)), { tag: "Roles", scope: "read", summary: "A role: draft, live version, changes, permissions, members" });
  r.add("PATCH", "/v1/vaults/:vault/roles/:role", (ctx) => api.updateRole(vaultFor(ctx, "manage").id, ctx.params.role, ctx.body), { tag: "Roles", scope: "manage", summary: "Edit the draft" });
  r.add("DELETE", "/v1/vaults/:vault/roles/:role", (ctx) => api.deleteRole(vaultFor(ctx, "manage").id, ctx.params.role), { tag: "Roles", scope: "manage", summary: "Delete (no members left)" });
  r.add("POST", "/v1/vaults/:vault/roles/:role/publish", async (ctx) => ({ status: 201, body: await api.publishRole(vaultFor(ctx, "manage").id, ctx.params.role, by(ctx)) }), { tag: "Roles", scope: "manage", summary: "Propose the draft to the owners (one proposal per member, approved together)" });
  r.add("POST", "/v1/vaults/:vault/roles/:role/simulate", (ctx) => api.simulate(vaultFor(ctx, "read").id, ctx.params.role, ctx.body), { tag: "Roles", scope: "read", summary: "Would this transaction pass? Every check the proof makes", body: { member: "mem_… (optional: its budget)", use: "draft | live", intent: { type: "call", chain: 8453, to: "0x…", function: "exactInputSingle(…)", args: [] } } });
  r.add("GET", "/v1/vaults/:vault/members", (ctx) => {
    const doc = vaultFor(ctx, "read");
    const view = api.vaultView(doc);
    return { owners: view.owners, guardians: view.guardians, data: api.members(doc.id).filter((m) => m.status !== "removed" || ctx.query.get("all")).map((m) => api.memberView(m)) };
  }, { tag: "Members", scope: "read", summary: "Owners, guardians and role members" });
  r.add("POST", "/v1/vaults/:vault/roles/:role/members", async (ctx) => {
    const doc = vaultFor(ctx, "manage");
    const out = await api.addMember(doc.id, ctx.params.role, ctx.body, by(ctx));
    if (ctx.body.apiKey) {
      if (!ctx.scopes.has("owner")) throw forbidden("only an owner creates API keys");
      const days = Number(ctx.body.apiKey.expiresInDays ?? 90);
      const k = auth.createKey({ vaultId: doc.id, name: ctx.body.apiKey.name ?? ctx.body.name, scopes: ["agent"], memberId: out.member.id, expiresAt: days ? new Date(auth.now() + days * 86_400_000).toISOString() : null, createdBy: by(ctx) });
      out.apiKey = k.key;
      out.apiKeySecret = k.secret;
      events.emit(doc.id, "api_key.created", { key: k.key.id });
    }
    return { status: 201, body: out };
  }, { tag: "Members", scope: "manage", summary: "Give a role to an agent or a person (their Stark public key); optionally its API key", body: { name: "Treasury agent", kind: "agent", publicKey: "0x… (member keeps the private key)", apiKey: { expiresInDays: 90 } } });
  r.add("GET", "/v1/vaults/:vault/members/:member", (ctx) => api.memberView(api.member(vaultFor(ctx, "read").id, ctx.params.member)), { tag: "Members", scope: "read", summary: "A member: budget used, status" });
  r.add("DELETE", "/v1/vaults/:vault/members/:member", (ctx) => api.removeMember(vaultFor(ctx, "manage").id, ctx.params.member, by(ctx)), { tag: "Members", scope: "manage", summary: "Remove (proposal: revokes the role on chain)" });
  r.add("POST", "/v1/vaults/:vault/members/:member/pause", (ctx) => api.pauseMember(vaultFor(ctx, "manage").id, ctx.params.member, true), { tag: "Members", scope: "manage", summary: "Pause now (the service stops proving its requests)" });
  r.add("POST", "/v1/vaults/:vault/members/:member/resume", (ctx) => api.pauseMember(vaultFor(ctx, "owner").id, ctx.params.member, false), { tag: "Members", scope: "owner", summary: "Resume (an owner: a server or an admin agent can pause, not give back)" });
  r.add("GET", "/v1/vaults/:vault/requests", (ctx) => page(ctx, api.listRequests({ vaultId: vaultFor(ctx, "read").id }).filter((x) => !ctx.query.get("member") || x.memberId === ctx.query.get("member"))), { tag: "Members", scope: "read", summary: "Members' requests (?member=)" });
  r.add("GET", "/v1/vaults/:vault/requests/:id", (ctx) => api.listRequests({ vaultId: vaultFor(ctx, "read").id }).find((x) => x.id === ctx.params.id) ?? (() => { throw notFound("request"); })(), { tag: "Members", scope: "read", summary: "A member's request" });

  // ---------- member side (agents and people acting under a role)
  const memberRole = async (m) => {
    const chainId = await api.gate.chainId();
    const role = store.get("roles", m.roleId);
    const leaf = m.leaf;
    // The account's id stays with its owners.
    const { vaultId: _v, ...mine } = api.memberView(m);
    return { member: mine, account: store.get("vaults", m.vaultId)?.name ?? null, signing: leaf ? { chainId, gate: api.gate.address, leaf: leaf.leaf } : null, role: { id: role.id, name: role.name, spec: role.live ?? role.draft, permissions: leaf ? leaf.permissions.map((p, i) => ({ index: i, label: p.label, chain: p.chainId, target: p.target, selector: `0x${Number(p.selector ?? 0).toString(16).padStart(8, "0")}` })) : [] } };
  };
  r.add("GET", "/v1/member", (ctx) => memberRole(memberFor(ctx)), { auth: "member", tag: "Member", summary: "My role: what I may do, my budget, my wallet" });
  r.add("GET", "/v1/member/roles", async (ctx) => ({ data: await Promise.all(membershipsOf(ctx).map((m) => memberRole(m))) }), { auth: "member", tag: "Member", summary: "Every role my key holds (one key, several roles): pick one with the `Euthyna-Member` header" });
  r.add("GET", "/v1/member/balances", async (ctx) => {
    const m = memberFor(ctx);
    return { data: await api.memberBalances(m, ctx.query.get("chain") ?? undefined) };
  }, { auth: "member", tag: "Member", summary: "Balances of the wallet I act on" });
  r.add("POST", "/v1/member/requests", async (ctx) => ({ status: 201, body: await api.createRequest(memberFor(ctx), ctx.body) }), { auth: "member", tag: "Member", summary: "Ask for a transaction under my role (checked now; sign `signingHash`, or send `signature` with it)", body: { intent: { type: "transfer", chain: 8453, asset: "USDC", amount: "50", to: "pay_…" }, signature: "{ r, s } (optional)", dryRun: false, note: "…" } });
  r.add("GET", "/v1/member/requests", (ctx) => page(ctx, api.listRequests({ memberId: memberFor(ctx).id })), { auth: "member", tag: "Member", summary: "My requests" });
  r.add("GET", "/v1/member/requests/:id", (ctx) => api.listRequests({ memberId: memberFor(ctx).id }).find((x) => x.id === ctx.params.id) ?? (() => { throw notFound("request"); })(), { auth: "member", tag: "Member", summary: "One of my requests" });
  r.add("POST", "/v1/member/requests/:id/signature", (ctx) => api.signRequest(memberFor(ctx), ctx.params.id, ctx.body), { auth: "member", tag: "Member", summary: "Sign a request (Stark signature of `signingHash`): proved, signed by NEAR, broadcast", body: { r: "0x…", s: "0x…" } });

  r.add("POST", "/v1/member/batches", async (ctx) => { const b = await api.createBatch(memberFor(ctx), ctx.body); return { status: b.status === "refused" || ctx.body.dryRun ? 200 : 201, body: b }; }, { auth: "member", tag: "Member", summary: "Several transactions in order, as one: one proof, signed together, sent in order (all inside the role, or none)", body: { intents: [{ type: "call", chain: 8453, to: "0x…", function: "approve(address spender,uint256 amount)", args: ["0x…", "1000000"] }], dryRun: false, note: "…" } });
  r.add("GET", "/v1/member/batches/:id", (ctx) => api.batchView(memberFor(ctx), ctx.params.id), { auth: "member", tag: "Member", summary: "Its requests, in order" });
  r.add("POST", "/v1/member/batches/:id/signatures", (ctx) => api.signBatch(memberFor(ctx), ctx.params.id, ctx.body.signatures), { auth: "member", tag: "Member", summary: "Sign every request of the batch (Stark signature of each `signingHash`)", body: { signatures: [{ r: "0x…", s: "0x…" }] } });
  r.add("GET", "/v1/member/requests/:id/receipt", (ctx) => api.requestReceipt(memberFor(ctx), ctx.params.id), { auth: "member", tag: "Member", summary: "Its transaction on the chain: pending, success or reverted, and the tokens in and out" });
  r.add("POST", "/v1/member/swaps/quote", (ctx) => api.quoteSwap(memberFor(ctx), ctx.body), { auth: "member", tag: "Member", summary: "Price a swap (Uniswap v3, best pool) and get the transactions it takes, to send in order as requests", body: { chain: 8453, sell: "USDC", buy: "ETH", amount: "100", slippagePercent: 1 } });

  // ---------- payees
  r.add("GET", "/v1/vaults/:vault/payees", (ctx) => page(ctx, api.listPayees(vaultFor(ctx, "read").id)), { tag: "Payees", scope: "read", summary: "Payees" });
  r.add("POST", "/v1/vaults/:vault/payees", (ctx) => { const doc = vaultFor(ctx, "manage"); return { status: 201, body: api.createPayee(doc.id, ctx.body, by(ctx), { owner: ctx.scopes.has("owner") }) }; }, { tag: "Payees", scope: "manage", summary: "Add a payee (from an API key: usable once an owner confirms it)", body: { name: "Inkwell", address: "0x…", chains: [8453], email: "billing@inkwell.io", reference: "INK" } });
  r.add("PATCH", "/v1/vaults/:vault/payees/:id", (ctx) => { const doc = vaultFor(ctx, "manage"); return api.updatePayee(doc.id, ctx.params.id, ctx.body, by(ctx), { owner: ctx.scopes.has("owner") }); }, { tag: "Payees", scope: "manage", summary: "Edit a payee (from an API key: a new name or address waits for an owner)" });
  r.add("POST", "/v1/vaults/:vault/payees/:id/confirm", (ctx) => api.confirmPayee(vaultFor(ctx, "owner").id, ctx.params.id, by(ctx)), { tag: "Payees", scope: "owner", summary: "Confirm a payee, or a change, asked by an API key" });
  r.add("POST", "/v1/vaults/:vault/payees/:id/reject", (ctx) => api.rejectPayee(vaultFor(ctx, "owner").id, ctx.params.id), { tag: "Payees", scope: "owner", summary: "Reject it" });
  r.add("DELETE", "/v1/vaults/:vault/payees/:id", (ctx) => api.deletePayee(vaultFor(ctx, "manage").id, ctx.params.id), { tag: "Payees", scope: "manage", summary: "Delete a payee" });

  // ---------- bank account (Noah): euros in as EURC in the vault's wallet, payouts approved by the owners
  const bank = () => {
    if (!api.bank) throw notFound("bank partner");
    return api.bank;
  };
  r.add("GET", "/v1/vaults/:vault/bank", async (ctx) => (api.bank ? bank().view(vaultFor(ctx, "read")) : { configured: false }), { tag: "Bank", scope: "read", summary: "The bank account: holder verification, IBAN, transfers" });
  r.add("POST", "/v1/vaults/:vault/bank/onboarding", (ctx) => bank().onboard(vaultFor(ctx, "owner"), ctx.body), { tag: "Bank", scope: "owner", summary: "Start the holder's verification at Noah (hosted page; sandbox: verified at once)", body: { holder: "business", companyName: "Acme SAS", country: "FR", email: "for individuals" } });
  r.add("POST", "/v1/vaults/:vault/bank/iban", async (ctx) => {
    const doc = vaultFor(ctx, "owner");
    await bank().openIban(doc);
    return bank().view(store.get("vaults", doc.id));
  }, { tag: "Bank", scope: "owner", summary: "Open the IBAN (holder approved): euros settle as EURC in the vault's wallet" });
  r.add("POST", "/v1/vaults/:vault/bank/simulate-deposit", (ctx) => bank().simulateDeposit(vaultFor(ctx, "manage"), ctx.body.amount), { tag: "Bank", scope: "manage", summary: "Sandbox: a SEPA transfer arrives", body: { amount: "25" } });
  r.add("GET", "/v1/vaults/:vault/bank/rails", async (ctx) => ({ data: await bank().rails(vaultFor(ctx, "read"), { country: ctx.query.get("country") ?? "FR", currency: ctx.query.get("currency") ?? "EUR" }) }), { tag: "Bank", scope: "read", summary: "Payout rails: limits, delay, rate, fee on 100" });

  // ---------- activity
  r.add("GET", "/v1/vaults/:vault/transactions", (ctx) => page(ctx, api.transactions(vaultFor(ctx, "read").id)), { tag: "Activity", scope: "read", summary: "What moved, latest first: payments, swaps (one line each, with what was received), calls; by whom, status, links" });
  r.add("GET", "/v1/vaults/:vault/events", (ctx) => {
    const doc = vaultFor(ctx, "read");
    const types = ctx.query.get("type")?.split(",");
    return page(ctx, store.list("events", (e) => e.vaultId === doc.id && (!types || types.includes(e.type))));
  }, { tag: "Activity", scope: "read", summary: "Activity feed (?type=, cursor pagination)" });

  // ---------- API keys and webhooks
  r.add("GET", "/v1/vaults/:vault/api-keys", (ctx) => page(ctx, store.list("apiKeys", (k) => k.vaultId === vaultFor(ctx, "owner").id).map(publicKey)), { tag: "Developers", scope: "owner", summary: "API keys" });
  r.add("POST", "/v1/vaults/:vault/api-keys", (ctx) => {
    const doc = vaultFor(ctx, "owner");
    if (ctx.body.member) api.member(doc.id, ctx.body.member);
    const days = ctx.body.expiresInDays;
    const out = auth.createKey({ vaultId: doc.id, name: ctx.body.name, scopes: ctx.body.member ? ["agent"] : ctx.body.scopes, memberId: ctx.body.member, expiresAt: days ? new Date(auth.now() + Number(days) * 86_400_000).toISOString() : null, createdBy: by(ctx) });
    events.emit(doc.id, "api_key.created", { key: out.key.id });
    return { status: 201, body: out };
  }, { tag: "Developers", scope: "owner", summary: "Create an API key (secret shown once)", body: { name: "Accounting export", scopes: ["read"], member: "mem_… (agent key instead of scopes)", expiresInDays: 90 } });
  r.add("DELETE", "/v1/vaults/:vault/api-keys/:id", (ctx) => {
    const doc = vaultFor(ctx, "owner");
    const k = store.get("apiKeys", ctx.params.id);
    if (!k || k.vaultId !== doc.id) throw notFound("API key");
    store.update("apiKeys", k.id, { revokedAt: new Date().toISOString() });
    events.emit(doc.id, "api_key.revoked", { key: k.id });
    return publicKey(store.get("apiKeys", k.id));
  }, { tag: "Developers", scope: "owner", summary: "Revoke an API key" });
  r.add("GET", "/v1/vaults/:vault/webhooks", (ctx) => page(ctx, store.list("webhooks", (h) => h.vaultId === vaultFor(ctx, "manage").id && h.active).map(publicWebhook)), { tag: "Webhooks", scope: "manage", summary: "Webhooks" });
  r.add("POST", "/v1/vaults/:vault/webhooks", (ctx) => ({ status: 201, body: events.createWebhook(vaultFor(ctx, "manage").id, ctx.body, by(ctx)) }), { tag: "Webhooks", scope: "manage", summary: "Add an endpoint (signing secret shown once)", body: { url: "https://ops.example.com/euthyna", events: ["proposal.created", "request.refused"] } });
  r.add("DELETE", "/v1/vaults/:vault/webhooks/:id", (ctx) => {
    const doc = vaultFor(ctx, "manage");
    const h = store.get("webhooks", ctx.params.id);
    if (!h || h.vaultId !== doc.id) throw notFound("webhook");
    store.update("webhooks", h.id, { active: false });
    return { deleted: true };
  }, { tag: "Webhooks", scope: "manage", summary: "Delete an endpoint" });
  r.add("POST", "/v1/vaults/:vault/webhooks/:id/test", (ctx) => {
    const doc = vaultFor(ctx, "manage");
    const h = store.get("webhooks", ctx.params.id);
    if (!h || h.vaultId !== doc.id) throw notFound("webhook");
    const ev = events.emit(doc.id, "vault.created", { test: true });
    return { sent: ev.id };
  }, { tag: "Webhooks", scope: "manage", summary: "Send a test event" });
  r.add("GET", "/v1/vaults/:vault/webhooks/:id/deliveries", (ctx) => {
    const doc = vaultFor(ctx, "manage");
    const h = store.get("webhooks", ctx.params.id);
    if (!h || h.vaultId !== doc.id) throw notFound("webhook");
    return page(ctx, store.list("deliveries", (d) => d.webhookId === h.id));
  }, { tag: "Webhooks", scope: "manage", summary: "Recent deliveries" });

  // ---------- agents: one code, one command (pairings.mjs)
  const pairings = new Pairings({ api, auth, events, agent: () => agentPackage });
  const agentInfo = () => (agentPackage ? { version: agentPackage.version, package: agentPackage.url, command: `npx -y ${agentPackage.url}`, mcp: { command: "npx", args: ["-y", agentPackage.url, "mcp"] } } : { version: null });
  r.add("GET", "/v1/agent", () => agentInfo(), { auth: "public", tag: "Agents", summary: "The agent's command line (npx): its version, package and MCP server" });
  r.add("POST", "/v1/pairings/claim", (ctx) => pairings.claim(ctx.body, clientIp(ctx.req)), { auth: "public", tag: "Agents", summary: "An agent claims the code an owner gave it, with its name and its own public key (Stark): under a role, this proposes its role to the owners", body: { code: "ABCD-EFGH", name: "Claude Code", publicKey: "0x… (the agent's Stark public key; it keeps the private key)", client: "euthyna-agent/1.0.0" } });
  r.add("POST", "/v1/pairings/:id/status", (ctx) => pairings.status(ctx.params.id, String(ctx.body.secret ?? "")), { auth: "public", tag: "Agents", summary: "The agent asks where it is (with the secret its claim returned). An API key is given here, once", body: { secret: "eps_…" } });
  r.add("POST", "/v1/vaults/:vault/pairings", async (ctx) => { const doc = vaultFor(ctx, "manage"); return { status: 201, body: await pairings.create(doc.id, ctx.body, by(ctx), { owner: ctx.scopes.has("owner") }) }; }, { tag: "Agents", scope: "manage", summary: `A code to connect one agent (valid an hour, shown once) and the command it runs. Templates: ${Object.keys(TEMPLATES).join(", ")} (assistant and admin: an owner only)`, body: { template: "payments | trading | role | assistant | admin", name: "Claude Code", budgetUsd: "50", periodDays: 1, chain: 8453, tokens: ["USDC"], recipients: ["pay_…", "0x…"], role: "rol_… (template role)" } });
  r.add("GET", "/v1/vaults/:vault/pairings", (ctx) => ({ data: pairings.list(vaultFor(ctx, "manage").id) }), { tag: "Agents", scope: "manage", summary: "Agents connecting, and connected through a code" });
  r.add("GET", "/v1/vaults/:vault/pairings/:id", (ctx) => pairings.view(pairings.get(vaultFor(ctx, "manage").id, ctx.params.id)), { tag: "Agents", scope: "manage", summary: "One: claimed by which agent, its proposal, active" });
  r.add("POST", "/v1/vaults/:vault/pairings/:id/accept", (ctx) => pairings.accept(vaultFor(ctx, "owner").id, ctx.params.id), { tag: "Agents", scope: "owner", summary: "Confirm the agent that claimed an assistant or admin code: it gets its API key" });
  r.add("POST", "/v1/vaults/:vault/pairings/:id/cancel", (ctx) => pairings.cancel(vaultFor(ctx, "manage").id, ctx.params.id, by(ctx)), { tag: "Agents", scope: "manage", summary: "Refuse the agent, or withdraw the code (a waiting proposal is cancelled)" });

  // ---------- handler
  const handler = async (req, res) => {
    const origin = req.headers.origin;
    const allow = cors === "*" ? "*" : String(cors).split(",").includes(origin) ? origin : null;
    if (allow) res.setHeader("Access-Control-Allow-Origin", allow);
    res.setHeader("Access-Control-Allow-Headers", "authorization, content-type, idempotency-key, x-api-key, euthyna-member");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
    if (req.method === "OPTIONS") return res.writeHead(204).end();
    const url = new URL(req.url, "http://api");
    // The agent's package (npx): one immutable file per version.
    if (req.method === "GET" && agentPackage && url.pathname === new URL(agentPackage.url).pathname) {
      res.writeHead(200, { "Content-Type": "application/gzip", "Cache-Control": "public, max-age=31536000, immutable" });
      return res.end(fs.readFileSync(agentPackage.file));
    }
    const m = r.match(req.method, url.pathname.replace(/\/$/, "") || "/");
    try {
      if (m === "method") throw new ApiError(405, "method_not_allowed", "method not allowed");
      if (!m) throw notFound("route");
      const { route, params } = m;
      const ctx = { req, params, query: url.searchParams, ...(route.meta.raw ? { raw: await readRaw(req), body: {} } : { body: req.method === "GET" || req.method === "DELETE" ? {} : await readBody(req) }) };
      if (route.meta.auth !== "public") ctx.principal = auth.principal(req);
      const ik = req.method === "POST" && ctx.principal ? idem.key(ctx.principal.id, req) : null;
      const hit = idem.get(ik);
      if (hit) return send(res, hit.status, hit.body, { "Idempotent-Replayed": "true" });
      let out = await route.handler(ctx);
      if (out && typeof out.then === "function") out = await out;
      if (out?.data && typeof out.data.then === "function") out = { ...out, data: await out.data };
      const wrapped = out && typeof out === "object" && Object.keys(out).length === 2 && "status" in out && "body" in out;
      const status = wrapped ? out.status : 200;
      const body = wrapped ? out.body : out;
      idem.set(ik, status, body);
      send(res, status, body);
    } catch (e) {
      const err = e instanceof ApiError ? e : null;
      if (!err) api.log?.(`${req.method} ${url.pathname}: ${e.stack ?? e}`);
      send(res, err?.status ?? 500, { error: { code: err?.code ?? "internal", message: err ? err.message : "internal error", ...(err?.details ? { details: err.details } : {}) } });
    }
  };
  handler.router = r;
  return handler;
}

export { Auth, identityOf, unauthorized };

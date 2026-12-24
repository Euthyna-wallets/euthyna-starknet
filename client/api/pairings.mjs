// Connecting an agent in one step. An owner picks what the agent may do and gets a code; the agent
// runs one command with it (`npx … connect CODE`, or the MCP tool `euthyna_connect`): it makes its
// own key, which never leaves it, and claims the code. Under a role, the claim becomes the proposal
// that gives it the role: the owners approve it like any other, with one signature. With an API key
// (assistant, admin), an owner confirms the agent in the console; the key is made when the agent
// picks it up (only its hash is kept here).
//
// Templates: "payments" (pays the recipients chosen, within a budget), "trading" (swaps on Uniswap
// between the tokens chosen, within a budget), "role" (an existing role): the agent acts alone
// within its rules. "assistant" (read, propose) and "admin" (read, propose, manage): it proposes,
// the owners approve.
import crypto from "node:crypto";
import { ApiError, bad, conflict, forbidden, notFound } from "./http.mjs";
import { newId } from "./store.mjs";
import { isSolana } from "../protocols/solana.mjs";

export const TEMPLATES = {
  payments: { kind: "role", label: "Payments" },
  trading: { kind: "role", label: "Trading" },
  role: { kind: "role", label: "Role" },
  assistant: { kind: "key", label: "Assistant", scopes: ["read", "propose"] },
  admin: { kind: "key", label: "Admin", scopes: ["read", "propose", "manage"] },
};
// No 0/O, 1/I/L: read aloud, typed from a phone.
const ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
export const CODE_LENGTH = 8;
const CODE_MS = 60 * 60_000;
const CLAIMED_MS = 24 * 3600_000;
const sha = (x) => crypto.createHash("sha256").update(String(x)).digest("hex");
export const normalCode = (code) => String(code ?? "").toUpperCase().replace(/[^0-9A-Z]/g, "");
export const showCode = (code) => `${code.slice(0, 4)}-${code.slice(4)}`;
export function newCode() {
  let out = "";
  while (out.length < CODE_LENGTH) for (const b of crypto.randomBytes(16)) if (b < 248 && out.length < CODE_LENGTH) out += ALPHABET[b % ALPHABET.length];
  return out;
}

export class Pairings {
  /** `api`: VaultApi; `auth`: Auth (API keys); `agent`: () => { version, url } of the CLI. */
  constructor({ api, auth, events, agent = () => null, now = () => Date.now() }) {
    Object.assign(this, { api, auth, events, agent, now, store: api.store, tries: new Map() });
  }

  iso(ms = 0) {
    return new Date(this.now() + ms).toISOString();
  }

  /** What a role template makes: the role's spec (checked now, so the agent's claim cannot fail). */
  async specOf(doc, body) {
    const solana = isSolana(body.chain);
    const chain = solana ? String(body.chain) : Number(body.chain ?? Object.keys(this.api.chains)[0]);
    if (!solana && !this.api.chains[chain]) throw bad(`chain ${body.chain} is not served`);
    if (solana && !this.api.solanaApi?.rpc?.[chain]) throw bad(`${chain} is not served`);
    const budget = String(body.budgetUsd ?? "");
    if (!/^\d+(\.\d+)?$/.test(budget) || Number(budget) <= 0) throw bad("budgetUsd: what the agent may spend per period, in USD (above 0)");
    const limits = { budget: { amountUsd: budget, periodDays: Number(body.periodDays ?? 1) }, ...(body.expiresAt ? { expiresAt: body.expiresAt } : {}) };
    const tokens = Array.isArray(body.tokens) && body.tokens.length ? body.tokens.map(String) : null;
    let spec;
    if (body.template === "payments") {
      const recipients = (Array.isArray(body.recipients) ? body.recipients : []).map(String);
      if (!recipients.length) throw bad("recipients: who it may pay (payees pay_… or addresses)");
      spec = { name: body.roleName ?? `${body.name ?? "Agent"} · Payments`, permissions: [{ type: "transfer", chain, tokens: tokens ?? ["USDC"], recipients }], limits };
    } else if (solana) {
      // Trading on Solana: Jupiter on mainnet, Orca's pools on devnet.
      const list = tokens ?? (chain === "solana" ? ["USDC", "SOL"] : ["SOL", "devUSDC"]);
      const permission = chain === "solana" ? { protocol: "jupiter", chain, params: { tokensIn: list, tokensOut: list } } : { protocol: "orca", chain, params: { tokensIn: list } };
      spec = { name: body.roleName ?? `${body.name ?? "Agent"} · Trading`, permissions: [permission], limits };
    } else {
      const list = tokens ?? ["USDC", "ETH"];
      spec = { name: body.roleName ?? `${body.name ?? "Agent"} · Trading`, permissions: [{ protocol: "uniswap", chain, params: { tokensIn: list, tokensOut: list } }], limits };
    }
    // Compiled once here: prices found, tokens known, rules valid.
    const role = { id: "check", vaultId: doc.id, wallet: { index: 0, address: doc.wallets.evm } };
    const draft = await this.api.priced(doc, role, spec);
    this.api.compile(doc, role, draft);
    return spec;
  }

  /** An owner (or, for a role, an admin agent): a code for one agent. The code is shown once. */
  async create(vaultId, body, by, { owner }) {
    const doc = this.api.vault(vaultId);
    const t = TEMPLATES[body.template];
    if (!t) throw bad(`template: ${Object.keys(TEMPLATES).join(", ")}`);
    if (t.kind === "key" && !owner) throw forbidden("only an owner gives an API key");
    const name = String(body.name ?? "").trim().slice(0, 60) || `${t.label} agent`;
    let setup = {};
    if (body.template === "role") {
      const role = this.api.role(doc.id, body.role);
      if (!role.live && !role.draft) throw bad("this role has no rules yet");
      setup = { roleId: role.id };
    } else if (t.kind === "role") setup = { spec: await this.specOf(doc, { ...body, name }) };
    else setup = { scopes: t.scopes, expiresInDays: body.expiresInDays === undefined ? 90 : Number(body.expiresInDays) || null };
    const code = newCode();
    const p = { id: newId("pair"), vaultId: doc.id, codeHash: sha(code), template: body.template, name, setup, status: "open", agent: null, pollHash: null, memberId: null, proposalId: null, roleId: setup.roleId ?? null, madeRole: false, apiKeyId: null, createdBy: by, createdAt: this.iso(), expiresAt: this.iso(CODE_MS) };
    this.store.put("pairings", p);
    const cli = this.agent();
    const shown = showCode(code);
    return { pairing: this.view(p), code: shown, command: cli ? `npx -y ${cli.url} connect ${shown}` : null };
  }

  /** Brings a pairing up to date: expired codes, the owners' decision, the member on chain. */
  refresh(p) {
    let patch = null;
    if (["open", "claimed"].includes(p.status) && Date.parse(p.expiresAt) < this.now()) patch = { status: "expired" };
    if (p.status === "approving") {
      let prop = this.api.shielded.proposals.get(String(p.proposalId));
      while (prop?.replacedBy) prop = this.api.shielded.proposals.get(String(prop.replacedBy));
      const m = p.memberId ? this.store.get("members", p.memberId) : null;
      // The account moved on meanwhile: the owners approve the proposal that replaced it.
      if (prop && prop.id !== p.proposalId) this.store.update("pairings", p.id, { proposalId: prop.id });
      if (m?.status === "active") patch = { status: "active", activeAt: this.iso() };
      else if (!prop || prop.status === "cancelled" || (prop.status === "stale" && !prop.replacedBy) || prop.status === "failed") {
        patch = { status: "refused" };
        this.undo(p);
      }
    }
    if (!patch) return p;
    this.store.update("pairings", p.id, patch);
    if (patch.status === "active") this.events.emit(p.vaultId, "agent.connected", { pairing: p.id, member: p.memberId, apiKey: p.apiKeyId, name: p.agent?.name ?? p.name });
    return this.store.get("pairings", p.id);
  }

  /** A refused agent leaves nothing behind: its pending member, the role made for it. */
  undo(p) {
    if (p.memberId) {
      const m = this.store.get("members", p.memberId);
      if (m && m.status === "pending") this.store.update("members", m.id, { status: "removed" });
    }
    if (p.madeRole && p.roleId && !this.api.members(p.vaultId, { role: p.roleId }).some((m) => m.status !== "removed")) this.store.update("roles", p.roleId, { status: "deleted" });
  }

  get(vaultId, id) {
    const p = this.store.get("pairings", id);
    if (!p || p.vaultId !== vaultId) throw notFound("pairing");
    return this.refresh(p);
  }

  list(vaultId) {
    return this.store.list("pairings", (p) => p.vaultId === vaultId).map((p) => this.view(this.refresh(p)));
  }

  view(p) {
    const role = p.roleId ? this.store.get("roles", p.roleId) : null;
    return {
      id: p.id, template: p.template, name: p.name, status: p.status, createdAt: p.createdAt, expiresAt: ["open", "claimed"].includes(p.status) ? p.expiresAt : null,
      agent: p.agent ? { name: p.agent.name, publicKey: p.agent.publicKey, client: p.agent.client, claimedAt: p.agent.claimedAt } : null,
      role: role ? { id: role.id, name: role.name } : p.setup?.spec ? { id: null, name: p.setup.spec.name } : null,
      scopes: p.setup?.scopes ?? null, memberId: p.memberId, proposalId: p.proposalId, apiKeyId: p.apiKeyId,
    };
  }

  /** The agent, with the code: its name and public key (a Stark key: it signs its own requests). */
  async claim(body, ip) {
    const now = this.now();
    const seen = (this.tries.get(ip) ?? []).filter((t) => t > now - 600_000);
    this.failed = (this.failed ?? []).filter((t) => t > now - 600_000);
    // Per address, and for everyone (an address can be faked around the proxy): guessing stays hopeless.
    if (seen.length >= 20 || this.failed.length >= 500) throw new ApiError(429, "too_many_tries", "too many codes tried: wait 10 minutes");
    this.tries.set(ip, [...seen, now]);
    if (this.tries.size > 10_000) this.tries.clear();
    const code = normalCode(body.code);
    const p = code.length === CODE_LENGTH ? this.store.list("pairings", (x) => x.codeHash === sha(code))[0] : null;
    if (!p || this.refresh(p).status !== "open") {
      this.failed.push(now);
      throw notFound("code (wrong, used or expired: ask for a new one)");
    }
    const t = TEMPLATES[p.template];
    let publicKey = null;
    if (body.publicKey !== undefined || t.kind === "role") {
      try {
        publicKey = `0x${BigInt(body.publicKey).toString(16)}`;
      } catch {
        throw bad("publicKey: the agent's Stark public key (0x…)");
      }
    }
    const secret = `eps_${crypto.randomBytes(24).toString("base64url")}`;
    const agent = { name: String(body.name ?? "").trim().slice(0, 60) || p.name, publicKey, client: String(body.client ?? "").slice(0, 80) || null, claimedAt: this.iso() };
    const patch = { agent, pollHash: sha(secret), status: t.kind === "role" ? "approving" : "claimed", expiresAt: this.iso(CLAIMED_MS) };
    if (t.kind === "role") {
      const doc = this.api.vault(p.vaultId);
      let roleId = p.roleId;
      if (!roleId) {
        const role = await this.api.createRole(doc.id, p.setup.spec, p.createdBy);
        await this.api.publishRole(doc.id, role.id, p.createdBy);
        roleId = role.id;
        patch.madeRole = true;
      }
      try {
        const out = await this.api.addMember(doc.id, roleId, { name: agent.name, kind: "agent", publicKey }, p.createdBy);
        Object.assign(patch, { roleId, memberId: out.member.id, proposalId: out.proposal.id });
      } catch (e) {
        if (patch.madeRole) this.store.update("roles", roleId, { status: "deleted" });
        throw e;
      }
    }
    this.store.update("pairings", p.id, patch);
    this.events.emit(p.vaultId, "agent.claimed", { pairing: p.id, name: agent.name, proposal: patch.proposalId ?? null });
    const doc = this.store.get("vaults", p.vaultId);
    return { id: p.id, secret, status: patch.status, template: p.template, account: doc?.name ?? null, ...this.next(patch.status, t) };
  }

  next(status, t) {
    const say = {
      open: "Not claimed yet.",
      claimed: "Waiting for an owner to confirm this agent in the console.",
      approving: "Waiting for the owners to approve this agent's role in the console (one signature).",
      accepted: "Confirmed: the agent picks up its key now.",
      active: t.kind === "role" ? "Active: the agent acts under its role." : "Active.",
      refused: "Refused by the owners.",
      expired: "Expired: ask for a new code.",
      cancelled: "Cancelled.",
    };
    return { next: say[status] ?? status };
  }

  /** An owner confirms an agent that asks for an API key. */
  accept(vaultId, id) {
    const p = this.get(vaultId, id);
    if (TEMPLATES[p.template].kind !== "key") throw conflict("an agent under a role is approved with its proposal");
    if (p.status !== "claimed") throw conflict(`this agent is ${p.status}`);
    this.store.update("pairings", p.id, { status: "accepted", acceptedAt: this.iso() });
    return this.view(this.store.get("pairings", p.id));
  }

  /** Refused or withdrawn by the account: the code dies, a waiting proposal is cancelled. */
  async cancel(vaultId, id, by) {
    const p = this.get(vaultId, id);
    if (["active", "refused", "expired", "cancelled"].includes(p.status)) throw conflict(`this agent is ${p.status}`);
    if (p.status === "approving" && p.proposalId) await Promise.resolve(this.api.cancel(vaultId, p.proposalId, by)).catch(() => null);
    this.undo(p);
    this.store.update("pairings", p.id, { status: "cancelled" });
    return this.view(this.store.get("pairings", p.id));
  }

  /** The agent polls with its secret. Its API key is made (and shown) once, at the first poll after
   *  an owner confirmed it. */
  status(id, secret) {
    const raw = this.store.get("pairings", id);
    if (!raw || !raw.pollHash || raw.pollHash !== sha(secret)) throw notFound("pairing");
    const p = this.refresh(raw);
    const t = TEMPLATES[p.template];
    const doc = this.store.get("vaults", p.vaultId);
    const out = { id: p.id, status: p.status, template: p.template, account: doc?.name ?? null };
    if (p.status === "accepted" && !p.apiKeyId) {
      const days = p.setup.expiresInDays;
      const k = this.auth.createKey({ vaultId: p.vaultId, name: `${p.agent?.name ?? p.name} (agent)`, scopes: p.setup.scopes, expiresAt: days ? this.iso(days * 86_400_000) : null, createdBy: p.createdBy });
      this.store.update("pairings", p.id, { status: "active", apiKeyId: k.key.id, activeAt: this.iso() });
      this.events.emit(p.vaultId, "api_key.created", { key: k.key.id });
      this.events.emit(p.vaultId, "agent.connected", { pairing: p.id, apiKey: k.key.id, name: p.agent?.name ?? p.name });
      Object.assign(out, { status: "active", apiKey: k.secret, vault: p.vaultId, scopes: p.setup.scopes });
    } else if (t.kind === "key" && p.status === "active") Object.assign(out, { vault: p.vaultId, scopes: p.setup.scopes, apiKeyId: p.apiKeyId });
    if (t.kind === "role" && p.memberId) {
      const m = this.store.get("members", p.memberId);
      const role = this.store.get("roles", p.roleId);
      out.member = m ? { id: m.id, status: m.status, role: role?.name ?? null } : null;
    }
    return { ...out, ...this.next(out.status, t) };
  }
}

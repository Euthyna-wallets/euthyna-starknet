// JavaScript client of the Euthyna API (Node 18+ and browsers). Owners, servers and agents:
//
//   // a server with an API key
//   const eu = new EuthynaClient({ baseUrl, apiKey: "eu_live_…" });
//   const p = await eu.proposals(vault).create({ type: "transfer", chain: 8453, asset: "USDC", amount: "2000", to: "pay_…" });
//   await eu.proposals(vault).approve(p.id, ownerAccount);       // viem account: signs the digest
//
//   // an owner in a browser or a script
//   const eu = await EuthynaClient.signIn({ baseUrl, account });  // { address, signMessage }
//
//   // an agent: its API key and its own key
//   const agent = new EuthynaClient({ baseUrl, apiKey, memberKey: "0x…" });
//   const r = await agent.member.send({ type: "transfer", chain: 8453, asset: "USDC", amount: "50", to: "pay_…" });
//   await agent.member.wait(r.id);                                // executed | refused | failed
import { ec, hash } from "starknet";
import { decodeFunctionData, encodeFunctionData, erc20Abi, keccak256, parseAbiItem, parseUnits } from "viem";
import { roleRequestHash } from "../gate.mjs";
import { payloadTargets } from "../role_payloads.mjs";
import { checkApproval } from "../verify.mjs";
import { decodeMessage } from "./solana.mjs";
import { MARINADE, MINTS, ORCA, PROGRAMS, SOLANA_TOKENS, anchorDiscriminator, ataAddress, jupiterRoute, nonceAddress } from "../protocols/solana.mjs";
import { hexToBytes } from "../bytes.mjs";

export class EuthynaError extends Error {
  constructor(status, body) {
    super(body?.error?.message ?? `HTTP ${status}`);
    Object.assign(this, { status, code: body?.error?.code ?? "http_error", body });
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const q = (params = {}) => {
  const s = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined && v !== null).map(([k, v]) => [k, String(v)])).toString();
  return s ? `?${s}` : "";
};

/** A member's key (Stark curve): the private key stays with the member. */
export function generateMemberKey() {
  const privateKey = `0x${Array.from(ec.starkCurve.utils.randomPrivateKey(), (b) => b.toString(16).padStart(2, "0")).join("")}`;
  return { privateKey, publicKey: ec.starkCurve.getStarkKey(privateKey) };
}

/** A person's member key from one signature of their wallet (nothing new to keep). */
export const MEMBER_KEY_MESSAGE = "Euthyna: my member key (v1). Sign only on app.euthyna.io.";
export function memberKeyFromSignature(signatureHex) {
  const privateKey = `0x${(BigInt(hash.starknetKeccak(signatureHex)) % ec.starkCurve.CURVE.n).toString(16)}`;
  return { privateKey, publicKey: ec.starkCurve.getStarkKey(privateKey) };
}

/** Stark signature `{ r, s }` of a felt (hex). */
export function signStark(privateKey, felt) {
  const sig = ec.starkCurve.sign(`0x${BigInt(felt).toString(16)}`, privateKey);
  return { r: `0x${sig.r.toString(16)}`, s: `0x${sig.s.toString(16)}` };
}

/** A member signs what it asked for, not what it is told: the hash is computed here from the
 *  transaction the service built, and the transaction compared with the intent. `about`: { chainId,
 *  gate, leaf } of the role (`member.me()`). Returns the hash to sign. */
export function requestHash(intent, r, about) {
  const t = r.transaction;
  const tx = { ...t, value: BigInt(t.value), gas: BigInt(t.gas), maxFeePerGas: BigInt(t.maxFeePerGas), maxPriorityFeePerGas: BigInt(t.maxPriorityFeePerGas) };
  const wrong = (what) => { throw new Error(`the service built another transaction than asked (${what}): not signed`); };
  const low = (x) => String(x ?? "").toLowerCase();
  const isAddress = (x) => /^0x[0-9a-fA-F]{40}$/.test(String(x));
  if (Number(tx.chainId) !== Number(intent.chain ?? intent.transaction?.chainId ?? tx.chainId)) wrong("network");
  if (intent.type === "call") {
    if (low(tx.to) !== low(intent.to)) wrong("contract");
    const fn = intent.function ? parseAbiItem(`function ${intent.function.replace(/^function\s+/, "")}`) : null;
    if (low(tx.data) !== low(fn ? encodeFunctionData({ abi: [fn], functionName: fn.name, args: intent.args ?? [] }) : intent.data)) wrong("call");
    if (tx.value !== BigInt(intent.valueRaw ?? parseUnits(String(intent.value ?? 0), 18))) wrong("value");
  }
  if (intent.type === "transfer") {
    const token = tx.data !== "0x";
    const { args: [to, amount] } = token ? decodeFunctionData({ abi: erc20Abi, data: tx.data }) : { args: [tx.to, tx.value] };
    if (isAddress(intent.to) && low(to) !== low(intent.to)) wrong("recipient");
    if (isAddress(intent.asset) && low(tx.to) !== low(intent.asset)) wrong("token");
    if (token && tx.value !== 0n) wrong("value");
    const asked = intent.amountRaw !== undefined ? BigInt(intent.amountRaw) : !token ? parseUnits(String(intent.amount), 18) : null;
    if (asked !== null && asked !== amount) wrong("amount");
  }
  const digest = roleRequestHash({ chainId: about.chainId, gate: about.gate, leaf: about.leaf, payloadHash: payloadTargets({ evm: tx }).digest });
  if (BigInt(r.signingHash) !== digest) wrong("hash");
  return `0x${digest.toString(16)}`;
}

const anchorHex = (data) => Array.from(data.slice(0, 8), (b) => b.toString(16).padStart(2, "0")).join("");
/** An instruction that only touches the role's own accounts: its token accounts created, its SOL
 *  wrapped in its own account, synced, closed back to it. */
function ownSupport(i, me) {
  const wsol = ataAddress(me, MINTS.SOL);
  if (i.program === PROGRAMS.ata) return i.accounts[0] === me && i.accounts[2] === me && i.data[0] === 1;
  if (i.program === PROGRAMS.system) return i.data[0] === 2 && i.accounts[0] === me && i.accounts[1] === wsol;
  if (i.program === PROGRAMS.token) return (i.data[0] === 17 && i.accounts[0] === wsol) || (i.data[0] === 9 && i.accounts[0] === wsol && i.accounts[1] === me && i.accounts[2] === me);
  return false;
}

/** The same, for a Solana request: the message the service built is read here, its instructions
 *  compared with the intent (the role's wallet pays and signs alone, its durable nonce comes first,
 *  the amount, the recipient's or its own token account), and the hash computed over it.
 *  `about.solanaWallets`: the role's wallets, { cluster: base58 }. */
export function solanaRequestHash(intent, r, about) {
  const wrong = (what) => { throw new Error(`the service built another transaction than asked (${what}): not signed`); };
  const cluster = r.solana.cluster;
  const me = about.solanaWallets?.[cluster];
  if (!me) wrong("this role has no wallet there");
  const m = decodeMessage(hexToBytes(r.solana.message));
  if (m.keys[0] !== me || m.signatures !== 1) wrong("who pays and signs");
  const list = m.instructions.filter((i) => i.program !== PROGRAMS.computeBudget);
  const system = (i, kind) => i?.program === PROGRAMS.system && i.data[0] === kind && i.data[1] === 0 && i.data[2] === 0 && i.data[3] === 0;
  const le = (d, at) => { let v = 0n; for (let j = 7; j >= 0; j--) v = v * 256n + BigInt(d[at + j]); return v; };
  const units = (text, decimals) => parseUnits(String(text), decimals);
  const mintOf = (asset) => SOLANA_TOKENS[cluster]?.[asset]?.address ?? asset;
  if (r.solana.setup) {
    const [create, init] = list;
    if (list.length !== 2 || !system(create, 3) || !system(init, 6) || create.accounts[0] !== me || create.accounts[1] !== nonceAddress(me) || init.accounts[0] !== nonceAddress(me)) wrong("the durable nonce");
  } else {
    const [advance, ...rest] = list;
    if (!system(advance, 4) || advance.accounts[0] !== nonceAddress(me) || advance.accounts[2] !== me) wrong("the durable nonce");
    if (intent.type === "transfer") {
      const asset = intent.asset ?? "SOL";
      const last = rest.at(-1);
      const before = rest.slice(0, -1);
      if (asset === "SOL") {
        if (before.length || !system(last, 2) || last.accounts[0] !== me || last.accounts[1] !== intent.to || le(last.data, 4) !== units(intent.amount, 9)) wrong("the transfer");
      } else {
        const t = SOLANA_TOKENS[cluster]?.[asset];
        const mint = mintOf(asset);
        if (last?.program !== PROGRAMS.token || last.data[0] !== 12 || last.accounts[0] !== ataAddress(me, mint) || last.accounts[1] !== mint || last.accounts[2] !== ataAddress(intent.to, mint) || last.accounts[3] !== me) wrong("the transfer");
        if (t && le(last.data, 1) !== units(intent.amount, t.decimals)) wrong("the amount");
        if (before.some((i) => i.program !== PROGRAMS.ata || i.accounts[0] !== me || i.accounts[2] !== intent.to)) wrong("an extra instruction");
      }
    } else if (intent.type === "swap" && (intent.protocol === "orca" || cluster !== "solana")) {
      // Orca: the role's own token accounts on both sides, exact input, the amount asked.
      const swap = rest.find((i) => i.program === ORCA.program);
      if (!swap || anchorHex(swap.data) !== anchorDiscriminator("swap")) wrong("the swap");
      const sell = mintOf(intent.sell);
      const buy = mintOf(intent.buy);
      const [authority, ownA, ownB] = [swap.accounts[1], swap.accounts[3], swap.accounts[5]];
      const mine = (a) => a === ataAddress(me, sell) || a === ataAddress(me, buy);
      if (authority !== me || !mine(ownA) || !mine(ownB) || ownA === ownB) wrong("the swap's accounts");
      const aToB = ownA === ataAddress(me, sell);
      if (swap.data[40] !== 1 || swap.data[41] !== (aToB ? 1 : 0)) wrong("the swap's direction");
      const t = SOLANA_TOKENS[cluster]?.[intent.sell];
      if (t && le(swap.data, 8) !== units(intent.amount, t.decimals)) wrong("the amount sold");
      if (rest.some((i) => i !== swap && !ownSupport(i, me))) wrong("an extra instruction");
    } else if (intent.type === "stake" || intent.type === "unstake") {
      // Marinade: mSOL in the role's own account, SOL from (or back to) its wallet.
      const m2 = rest.find((i) => i.program === MARINADE.program);
      const own = ataAddress(me, MARINADE.msolMint);
      const stake = intent.type === "stake";
      if (!m2 || anchorHex(m2.data) !== anchorDiscriminator(stake ? "deposit" : "liquid_unstake") || m2.accounts[0] !== MARINADE.state) wrong(`the ${intent.type}`);
      if (stake ? m2.accounts[6] !== me || m2.accounts[7] !== own : m2.accounts[5] !== own || m2.accounts[6] !== me || m2.accounts[7] !== me) wrong(`the ${intent.type}'s accounts`);
      if (le(m2.data, 8) !== units(intent.amount, 9)) wrong("the amount");
      if (rest.some((i) => i !== m2 && !ownSupport(i, me))) wrong("an extra instruction");
    } else if (intent.type === "swap") {
      // Jupiter: one route, read as its program reads it (one step, nothing after the fee byte).
      const routes = rest.filter((i) => i.program === PROGRAMS.jupiter);
      const plan = routes.length === 1 ? jupiterRoute(routes[0].data) : null;
      if (!plan) wrong("the swap");
      const route = routes[0];
      const sell = mintOf(intent.sell);
      const buy = mintOf(intent.buy);
      if (route.accounts[1] !== me || route.accounts[2] !== ataAddress(me, sell) || route.accounts[3] !== ataAddress(me, buy) || ![ataAddress(me, buy), PROGRAMS.jupiter].includes(route.accounts[4])) wrong("the swap's accounts");
      if (route.accounts[6] !== PROGRAMS.jupiter || plan.feeBps !== 0) wrong("a platform fee");
      const t = SOLANA_TOKENS[cluster]?.[intent.sell];
      if (t && plan.inAmount !== units(intent.amount, t.decimals)) wrong("the amount sold");
      if (rest.some((i) => i !== route && !ownSupport(i, me))) wrong("an extra instruction");
    } else wrong(intent.type);
  }
  const hash = roleRequestHash({ chainId: about.chainId, gate: about.gate, leaf: about.leaf, payloadHash: BigInt(keccak256(r.solana.message)) });
  if (BigInt(r.signingHash) !== hash) wrong("hash");
  return `0x${hash.toString(16)}`;
}

export class EuthynaClient {
  /** `apiKey` or `token`; `memberKey`: the member's private key (agents; enough on its own: it
   *  signs in by itself); `member`: which membership (several roles under one key). */
  constructor({ baseUrl = "https://api.euthyna.io", apiKey, token, memberKey, member, fetch: f } = {}) {
    Object.assign(this, { baseUrl: baseUrl.replace(/\/$/, ""), apiKey, token, memberKey, memberId: member, fetchFn: f ?? globalThis.fetch.bind(globalThis) });
    this.member = memberApi(this);
  }

  /** The same member key, acting under one of its roles (`mem_…`). */
  as(member) {
    const c = new EuthynaClient({ baseUrl: this.baseUrl, apiKey: this.apiKey, token: this.token, memberKey: this.memberKey, member, fetch: this.fetchFn });
    c.ownToken = this.ownToken;
    return c;
  }

  /** Owner sign-in: `account` = { address, signMessage({ message }) } (viem account or wallet client). */
  static async signIn({ baseUrl, account, fetch: f }) {
    const c = new EuthynaClient({ baseUrl, fetch: f });
    const { message } = await c.request("POST", "/v1/auth/challenge", { address: account.address });
    const signature = await account.signMessage({ message });
    const { token } = await c.request("POST", "/v1/auth/token", { message, signature });
    c.token = token;
    return c;
  }

  /** Member sign-in with its key (a person in the console, or an agent without API key). */
  static async signInMember({ baseUrl, memberKey, member, fetch: f }) {
    const c = new EuthynaClient({ baseUrl, memberKey, member, fetch: f });
    const { message, messageHash } = await c.request("POST", "/v1/auth/challenge", { starkKey: ec.starkCurve.getStarkKey(memberKey) });
    const { token } = await c.request("POST", "/v1/auth/token", { message, signature: signStark(memberKey, messageHash) });
    c.token = token;
    c.ownToken = true;
    return c;
  }

  /** A session from the member's key, renewed when it expires. */
  async memberSession() {
    this.signingIn ??= EuthynaClient.signInMember({ baseUrl: this.baseUrl, memberKey: this.memberKey, fetch: this.fetchFn }).then((c) => {
      this.token = c.token;
      this.ownToken = true;
    }).finally(() => { this.signingIn = null; });
    return this.signingIn;
  }

  async request(method, path, body, opts = {}) {
    if (this.memberKey && !this.apiKey && !this.token && !path.startsWith("/v1/auth/")) await this.memberSession();
    try {
      return await this.send(method, path, body, opts);
    } catch (e) {
      if (e.status !== 401 || !this.ownToken || path.startsWith("/v1/auth/")) throw e;
      this.token = null;
      await this.memberSession();
      return this.send(method, path, body, opts);
    }
  }

  async send(method, path, body, { idempotencyKey } = {}) {
    const headers = { "content-type": "application/json" };
    const bearer = this.token ?? this.apiKey;
    if (bearer) headers.authorization = `Bearer ${bearer}`;
    if (this.memberId) headers["euthyna-member"] = this.memberId;
    if (idempotencyKey) headers["idempotency-key"] = idempotencyKey;
    const res = await this.fetchFn(`${this.baseUrl}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    const out = text ? JSON.parse(text) : null;
    if (!res.ok) throw new EuthynaError(res.status, out);
    return out;
  }

  get = (p) => this.request("GET", p);
  post = (p, b, o) => this.request("POST", p, b ?? {}, o);
  patch = (p, b) => this.request("PATCH", p, b);
  del = (p) => this.request("DELETE", p);

  me() {
    return this.get("/v1/me");
  }
  chains() {
    return this.get("/v1/chains");
  }
  protocols() {
    return this.get("/v1/protocols");
  }

  get vaults() {
    return {
      list: () => this.get("/v1/vaults"),
      create: (body) => this.post("/v1/vaults", body),
      get: (id) => this.get(`/v1/vaults/${id}`),
      update: (id, body) => this.patch(`/v1/vaults/${id}`, body),
      balances: (id, chain) => this.get(`/v1/vaults/${id}/balances${q({ chain })}`),
      addBoxKey: (id, boxKey) => this.post(`/v1/vaults/${id}/box-keys`, { boxKey }),
    };
  }

  /** Connecting agents with a code (pairings): the owner's side. */
  pairings(vault) {
    const base = `/v1/vaults/${vault}/pairings`;
    return {
      create: (body) => this.post(base, body),
      list: () => this.get(base),
      get: (id) => this.get(`${base}/${id}`),
      accept: (id) => this.post(`${base}/${id}/accept`),
      cancel: (id) => this.post(`${base}/${id}/cancel`),
    };
  }

  proposals(vault) {
    const base = `/v1/vaults/${vault}/proposals`;
    const api = {
      list: (params) => this.get(`${base}${q(params)}`),
      create: (intent, opts) => this.post(base, intent, opts),
      get: (id) => this.get(`${base}/${id}`),
      /** What it does, in words, and why the owners are asked. */
      explain: (id) => this.get(`${base}/${id}/explanation`),
      /** All an approval commits to: for `checkApproval` (verify.mjs). */
      signing: (id) => this.get(`${base}/${id}/signing`),
      /** `account`: the owner's signer ({ address, signTypedData } or { address, signMessage }, as a
       *  viem account). What it signs is computed here, from the action itself. `pinned`: { chainId,
       *  contract } to check against (Starknet's chain and the vaults contract). */
      approve: async (id, account, pinned = {}) => {
        const [p, signing] = await Promise.all([api.get(id), api.signing(id)]);
        const chainId = pinned.chainId ?? signing.chainId;
        const { ok, problems, digest, typedData } = checkApproval({ signing, vault, chainId: typeof chainId === "object" ? chainId.$n : chainId, contract: pinned.contract ?? signing.contract?.$n ?? signing.contract, shown: { ...p, message: p.details?.message } });
        if (!ok) throw new Error(`not signed: ${problems.join(" ")}`);
        const signature = account.signTypedData ? await account.signTypedData(typedData) : await account.signMessage({ message: { raw: digest } });
        return this.post(`${base}/${id}/approvals`, { address: account.address, signature, ...(account.signTypedData ? { typed: true } : {}) });
      },
      addApproval: (id, address, signature) => this.post(`${base}/${id}/approvals`, { address, signature }),
      cancel: (id) => this.post(`${base}/${id}/cancel`),
      retry: (id) => this.post(`${base}/${id}/retry`),
      /** Polls until the proposal reaches one of `until` (default: done or dead). */
      wait: async (id, { until = ["published", "failed", "cancelled", "stale"], broadcast = true, timeoutMs = 900_000, everyMs = 4000 } = {}) => {
        const end = Date.now() + timeoutMs;
        for (;;) {
          const p = await api.get(id);
          const done = until.includes(p.status) && (!broadcast || p.status !== "published" || !p.result || p.result.status !== "signing");
          if (done) return p;
          if (Date.now() > end) throw new Error(`proposal ${id} still ${p.status}`);
          await sleep(everyMs);
        }
      },
    };
    return api;
  }

  owners(vault) {
    return {
      change: (body) => this.post(`/v1/vaults/${vault}/owners/changes`, body),
      /** `what`: "change" (the owners') or "recovery" (the guardians'); default: the one that waits. */
      cancelChange: (what) => this.post(`/v1/vaults/${vault}/owners/changes/cancel`, what ? { what } : {}),
      recover: (body) => this.post(`/v1/vaults/${vault}/recovery`, body),
    };
  }

  roles(vault) {
    const base = `/v1/vaults/${vault}/roles`;
    return {
      list: () => this.get(base),
      create: (spec) => this.post(base, spec),
      get: (id) => this.get(`${base}/${id}`),
      update: (id, spec) => this.patch(`${base}/${id}`, spec),
      delete: (id) => this.del(`${base}/${id}`),
      publish: (id) => this.post(`${base}/${id}/publish`),
      simulate: (id, body) => this.post(`${base}/${id}/simulate`, body),
    };
  }

  members(vault) {
    const base = `/v1/vaults/${vault}/members`;
    return {
      list: () => this.get(base),
      get: (id) => this.get(`${base}/${id}`),
      /** Gives `role` to a new member. Without `publicKey`, a key is generated here and returned
       *  (`privateKey`: hand it to the agent; the API never sees it). */
      add: async (role, { name, kind = "agent", publicKey, apiKey } = {}) => {
        const key = publicKey ? null : generateMemberKey();
        const out = await this.post(`/v1/vaults/${vault}/roles/${role}/members`, { name, kind, publicKey: publicKey ?? key.publicKey, ...(apiKey ? { apiKey } : {}) });
        return key ? { ...out, privateKey: key.privateKey } : out;
      },
      remove: (id) => this.del(`${base}/${id}`),
      pause: (id) => this.post(`${base}/${id}/pause`),
      resume: (id) => this.post(`${base}/${id}/resume`),
      requests: (member) => this.get(`/v1/vaults/${vault}/requests${q({ member })}`),
    };
  }

  payees(vault) {
    const base = `/v1/vaults/${vault}/payees`;
    return { list: () => this.get(base), create: (b) => this.post(base, b), update: (id, b) => this.patch(`${base}/${id}`, b), delete: (id) => this.del(`${base}/${id}`), confirm: (id) => this.post(`${base}/${id}/confirm`), reject: (id) => this.post(`${base}/${id}/reject`) };
  }

  /** Payments, swaps and calls of the account, one line each, latest first. */
  transactions(vault, params) {
    return this.get(`/v1/vaults/${vault}/transactions${q(params)}`);
  }

  events(vault, params) {
    return this.get(`/v1/vaults/${vault}/events${q(params)}`);
  }

  apiKeys(vault) {
    const base = `/v1/vaults/${vault}/api-keys`;
    return { list: () => this.get(base), create: (b) => this.post(base, b), revoke: (id) => this.del(`${base}/${id}`) };
  }

  webhooks(vault) {
    const base = `/v1/vaults/${vault}/webhooks`;
    return { list: () => this.get(base), create: (b) => this.post(base, b), delete: (id) => this.del(`${base}/${id}`), test: (id) => this.post(`${base}/${id}/test`), deliveries: (id) => this.get(`${base}/${id}/deliveries`) };
  }
}

function memberApi(c) {
  /** What the member's requests are bound to (its role's leaf; it changes when the owners change the
   *  role), and its role's Solana wallets. */
  const about = async () => {
    const me = await c.get("/v1/member");
    return { ...me.signing, solanaWallets: me.member?.solanaWallets ?? {} };
  };
  const signed = async (intents, reqs) => {
    const it = await about();
    return reqs.map((r, i) => signStark(c.memberKey, r.solana ? solanaRequestHash(intents[i], r, it) : requestHash(intents[i], r, it)));
  };
  const api = {
    me: () => c.get("/v1/member"),
    /** Every role this key holds: [{ member, role, signing, ... }] (one key, several roles). */
    roles: () => c.get("/v1/member/roles"),
    balances: (chain) => c.get(`/v1/member/balances${q({ chain })}`),
    /** Checks without asking: every check the proof would make. */
    check: (intent) => c.post("/v1/member/requests", { intent, dryRun: true }),
    /** Asks and signs (needs `memberKey`): checked, proved, signed by NEAR, broadcast. */
    send: async (intent, { note, idempotencyKey } = {}) => {
      if (!c.memberKey) throw new Error("memberKey required to sign requests");
      let r = await c.post("/v1/member/requests", { intent, note }, { idempotencyKey });
      // Solana, once per wallet: its durable nonce is created first, then the request asked again.
      if (r.setup && r.status === "awaiting_signature") {
        const s = await c.post(`/v1/member/requests/${r.id}/signature`, (await signed([intent], [r]))[0]);
        const done = await api.wait(s.id, { everyMs: 2000 });
        if (done.status !== "executed") return { ...done, reason: `this wallet's durable nonce: ${done.reason ?? done.status}` };
        for (let i = 0; ; i++) {
          try {
            r = await c.post("/v1/member/requests", { intent, note });
            break;
          } catch (e) {
            if (e.status !== 409 || i > 30) throw e;
            await sleep(2000);
          }
        }
      }
      if (r.status !== "awaiting_signature") return r;
      return c.post(`/v1/member/requests/${r.id}/signature`, (await signed([intent], [r]))[0]);
    },
    sign: (id, signingHash) => c.post(`/v1/member/requests/${id}/signature`, signStark(c.memberKey, signingHash)),
    requests: (params) => c.get(`/v1/member/requests${q(params)}`),
    get: (id) => c.get(`/v1/member/requests/${id}`),
    /** The request's transaction on its chain: { status: pending | success | reverted, transfers }. */
    receipt: (id) => c.get(`/v1/member/requests/${id}/receipt`),
    quoteSwap: (swap) => c.post("/v1/member/swaps/quote", swap),
    /** Several transactions in order, as one: proved together, signed together, sent in order. All
     *  inside the role (`status: "refused"` otherwise, nothing sent). -> { id, status, requests } */
    sendBatch: async (intents, { note, idempotencyKey } = {}) => {
      if (!c.memberKey) throw new Error("memberKey required to sign requests");
      const b = await c.post("/v1/member/batches", { intents, note }, { idempotencyKey });
      if (b.status !== "awaiting_signature") return b;
      return c.post(`/v1/member/batches/${b.id}/signatures`, { signatures: await signed(intents, b.requests) });
    },
    batch: (id) => c.get(`/v1/member/batches/${id}`),
    /** `{ chain, sell: "USDC", buy: "ETH", amount: "100", slippagePercent? }`, start to finish: price,
     *  wrap, approval, swap, unwrap, in one batch. Outside the role nothing is sent, unless
     *  `askOwners` (then step by step, the owners approve what is outside).
     *  `onProgress(state)`: { status, step, steps, quote } after each move. */
    swap: (swap, opts) => runSwap(api, swap, opts),
    wait: async (id, { timeoutMs = 900_000, everyMs = 4000 } = {}) => {
      const end = Date.now() + timeoutMs;
      for (;;) {
        const r = await api.get(id);
        if (["executed", "signed", "refused", "rejected", "failed"].includes(r.status)) return r;
        if (Date.now() > end) throw new Error(`request ${id} still ${r.status}`);
        await sleep(everyMs);
      }
    },
  };
  return api;
}

/** a - b for decimal strings (18 decimals at most). */
const minus = (a, b) => {
  const raw = (x) => { const [i, f = ""] = String(x).split("."); return BigInt(i + f.padEnd(18, "0")); };
  const d = raw(a) - raw(b);
  const t = d.toString().padStart(19, "0");
  return `${t.slice(0, -18)}.${t.slice(-18)}`.replace(/\.?0+$/, "") || "0";
};
const OVER = ["executed", "signed", "refused", "rejected", "failed"];

async function runSwap(api, swap, { note, askOwners = false, onProgress = () => {}, everyMs = 1500, timeoutMs = 86_400_000 } = {}) {
  const quote = await api.quoteSwap(swap);
  const steps = quote.steps.map(({ kind, label }) => ({ kind, label, status: "waiting" }));
  const state = { status: "running", step: null, sell: `${quote.sell.amount} ${quote.sell.symbol}`, buy: `about ${quote.buy.amount} ${quote.buy.symbol}`, chain: quote.chainName, quote, steps };
  const end = (patch) => { Object.assign(state, patch); onProgress(state); return state; };
  if (!quote.enough) return end({ status: "not_enough", reason: `the wallet holds ${quote.sell.balance} ${quote.sell.symbol}` });
  const until = Date.now() + timeoutMs;
  const pause = async (what) => { if (Date.now() > until) throw new Error(`${what}: no answer in time`); await sleep(everyMs); };
  const received = (rc) => rc.transfers.filter((t) => t.direction === "in" && t.token.toLowerCase() === quote.buy.address.toLowerCase()).at(-1);

  // All the steps together: the role takes the whole swap or nothing is sent.
  const batch = await api.sendBatch(quote.steps.map((s) => s.intent), { note: note ?? `Swap ${state.sell} for ${quote.buy.symbol}` });
  if (batch.status !== "refused") {
    try {
      let reqs = batch.requests;
      const show = () => { reqs.forEach((r, i) => { if (steps[i].status !== "done") Object.assign(steps[i], { status: r.status, request: r.id, ...(r.transactionHash ? { transactionHash: r.transactionHash, explorer: r.explorer } : {}) }); }); end({ step: steps.find((x) => x.status !== "done")?.label ?? null }); };
      show();
      while (!reqs.every((r) => OVER.includes(r.status))) {
        await pause("the swap");
        reqs = (await api.batch(batch.id)).requests;
        show();
      }
      const lost = reqs.findIndex((r) => r.status !== "executed");
      if (lost >= 0) throw new Error(`${steps[lost].label}: ${reqs[lost].status} (${reqs[lost].reason ?? reqs[lost].broadcastError ?? "?"})`);
      const receipts = [];
      for (const [i, r] of reqs.entries()) {
        let rc = await api.receipt(r.id);
        while (rc.status === "pending") { await pause(steps[i].label); rc = await api.receipt(r.id); }
        Object.assign(steps[i], { status: rc.status === "success" ? "done" : rc.status });
        if (rc.status !== "success") throw new Error(`${steps[i].label}: the transaction ${rc.status} on ${quote.chainName}`);
        receipts.push(rc);
      }
      const at = Math.max(steps.findIndex((x) => x.kind === "swap"), 0);
      const got = steps[at].kind === "swap" ? received(receipts[at]) : null;
      const total = got?.amount ?? quote.buy.amount;
      const main = reqs[at];
      return end({ status: "done", step: null, bought: `${total} ${quote.buy.symbol}`, ...(got && quote.buy.native ? { asWeth: minus(got.amount, quote.buy.minimum) } : {}), transactionHash: main.transactionHash, explorer: main.explorer });
    } catch (e) {
      return end({ status: "failed", reason: e.message });
    }
  }
  const refused = batch.requests.map((r, i) => ({ step: steps[i].label, reason: r.reason, failed: (r.checks ?? []).filter((x) => !x.ok) })).filter((r) => r.failed.length);
  if (!askOwners) return end({ status: "outside_rules", refused, reason: `outside the role: ${refused.map((r) => `${r.step} (${r.reason})`).join("; ")}` });

  // The owners decide on what is outside: one step after the other.
  const run = async (i, intent) => {
    const step = steps[i];
    for (let attempt = 0; ; attempt++) {
      let r = await api.send(intent, { note: note ?? `${step.label} (swap ${state.sell} -> ${quote.buy.symbol})` });
      for (;;) {
        Object.assign(step, { status: r.status, request: r.id, ...(r.proposalId ? { proposal: r.proposalId } : {}) });
        end({ step: step.label });
        if (OVER.includes(r.status)) break;
        await pause(step.label);
        r = await api.get(r.id);
      }
      // Another transaction of this wallet took its place: again, with the next number.
      if (r.status === "failed" && /nonce/i.test(r.reason ?? "") && attempt < 3) { await sleep(everyMs); continue; }
      if (r.status !== "executed") throw new Error(`${step.label}: ${r.status}${r.reason ?? r.broadcastError ? ` (${r.reason ?? r.broadcastError})` : ""}`);
      let rc = await api.receipt(r.id);
      while (rc.status === "pending") { await pause(step.label); rc = await api.receipt(r.id); }
      Object.assign(step, { status: rc.status === "success" ? "done" : rc.status, transactionHash: r.transactionHash, explorer: r.explorer });
      if (rc.status !== "success") throw new Error(`${step.label}: the transaction ${rc.status} on ${quote.chainName}`);
      end({});
      return { r, rc };
    }
  };
  try {
    let bought = quote.buy.amount;
    let main = null;
    let raw = null;
    for (const [i, s] of quote.steps.entries()) {
      let intent = s.intent;
      // Priced again right before it goes (the steps before it took a minute each).
      if (s.kind === "swap" && i > 0) intent = (await api.quoteSwap({ ...swap, sell: quote.sell.native ? "WETH" : swap.sell })).steps.find((x) => x.kind === "swap").intent;
      // All that the swap really brought.
      if (s.kind === "unwrap" && raw) intent = { ...intent, args: [raw] };
      const { r, rc } = await run(i, intent);
      if (s.kind === "swap") {
        const got = received(rc);
        if (got) { bought = got.amount ?? bought; raw = got.amountRaw; }
      }
      if (s.kind === "swap" || !main) main = r;
    }
    return end({ status: "done", step: null, bought: `${bought} ${quote.buy.symbol}`, transactionHash: main.transactionHash, explorer: main.explorer });
  } catch (e) {
    return end({ status: "failed", reason: e.message });
  }
}

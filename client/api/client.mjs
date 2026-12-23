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

export class EuthynaClient {
  /** `apiKey` or `token`; `memberKey`: the member's private key (agents; enough on its own: it
   *  signs in by itself); `member`: which membership (several roles under one key). */
  constructor({ baseUrl = "https://api.euthyna.io", apiKey, token, memberKey, member, fetch: f } = {}) {
    Object.assign(this, { baseUrl: baseUrl.replace(/\/$/, ""), apiKey, token, memberKey, memberId: member, fetchFn: f ?? globalThis.fetch.bind(globalThis) });
    this.member = memberApi(this);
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

  proposals(vault) {
    const base = `/v1/vaults/${vault}/proposals`;
    const api = {
      list: (params) => this.get(`${base}${q(params)}`),
      create: (intent, opts) => this.post(base, intent, opts),
      get: (id) => this.get(`${base}/${id}`),
      /** What it does, in words, and why the owners are asked. */
      explain: (id) => this.get(`${base}/${id}/explanation`),
      /** `account`: the owner's signer ({ address, signMessage }); signs the proposal's digest. */
      approve: async (id, account) => {
        const p = await api.get(id);
        const signature = await account.signMessage({ message: { raw: p.digest } });
        return this.post(`${base}/${id}/approvals`, { address: account.address, signature });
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
      cancelChange: () => this.post(`/v1/vaults/${vault}/owners/changes/cancel`),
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
  const api = {
    me: () => c.get("/v1/member"),
    balances: (chain) => c.get(`/v1/member/balances${q({ chain })}`),
    /** Checks without asking: every check the proof would make. */
    check: (intent) => c.post("/v1/member/requests", { intent, dryRun: true }),
    /** Asks and signs (needs `memberKey`): checked, proved, signed by NEAR, broadcast. */
    send: async (intent, { note, idempotencyKey } = {}) => {
      if (!c.memberKey) throw new Error("memberKey required to sign requests");
      const r = await c.post("/v1/member/requests", { intent, note }, { idempotencyKey });
      if (r.status !== "awaiting_signature") return r;
      return c.post(`/v1/member/requests/${r.id}/signature`, signStark(c.memberKey, r.signingHash));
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
      return c.post(`/v1/member/batches/${b.id}/signatures`, { signatures: b.requests.map((r) => signStark(c.memberKey, r.signingHash)) });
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

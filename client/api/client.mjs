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
  /** `apiKey` or `token`; `memberKey`: the member's private key (agents); `member`: which
   *  membership (several roles under one key). */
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
    return c;
  }

  async request(method, path, body, { idempotencyKey } = {}) {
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
    return { list: () => this.get(base), create: (b) => this.post(base, b), update: (id, b) => this.patch(`${base}/${id}`, b), delete: (id) => this.del(`${base}/${id}`) };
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

// Who calls the API.
// - Owners (and guardians) sign in with their own key: a challenge signed by their Ethereum wallet
//   (EIP-191), exchanged for a session token. No account, no email: the vault's state says who owns it.
// - Members (agents, employees) sign in the same way with their role key (Stark curve), or use an
//   API key bound to them.
// - Servers use API keys an owner created for one vault, with scopes.
// A session or a key never approves anything: approvals and role requests carry the owner's or the
// member's own signature, checked again inside the proof.
import crypto from "node:crypto";
import { ec, hash } from "starknet";
import { verifyMessage } from "viem";
import { bitcoinAddresses, bitcoinOwnerId, recoverBitcoinSigner } from "../bitcoin_owner.mjs";
import { base58Decode, solanaOwnerId, starknetApprovalTypedData, textDigest, verifySolanaMessage, verifyStarknetWallet } from "../wallet_owners.mjs";
import { forbidden, unauthorized, bad } from "./http.mjs";
import { newId } from "./store.mjs";

export const SCOPES = ["read", "propose", "manage", "agent"];
/** What an owner's session may do on its vaults. */
const OWNER_SCOPES = new Set(["read", "propose", "manage", "owner"]);
const CHALLENGE_TTL = 5 * 60_000;
const SESSION_TTL = 12 * 3600_000;

const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");
const b64u = (s) => Buffer.from(s).toString("base64url");

/** `eth:0x…` (lowercase) or `stark:0x…` (the role key's public key). */
export function identityOf({ address, starkKey, bitcoinAddress, starknetAddress, solanaAddress }) {
  if (solanaAddress) {
    let ok = false;
    try { ok = base58Decode(solanaAddress).length === 32; } catch {}
    if (!ok) throw bad("solanaAddress: a Solana address (base58)");
    return `soladdr:${solanaAddress}`;
  }
  if (starknetAddress) {
    if (!/^0x[0-9a-fA-F]{1,64}$/.test(starknetAddress)) throw bad("starknetAddress: a Starknet account address");
    return `snw:0x${BigInt(starknetAddress).toString(16)}`;
  }
  if (bitcoinAddress) {
    if (!/^(bc1q|tb1q|1|m|n)[0-9A-Za-z]{20,70}$/.test(bitcoinAddress)) throw bad("bitcoinAddress: a native SegWit (bc1q…) or legacy (1…) address");
    return `btcaddr:${bitcoinAddress}`;
  }
  if (address) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(address)) throw bad("address: an Ethereum address");
    return `eth:${address.toLowerCase()}`;
  }
  if (starkKey) return `stark:0x${BigInt(starkKey).toString(16)}`;
  throw bad("give `address` (owner) or `starkKey` (member)");
}

/** Owner entry of a vault config -> identity (Ethereum owners only; passkeys sign in later). */
export const ownerIdentity = (o) => {
  const kind = BigInt(o.kind);
  if (kind === 1n) return `eth:0x${BigInt(o.id).toString(16).padStart(40, "0")}`;
  if (kind === 4n) return `btc:0x${BigInt(o.id).toString(16)}`;
  if (kind === 3n) return `email:0x${BigInt(o.id).toString(16)}`;
  if (kind === 5n) return `snw:0x${BigInt(o.id).toString(16)}`;
  if (kind === 6n) return `sol:0x${BigInt(o.id).toString(16)}`;
  return `kind${kind}:0x${BigInt(o.id).toString(16)}`;
};

/** Stark signature check from the x-only public key (either y). */
export function verifyStark(publicKey, msgHash, { r, s }) {
  const x = BigInt(publicKey).toString(16).padStart(64, "0");
  const sig = new ec.starkCurve.Signature(BigInt(r), BigInt(s));
  return ["02", "03"].some((p) => {
    try {
      return ec.starkCurve.verify(sig, BigInt(msgHash).toString(16), p + x);
    } catch {
      return false;
    }
  });
}

/** The felt a member's key signs for a text (sign-in challenges). */
export const starkMessageHash = (text) => BigInt(hash.starknetKeccak(text));

export class Auth {
  /** `starknet`: { rpcUrl, chainId } or { verify(account, digest, signature) }, for Starknet wallets. */
  constructor({ store, secret, starknet = null, now = () => Date.now() }) {
    this.store = store;
    this.starknet = starknet;
    this.secret = secret ? Buffer.from(secret) : crypto.randomBytes(32);
    this.now = now;
    this.challenges = new Map();
  }

  challenge(body) {
    const identity = identityOf(body);
    const nonce = crypto.randomBytes(16).toString("hex");
    const issued = new Date(this.now());
    const expires = new Date(this.now() + CHALLENGE_TTL);
    const message = ["Euthyna API sign-in", `Identity: ${identity}`, `Nonce: ${nonce}`, `Issued: ${issued.toISOString()}`, `Expires: ${expires.toISOString()}`].join("\n");
    this.challenges.set(nonce, { identity, message, expires: expires.getTime() });
    for (const [k, c] of this.challenges) if (c.expires < this.now()) this.challenges.delete(k);
    return { message, expiresAt: expires.toISOString(), ...(identity.startsWith("stark:") ? { messageHash: `0x${starkMessageHash(message).toString(16)}` } : {}), ...(identity.startsWith("snw:") ? { typedData: starknetApprovalTypedData(textDigest(message), this.starknet?.chainId ?? "SN_SEPOLIA") } : {}) };
  }

  /** `{ message, signature }`: hex EIP-191 signature, or `{ r, s }` for a role key. */
  async token({ message, signature }) {
    const nonce = /Nonce: ([0-9a-f]+)/.exec(message ?? "")?.[1];
    const c = nonce && this.challenges.get(nonce);
    if (!c || c.message !== message || c.expires < this.now()) throw unauthorized("unknown or expired challenge");
    this.challenges.delete(nonce);
    const [kind, id] = c.identity.split(":");
    let identity = c.identity;
    let ok;
    if (kind === "snw") {
      // A Starknet wallet signs the typed data Approval { digest: keccak(message) }; its account checks it.
      const digest = textDigest(message);
      const sig = Array.isArray(signature) ? signature : [];
      ok = Boolean(this.starknet) && sig.length > 0 && (this.starknet.verify ? await this.starknet.verify(id, digest, sig) : await verifyStarknetWallet({ ...this.starknet, account: id, digest, signature: sig }));
    } else if (kind === "soladdr") {
      ok = verifySolanaMessage(id, message, signature ?? "");
      if (ok) identity = `sol:0x${BigInt(solanaOwnerId(id)).toString(16)}`;
    } else if (kind === "btcaddr") {
      // A Bitcoin wallet signs the message (BIP-137): the key it recovers must be the address's.
      try {
        const { publicKey } = recoverBitcoinSigner(message, signature);
        ok = [bitcoinAddresses(publicKey), bitcoinAddresses(publicKey, { testnet: true })].some((a) => a.segwit === id || a.legacy === id);
        identity = `btc:0x${bitcoinOwnerId(publicKey).toString(16)}`;
      } catch {
        ok = false;
      }
    } else ok = kind === "eth" ? await verifyMessage({ address: id, message, signature }).catch(() => false) : verifyStark(id, starkMessageHash(message), signature ?? {});
    if (!ok) throw unauthorized("bad signature");
    c.identity = identity;
    const exp = this.now() + SESSION_TTL;
    const payload = b64u(JSON.stringify({ sub: c.identity, exp }));
    const mac = crypto.createHmac("sha256", this.secret).update(payload).digest("base64url");
    return { token: `eus_${payload}.${mac}`, expiresAt: new Date(exp).toISOString(), identity: c.identity };
  }

  session(token) {
    const [payload, mac] = token.slice(4).split(".");
    const want = crypto.createHmac("sha256", this.secret).update(payload ?? "").digest("base64url");
    if (!mac || mac.length !== want.length || !crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(want))) throw unauthorized("bad session token");
    const { sub, exp } = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (exp < this.now()) throw unauthorized("session expired");
    return sub;
  }

  // ---------- API keys ----------

  /** Returns the secret once; only its hash is kept. */
  createKey({ vaultId, name, scopes, memberId, expiresAt, createdBy }) {
    if (!name) throw bad("name required");
    const list = [...new Set(scopes ?? [])];
    if (!list.length || list.some((s) => !SCOPES.includes(s))) throw bad(`scopes: some of ${SCOPES.join(", ")}`);
    if (list.includes("agent") !== Boolean(memberId)) throw bad("the `agent` scope goes with a `member`, and a member key has the `agent` scope");
    const secret = `eu_live_${crypto.randomBytes(24).toString("base64url")}`;
    const doc = {
      id: newId("key"), vaultId, name, scopes: list, memberId: memberId ?? null, hash: sha256(secret), hint: `${secret.slice(0, 11)}…${secret.slice(-4)}`,
      createdBy, createdAt: new Date(this.now()).toISOString(), expiresAt: expiresAt ?? null, lastUsedAt: null, revokedAt: null,
    };
    this.store.put("apiKeys", doc);
    return { key: publicKey(doc), secret };
  }

  keyFor(secret) {
    const h = sha256(secret);
    const doc = this.store.list("apiKeys", (k) => k.hash === h)[0];
    if (!doc || doc.revokedAt) throw unauthorized("unknown or revoked API key");
    if (doc.expiresAt && Date.parse(doc.expiresAt) < this.now()) throw unauthorized("API key expired");
    // Last use, to the minute (no write on every call).
    const minute = new Date(Math.floor(this.now() / 60_000) * 60_000).toISOString();
    if (doc.lastUsedAt !== minute) this.store.update("apiKeys", doc.id, { lastUsedAt: minute });
    return doc;
  }

  /** The caller of a request: `{ kind: "session", identity }` or `{ kind: "key", key }`. */
  principal(req) {
    const h = req.headers.authorization ?? "";
    const bearer = /^Bearer\s+(.+)$/i.exec(h)?.[1] ?? req.headers["x-api-key"];
    if (!bearer) throw unauthorized();
    if (bearer.startsWith("eus_")) return { kind: "session", identity: this.session(bearer), id: this.session(bearer) };
    if (bearer.startsWith("eu_live_")) {
      const key = this.keyFor(bearer);
      return { kind: "key", key, id: key.id };
    }
    throw unauthorized();
  }
}

export const publicKey = ({ hash: _h, ...k }) => k;

/** What `principal` may do on `vault` (a vault record): a set of scopes (empty: no access). */
export function scopesOn(principal, vault, members = []) {
  if (principal.kind === "key") return principal.key.vaultId === vault.id ? new Set(principal.key.scopes) : new Set();
  const id = principal.identity;
  if (vault.state.config.owners.some((o) => ownerIdentity(o) === id)) return OWNER_SCOPES;
  if ((vault.state.config.guardians ?? []).some((o) => ownerIdentity(o) === id)) return new Set(["guardian"]);
  if (id.startsWith("stark:") && members.some((m) => m.vaultId === vault.id && `stark:0x${BigInt(m.publicKey).toString(16)}` === id)) return new Set(["agent"]);
  return new Set();
}

export function need(scopes, scope) {
  if (!scopes.size) throw forbidden("no access to this vault");
  if (!scopes.has(scope)) throw forbidden(`needs the \`${scope}\` scope`);
}

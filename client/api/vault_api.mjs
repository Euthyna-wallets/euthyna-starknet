// The API's domain: vaults, proposals (what the owners approve), owners and recovery, roles and
// their members, members' requests, payees. HTTP lives in app.mjs; this is plain methods, tested
// offline with mocked chains.
//
// Trust: the service holds the vaults' states and the roles' hidden policies (its prover sees them
// anyway). It cannot move funds: every action needs the owners' signatures, every member request
// the member's own key, and the proofs check both.
import { formatUnits, keccak256, serializeTransaction } from "viem";
import * as g from "../gate.mjs";
import * as sh from "../shielded.mjs";
import * as v from "../vault.mjs";
import { checkCall } from "../permissions/evaluate.mjs";
import { payloadTargets } from "../role_payloads.mjs";
import { verifyStark, ownerIdentity } from "./auth.mjs";
import * as btc from "../bitcoin_owner.mjs";
import * as wo from "../wallet_owners.mjs";
import { quoteSwap, receiptOf } from "./swap.mjs";
import { transactionsOf } from "./transactions.mjs";
import { allowedBy, budgetOf, explainTransaction, whyAsked } from "./explain.mjs";
import { contractAbi } from "./abi.mjs";
import { ApiError, bad, conflict, notFound } from "./http.mjs";
import { compileRole, describe, makeContext } from "./roles.mjs";
import { newId } from "./store.mjs";

const hex = (x) => `0x${BigInt(x).toString(16)}`;
const usd = (micro) => formatUnits(BigInt(micro ?? 0), 6);
const iso = (s) => new Date(Number(s) * 1000).toISOString();
const MASK = (1n << 128n) - 1n;
const OPEN = new Set(["pending", "approved", "queued", "proving"]);
const IN_FLIGHT = new Set(["approved", "queued", "proving"]);
const unprocessable = (code, message, details) => new ApiError(422, code, message, details);

/** 65-byte EIP-191 signature (hex) -> the five felts the vault checks. Felts pass through. */
export function ethSignatureFelts(signature) {
  if (Array.isArray(signature)) return signature.map(BigInt);
  const h = String(signature ?? "").replace(/^0x/, "");
  if (h.length !== 130) throw bad("signature: 65 bytes hex (personal_sign of the digest)");
  const r = BigInt(`0x${h.slice(0, 64)}`);
  const s = BigInt(`0x${h.slice(64, 128)}`);
  const y = parseInt(h.slice(128, 130), 16);
  return [r & MASK, r >> 128n, s & MASK, s >> 128n, BigInt(y >= 27 ? y - 27 : y)];
}

/** A Bitcoin owner from its public key, or from its address and a signed message (BIP-137) of
 *  `Euthyna owner: <address>` that proves the key behind it. */
export function bitcoinSigner(b, what) {
  let pub = b.publicKey;
  if (!pub) {
    if (!b.address || !b.signature) throw bad(`${what}.bitcoin: { publicKey } or { address, signature } of "Euthyna owner: <address>"`);
    try {
      pub = btc.recoverBitcoinSigner(`Euthyna owner: ${b.address}`, b.signature).publicKey;
    } catch (e) {
      throw bad(`${what}.bitcoin: ${e.message}`);
    }
    const a = [btc.bitcoinAddresses(pub), btc.bitcoinAddresses(pub, { testnet: true })].flatMap((x) => [x.segwit, x.legacy]);
    if (!a.includes(b.address)) throw bad(`${what}.bitcoin: the signature is not from ${b.address}`);
  }
  const id = btc.bitcoinOwnerId(pub);
  const display = b.address ?? btc.bitcoinAddresses(pub).segwit;
  return { owner: v.owner(4, id), identity: `btc:0x${id.toString(16)}`, display };
}

/** Starknet wallets whose ownership message was checked against their account (async, before). */
const checkedStarknet = new WeakSet();

/** A Starknet wallet (account address) that signed the typed data of "Euthyna owner: <address>". */
export function starknetSigner(s, what) {
  if (!/^0x[0-9a-fA-F]{1,64}$/.test(s?.address ?? "")) throw bad(`${what}.starknet: { address, signature } (typed data of "Euthyna owner: <address>")`);
  if (!checkedStarknet.has(s)) throw bad(`${what}.starknet: the signature is not from ${s.address}`);
  const id = BigInt(s.address);
  return { owner: v.owner(5, id), identity: `snw:0x${id.toString(16)}`, display: `0x${id.toString(16).padStart(64, "0")}` };
}

/** A Solana wallet that signed the message "Euthyna owner: <address>". It approves by signing
 *  "0x<digest>"; the proof checks the ed25519 signature (cairo/src/wallets.cairo). */
export function solanaSigner(s, what) {
  if (!s?.address || !s?.signature) throw bad(`${what}.solana: { address, signature } of "Euthyna owner: <address>"`);
  if (!wo.verifySolanaMessage(s.address, `Euthyna owner: ${s.address}`, s.signature)) throw bad(`${what}.solana: the signature is not from ${s.address}`);
  const id = BigInt(wo.solanaOwnerId(s.address));
  return { owner: v.owner(6, id), identity: `sol:0x${id.toString(16)}`, display: s.address };
}

const ethOwner = (o, what) => {
  if (o?.bitcoin) return { ...bitcoinSigner(o.bitcoin, what), name: o.name ?? null };
  if (o?.starknet) return { ...starknetSigner(o.starknet, what), name: o.name ?? null };
  if (o?.solana) return { ...solanaSigner(o.solana, what), name: o.name ?? null };
  const address = typeof o === "string" ? o : o?.address;
  if (!/^0x[0-9a-fA-F]{40}$/.test(address ?? "")) throw bad(`${what}: { address } (Ethereum), { bitcoin | starknet | solana: { address, signature } } or { guardian: gdn_… } (an email guardian)`);
  return { owner: v.owner(v.OWNER_ETHEREUM, address), name: typeof o === "object" ? o.name ?? null : null, identity: `eth:${address.toLowerCase()}`, display: address };
};

export class VaultApi {
  /**
   * `shielded`: ShieldedService; `wallets.address(path, domain)`: NEAR-derived address;
   * `gate`: { address, chainId(), leafIndex(txHash, leaf), roleTree(), submit(request) -> entry };
   * `relayer`: { expect, done }; `boxKey`: the service's own box key (always a recipient, so the
   * service can rebuild a vault from the chain); `solana`: cluster name of the vaults' Solana wallet.
   */
  constructor({ store, events, intents, chains, shielded, wallets, gate, relayer, boxKey, bank = null, solana = "solana-devnet", starknet = null, fetchAbi = (chain, address) => contractAbi(chain, address, { raw: true }), now = () => Date.now(), log = () => {} }) {
    Object.assign(this, { store, events, intents, chains, shielded, wallets, gate, relayer, boxKey, bank, solana, starknet, fetchAbi, now, log });
    shielded.onPublished = (p, next) => this.published(p, next);
    shielded.onFailed = (p) => this.failed(p);
    shielded.beforeExecute = (p) => this.nonceCheck(p);
    shielded.onStale = (p) => this.rebuild(p).catch((e) => this.log(`rebuild of proposal ${p.id}: ${e.message}`));
    this.memberQueues = new Map();
  }

  // ------------------------------------------------------------------ vaults

  vault(id) {
    const doc = this.store.get("vaults", hex(id));
    if (!doc) throw notFound("vault");
    return doc;
  }

  /** Owners and guardians: Ethereum, Bitcoin, or (guardians) an email guardian enrolled for this vault. */
  signer(o, what, vaultId) {
    if (o?.identity && vaultId) {
      // Someone already owner or guardian, kept as is.
      const doc = this.vault(vaultId);
      const c = doc.state.config;
      const found = [...c.owners, ...(c.guardians ?? [])].find((x) => ownerIdentity(x) === o.identity);
      if (!found) throw bad(`${what}: ${o.identity} is not an owner or guardian of this vault`);
      return { owner: v.owner(found.kind, found.id), identity: o.identity, name: o.name ?? doc.names?.[o.identity] ?? null, display: doc.displays?.[o.identity] ?? null, ...(doc.via?.[o.identity] ? { via: doc.via[o.identity] } : {}) };
    }
    if (o?.guardian) {
      const g = this.store.get("emailGuardians", o.guardian);
      if (!g || (vaultId && g.vaultId !== vaultId) || g.status !== "verified") throw bad(`${what}: ${o.guardian} is not a verified email guardian of this vault`);
      return { owner: v.owner(3, g.guardianId), identity: `email:0x${BigInt(g.guardianId).toString(16)}`, name: o.name ?? null, display: g.hint };
    }
    return ethOwner(o, what);
  }

  /** `starknet`: { rpcUrl, chainId } or { verify(account, digest, signature) } in tests. */
  async verifyStarknet(account, digest, signature) {
    if (!this.starknet) return false;
    if (this.starknet.verify) return this.starknet.verify(account, digest, signature);
    return wo.verifyStarknetWallet({ rpcUrl: this.starknet.rpcUrl, chainId: this.starknet.chainId, account, digest, signature });
  }

  /** Checks the Starknet wallets of a body (their accounts answer over RPC) before it is read. */
  async preverify(...lists) {
    for (const o of lists.flat()) {
      const s = o?.starknet;
      if (!s || typeof s !== "object" || checkedStarknet.has(s)) continue;
      if (/^0x[0-9a-fA-F]{1,64}$/.test(s.address ?? "") && Array.isArray(s.signature) && (await this.verifyStarknet(s.address, wo.textDigest(`Euthyna owner: ${s.address}`), s.signature))) checkedStarknet.add(s);
    }
  }

  vaultIdOf(p) {
    return hex(sh.vaultId(p.state.idSeed));
  }

  async createVault(body, identity) {
    await this.preverify(body.owners ?? [], body.guardians ?? []);
    const owners = (body.owners ?? []).map((o, i) => ethOwner(o, `owners[${i}]`));
    if (!owners.length) throw bad("owners: at least one");
    if (new Set(owners.map((o) => o.identity)).size !== owners.length) throw bad("owners: duplicates");
    if (identity && !owners.some((o) => o.identity === identity)) throw bad("you must be one of the owners");
    const threshold = Number(body.threshold ?? 1);
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > owners.length) throw bad(`threshold: 1 to ${owners.length}`);
    const guardians = (body.guardians ?? []).map((o, i) => this.signer(o, `guardians[${i}]`));
    const guardianThreshold = Number(body.guardianThreshold ?? (guardians.length ? guardians.length : 0));
    if (guardians.length && (guardianThreshold < 1 || guardianThreshold > guardians.length)) throw bad(`guardianThreshold: 1 to ${guardians.length}`);
    const config = { owners: owners.map((o) => o.owner), threshold, guardians: guardians.map((o) => o.owner), guardianThreshold, adminDelay: BigInt(Math.round(Number(body.adminDelayHours ?? 0) * 3600)), recoveryDelay: BigInt(Math.round(Number(body.recoveryDelayDays ?? (guardians.length ? 7 : 0)) * 86400)) };
    const state = { idSeed: v.randomSecret(), config, nonce: 0n, pendingKind: 0n, pendingHash: 0n, pendingAfter: 0n, salt: v.randomSecret() };
    const recipients = this.recipientsFrom(body.boxKeys ?? []);
    const { transactionHash } = await this.shielded.create({ state, recipients });
    const id = hex(sh.vaultId(state.idSeed));
    const names = Object.fromEntries([...owners, ...guardians].filter((o) => o.name).map((o) => [o.identity, o.name]));
    const displays = Object.fromEntries([...owners, ...guardians].map((o) => [o.identity, o.display]));
    const via = Object.fromEntries([...owners, ...guardians].filter((o) => o.via).map((o) => [o.identity, o.via]));
    const doc = { id, name: body.name ?? "Vault", state, commitment: sh.stateCommitment(state), recipients: recipients.map((r) => Buffer.from(r).toString("hex")), names, displays, via, createdBy: identity ?? null, createdAt: new Date(this.now()).toISOString(), creationTx: transactionHash, walletIndex: 0 };
    doc.wallets = await this.deriveWallets(state);
    this.store.put("vaults", doc);
    this.events.emit(id, "vault.created", { transactionHash });
    return this.vaultView(doc);
  }

  recipientsFrom(keys) {
    const list = keys.map((k, i) => {
      const b = Buffer.from(String(k).replace(/^0x/, ""), "hex");
      if (b.length !== 65 && b.length !== 32) throw bad(`boxKeys[${i}]: a public box key (hex)`);
      return Uint8Array.from(b);
    });
    if (this.boxKey) list.push(this.boxKey.publicKey);
    if (!list.length) throw bad("boxKeys: at least one owner's box key");
    return list;
  }

  walletSecretOf(state, index = 0) {
    return v.walletSecret({ seed: state.idSeed, chain: 1, index });
  }

  async deriveWallets(state, index = 0) {
    const vaultId = sh.vaultId(state.idSeed);
    const secret = this.walletSecretOf(state, index);
    const evm = await this.wallets.address(v.walletPath({ vault: vaultId, walletSecret: secret, domain: 0n, chain: 1 }), 0n);
    const sol = await this.wallets
      .address(v.walletPath({ vault: vaultId, walletSecret: v.walletSecret({ seed: state.idSeed, chain: this.solana, index }), domain: 1n, chain: this.solana }), 1n)
      .catch(() => null);
    return { evm: evm.address ?? evm, ...(sol ? { solana: sol.address ?? sol, solanaCluster: this.solana } : {}) };
  }

  /** An owner or guardian, as people read them. */
  personOf(doc, o) {
    const identity = ownerIdentity(o);
    const via = doc.via?.[identity];
    return { address: BigInt(o.kind) === 1n && !via ? `0x${BigInt(o.id).toString(16).padStart(40, "0")}` : doc.displays?.[identity] ?? null, kind: via ?? ["starknet_account", "ethereum", "passkey", "email", "bitcoin", "starknet", "solana"][Number(o.kind)] ?? String(o.kind), identity, name: doc.names?.[identity] ?? null, ...(via ? { key: `0x${BigInt(o.id).toString(16).padStart(40, "0")}` } : {}) };
  }

  vaultView(doc) {
    const c = doc.state.config;
    const person = (o) => this.personOf(doc, o);
    const pending = BigInt(doc.state.pendingKind) === 0n ? null : { kind: BigInt(doc.state.pendingKind) === sh.PENDING.config ? "owners_change" : "recovery", appliesAt: iso(doc.state.pendingAfter), change: doc.pendingChange ?? null };
    return {
      id: doc.id, name: doc.name, owners: c.owners.map(person), threshold: Number(c.threshold), guardians: (c.guardians ?? []).map(person), guardianThreshold: Number(c.guardianThreshold ?? 0),
      adminDelayHours: Number(c.adminDelay ?? 0) / 3600, recoveryDelayDays: Number(c.recoveryDelay ?? 0) / 86400, pending,
      wallets: [{ chain: "evm", address: doc.wallets?.evm ?? null, chains: Object.keys(this.chains).map(Number) }, ...(doc.wallets?.solana ? [{ chain: doc.wallets.solanaCluster, address: doc.wallets.solana }] : [])],
      createdAt: doc.createdAt, nonce: Number(doc.state.nonce),
    };
  }

  rename(id, { name, names }) {
    const doc = this.vault(id);
    this.store.update("vaults", doc.id, (d) => ({ name: name ?? d.name, names: { ...d.names, ...(names ?? {}) } }));
    return this.vaultView(doc);
  }

  /** An owner adds their box key: the next sealed states open with it too. */
  addBoxKey(id, key) {
    const doc = this.vault(id);
    const k = Buffer.from(String(key ?? "").replace(/^0x/, ""), "hex").toString("hex");
    if (k.length !== 130 && k.length !== 64) throw bad("boxKey: a public box key (hex)");
    if (!doc.recipients.includes(k)) this.store.update("vaults", doc.id, (d) => ({ recipients: [...d.recipients, k] }));
    return { recipients: doc.recipients.length };
  }

  async balances(id, { chain } = {}) {
    const doc = this.vault(id);
    return this.balancesOf(doc.wallets.evm, chain);
  }

  async balancesOf(address, chain) {
    const list = chain ? [this.intents.chain(chain)] : Object.values(this.chains);
    const erc20 = [{ type: "function", name: "balanceOf", stateMutability: "view", inputs: [{ name: "a", type: "address" }], outputs: [{ type: "uint256" }] }];
    return Promise.all(
      list.map(async (c) => {
        const client = this.intents.client(c);
        const native = await client.getBalance({ address }).catch(() => null);
        const tokens = await Promise.all(Object.values(c.tokens).map(async (t) => ({ symbol: t.symbol, address: t.address, decimals: t.decimals, balance: await client.readContract({ address: t.address, abi: erc20, functionName: "balanceOf", args: [address] }).then((x) => formatUnits(x, t.decimals)).catch(() => null) })));
        return { chain: c.id, name: c.name, address, native: { symbol: c.symbol, balance: native === null ? null : formatUnits(native, 18) }, tokens };
      }),
    );
  }

  // ------------------------------------------------------------------ proposals

  rawProposal(vaultId, id) {
    const p = this.shielded.proposals.get(String(id));
    if (!p || hex(sh.vaultId(p.state.idSeed)) !== hex(vaultId)) throw notFound("proposal");
    return p;
  }

  proposalView(p) {
    const doc = this.store.get("vaults", hex(sh.vaultId(p.state.idSeed)));
    const name = (o) => doc?.names?.[ownerIdentity(o)] ?? null;
    const addr = (o) => (BigInt(o.kind) === 1n ? `0x${BigInt(o.id).toString(16).padStart(40, "0")}` : hex(o.id));
    const result = p.result ?? (p.requestKey ? this.relayer?.done.get(p.requestKey) : null);
    const chain = p.foreign?.evmTx ? this.chains[Number(p.foreign.evmTx.chainId)] : null;
    const broadcast = typeof result?.broadcast === "string" ? result.broadcast : null;
    return {
      id: p.id, vaultId: doc?.id ?? null, kind: p.meta?.kind ?? Object.keys(p.action)[0], title: p.meta?.title ?? Object.keys(p.action)[0], status: p.status,
      details: p.meta?.view ?? null, note: p.meta?.note ?? null,
      transaction: p.foreign?.evmTx ? { ...p.foreign.evmTx, value: String(p.foreign.evmTx.value), gas: String(p.foreign.evmTx.gas), maxFeePerGas: String(p.foreign.evmTx.maxFeePerGas), maxPriorityFeePerGas: String(p.foreign.evmTx.maxPriorityFeePerGas), signingHash: p.meta?.signingHash ?? null } : null,
      digest: `0x${BigInt(p.digest).toString(16).padStart(64, "0")}`, threshold: p.threshold, approvers: p.who,
      approvals: p.approvals.map((a) => ({ address: addr(a.signer), name: name(a.signer), at: a.at ?? null })),
      waitingFor: p.approvers.filter((o) => !p.approvals.some((a) => BigInt(a.signer.kind) === BigInt(o.kind) && BigInt(a.signer.id) === BigInt(o.id))).map((o) => ({ address: addr(o), name: name(o) })),
      createdBy: p.meta?.createdBy ?? null, createdAt: p.createdAt ?? null, publishedAt: p.publishedAt ?? null, after: p.after ?? null, replacedBy: p.replacedBy ?? null,
      starknetTransaction: p.transactionHash ?? null, error: p.error ?? p.reason ?? null, progress: this.progressOf(p, result),
      result: p.action.SignForeign ? { status: broadcast ? "broadcast" : result?.broadcast?.error ? "broadcast_failed" : p.status === "published" ? "signing" : null, transactionHash: broadcast, explorer: broadcast && chain?.explorer ? `${chain.explorer}/tx/${broadcast}` : null, error: result?.broadcast?.error ?? null } : null,
    };
  }

  /** Where an action is: { step, seconds (in this step), took: { step: seconds } }.
   *  step: approvals | queued | proof | publish | sign | done | failed (with `failed`: at which). */
  progressOf(p, result) {
    const s = p.stages ?? {};
    const at = { queued: s.approved, proof: s.proving, publish: s.publishing, sign: p.publishedAt, done: s.signed };
    const sign = Boolean(p.action.SignForeign);
    const reached = p.status === "failed" ? "failed" : ["cancelled", "stale"].includes(p.status) ? p.status : p.status === "pending" ? "approvals" : ["approved", "queued"].includes(p.status) ? "queued" : p.status === "proving" ? (s.publishing ? "publish" : "proof") : !sign || typeof result?.broadcast === "string" ? "done" : result?.broadcast?.error ? "failed" : "sign";
    const gap = (a, b) => (a && b ? Math.max(0, Math.round((Date.parse(b) - Date.parse(a)) / 1000)) : null);
    const took = { proof: gap(s.proving, s.publishing), publish: gap(s.publishing, p.publishedAt), sign: sign ? gap(p.publishedAt, s.signed) : null };
    return { step: reached, seconds: at[reached] ? gap(at[reached], new Date().toISOString()) : null, took, ...(reached === "failed" ? { failed: p.status === "published" ? "sign" : s.publishing ? "publish" : "proof" } : {}) };
  }

  /** What a proposal does, in words, and why the owners are asked (explain.mjs). */
  async explain(vaultId, id) {
    const p = this.rawProposal(vaultId, id);
    const doc = this.vault(vaultId);
    const m = p.meta ?? {};
    const view = m.view ?? {};
    const about = { chains: this.chains, payeeName: (r) => this.store.get("payees", r)?.name ?? null };
    const said = (o) => { const x = this.personOf(doc, o); return `${x.name ? `${x.name} · ` : ""}${x.address ?? x.kind}`; };
    const role = (r) => { const x = this.store.get("roles", r); return x && x.vaultId === doc.id ? x : null; };
    const plain = (type, headline, rows = [], more = {}) => ({ type, headline, about: null, rows, warnings: [], contract: null, function: null, why: null, ...more });
    const rules = (spec) => [...allowedBy(spec, about).map((value, k) => ({ label: k ? "" : "On its own, it may", value })), ...(budgetOf(spec) ? [{ label: "Up to", value: budgetOf(spec) }] : []), { label: "Beyond that", value: spec?.outsideRules === "refuse" ? "Refused" : "It asks the owners" }];

    if (p.foreign?.evmTx) {
      const tx = p.foreign.evmTx;
      const chain = this.chains[Number(tx.chainId)] ?? null;
      const owners = [...doc.state.config.owners, ...(doc.state.config.guardians ?? [])].map((o) => this.personOf(doc, o));
      const who = (a) => {
        const o = owners.find((x) => x.address?.toLowerCase() === a.toLowerCase());
        if (o) return { name: o.name, kind: "owner" };
        const pay = this.payeeAt(doc.id, a);
        return pay ? { name: pay.name, kind: "payee" } : null;
      };
      const code = async (a) => { const c = await this.intents.client(chain).getCode({ address: a }); return Boolean(c && c !== "0x"); };
      const what = await explainTransaction({ tx: { to: tx.to, value: tx.value, data: tx.data }, chain, from: m.from ?? view.from, who, isContract: code, abiOf: (a) => this.abiOf(Number(tx.chainId), a), claimed: view.function?.signature ?? null });
      if (view.bank) Object.assign(what, { type: "bank_payout", headline: `Pays ${view.bank.fiatAmount ?? view.bank.amount} EUR by bank transfer to ${view.bank.name}`, about: `To the account ${view.bank.ibanHint}. The euros leave as ${view.asset} to the bank partner (Noah), which sends the transfer.` });
      const r = view.role ? role(view.role.id) : null;
      const why = view.member ? { asker: view.member.name, role: view.role?.name ?? null, reasons: view.bank ? ["Bank payouts always need the owners."] : whyAsked(view.outsideRules ?? [], what, view.role?.name ?? ""), allowed: r ? allowedBy(r.live ?? r.draft, about) : [], budget: r ? budgetOf(r.live ?? r.draft) : null } : null;
      return { ...what, network: chain?.name ?? null, why };
    }
    const before = p.state.config;
    if (p.action.ProposeConfig) {
      const c = p.action.ProposeConfig;
      const key = (o) => ownerIdentity(o);
      const has = (l, o) => l.some((x) => key(x) === key(o));
      const diff = (a, b, one, rows) => { for (const o of b) if (!has(a, o)) rows.push({ label: `Adds ${one}`, value: said(o) }); for (const o of a) if (!has(b, o)) rows.push({ label: `Removes ${one}`, value: said(o) }); };
      const rows = [];
      diff(before.owners, c.owners, "an owner", rows);
      diff(before.guardians ?? [], c.guardians ?? [], "a guardian", rows);
      const change = (label, a, b) => { if (String(a) !== String(b)) rows.push({ label, value: `${a} → ${b}` }); };
      change("Signatures needed", `${before.threshold} of ${before.owners.length}`, `${c.threshold} of ${c.owners.length}`);
      change("Guardians needed", Number(before.guardianThreshold ?? 0), Number(c.guardianThreshold ?? 0));
      change("Delay before a change of owners", `${Number(before.adminDelay ?? 0) / 3600} h`, `${Number(c.adminDelay ?? 0) / 3600} h`);
      change("Delay before a recovery", `${Number(before.recoveryDelay ?? 0) / 86400} days`, `${Number(c.recoveryDelay ?? 0) / 86400} days`);
      return plain("owners", "Changes who controls this account", rows, { about: "Owners approve everything: payments, roles, members. Check every line.", warnings: before.owners.every((o) => !has(c.owners, o)) ? ["None of the current owners stays."] : [] });
    }
    if (p.action.ProposeRecovery) return plain("owners", "Recovers the account: the guardians replace its owners", p.action.ProposeRecovery.owners.map((o) => ({ label: "New owner", value: said(o) })), { about: "It applies after the recovery delay, unless a current owner cancels it." });
    if (m.kind === "owners.apply") return plain("owners", "Puts the approved change of owners into effect", [], { about: "Already approved: nothing to sign." });
    if (m.kind === "owners.cancel") return plain("owners", "Cancels the change of owners that is waiting", []);
    if (m.kind === "member.add") return plain("member", `Lets ${view.name} act alone, as “${role(view.role)?.name ?? "a role"}”`, rules(m.spec), { about: view.kind === "agent" ? "An AI agent. It never holds the account's keys." : "A person. They never hold the account's keys." });
    if (m.kind === "member.remove") return plain("member", `Takes ${view.name}'s role away`, [], { about: "It can no longer do anything on this account." });
    if (m.kind === "role.update") return plain("role", `Changes what “${m.spec?.name ?? "the role"}” may do alone`, rules(m.spec), { about: "The new rules, once approved:" });
    return plain("other", m.title ?? Object.keys(p.action)[0]);
  }

  /** A contract's verified code, kept a day (Sourcify). */
  async abiOf(chainId, address) {
    const key = `${chainId}:${String(address).toLowerCase()}`;
    const hit = (this.abis ??= new Map()).get(key);
    if (hit && hit.until > Date.now()) return hit.abi;
    const abi = await this.fetchAbi(chainId, address);
    this.abis.set(key, { abi, until: Date.now() + 86_400_000 });
    return abi;
  }

  listProposals(vaultId, { status } = {}) {
    const id = hex(vaultId);
    return [...this.shielded.proposals.values()].filter((p) => hex(sh.vaultId(p.state.idSeed)) === id && (!status || status.split(",").includes(p.status))).map((p) => this.proposalView(p));
  }

  /** EVM nonces already promised (open proposals and requests) on a wallet and chain. */
  nextNonce(address, chainId) {
    let next = 0;
    const a = String(address).toLowerCase();
    for (const p of this.shielded.proposals.values()) {
      const tx = p.foreign?.evmTx;
      // Only what is on its way reserves a nonce: a proposal still waiting for the owners does not
      // (it would hold every later transaction of the wallet); if its nonce is taken meanwhile, it
      // is rebuilt when approved (`nonceCheck`).
      if (tx && Number(tx.chainId) === Number(chainId) && String(p.meta?.from ?? "").toLowerCase() === a && (IN_FLIGHT.has(p.status) || (p.status === "published" && !p.result))) next = Math.max(next, Number(tx.nonce) + 1);
    }
    const fresh = this.now() - 120_000;
    for (const r of this.store.list("requests", (x) => String(x.from).toLowerCase() === a && Number(x.transaction?.chainId) === Number(chainId) && (["queued", "proving", "published"].includes(x.status) || (x.status === "awaiting_signature" && Date.parse(x.createdAt) > fresh)))) next = Math.max(next, Number(r.transaction.nonce) + 1);
    return next;
  }

  /** The wallet's next nonce on chain (pending included). */
  async chainNonce(address, chainId) {
    return this.intents.client(this.intents.chain(chainId)).getTransactionCount({ address, blockTag: "pending" });
  }

  /** Before a signature request is proved: its nonce must still be free, else it is rebuilt with a
   *  fresh one and goes back to the owners (their signatures covered the old transaction). */
  async nonceCheck(p) {
    const tx = p.foreign?.evmTx;
    if (!tx || !p.meta?.from || !p.meta?.intent) return null;
    const onChain = await this.chainNonce(p.meta.from, tx.chainId).catch(() => null);
    if (onChain === null || Number(tx.nonce) >= onChain) return null;
    return `nonce ${tx.nonce} was used meanwhile`;
  }

  async rebuild(p) {
    const vaultId = hex(sh.vaultId(p.state.idSeed));
    const doc = this.vault(vaultId);
    const role = p.meta.roleId ? this.store.get("roles", p.meta.roleId) : null;
    const index = role ? role.wallet.index : 0;
    const built = await this.intents.build(doc.id, p.meta.intent, { from: p.meta.from, minNonce: this.nextNonce(p.meta.from, p.foreign.evmTx.chainId) });
    const action = { SignForeign: { walletSecret: this.walletSecretOf(doc.state, index), domain: 0n, chain: built.tx.chainId, payload: built.signingHash.slice(2) } };
    const again = await this.propose(doc.id, { action, foreign: { evmTx: built.tx }, meta: { ...p.meta, signingHash: built.signingHash, view: { ...p.meta.view, ...built.view, maxNetworkFee: built.maxNetworkFee } } });
    p.replacedBy = again.id;
    this.shielded.persist();
    this.events.emit(doc.id, "proposal.stale", { proposal: p.id, replacedBy: again.id, reason: "nonce" });
    return again;
  }

  async propose(vaultId, { action, foreign, meta, after, newSalt }) {
    const doc = this.vault(vaultId);
    if (BigInt(doc.state.pendingKind) !== 0n && (action.ProposeConfig || action.ProposeRecovery)) throw conflict("a change of owners is already pending");
    const state = after ? meta.predictedState : doc.state;
    const out = await this.shielded.propose({ state, action, recipients: doc.recipients.map((k) => Uint8Array.from(Buffer.from(k, "hex"))), foreign, newSalt, after, meta: { ...meta, predictedState: undefined } });
    const p = this.shielded.proposals.get(out.id);
    this.events.emit(doc.id, "proposal.created", { proposal: p.id, kind: meta.kind, title: meta.title });
    return this.proposalView(p);
  }

  /** `{ type: "bank_payout", payee: pay_… (IBAN) | iban + name, amount (EURC), reference }`: Noah
   *  prices it and gives a single-use deposit address; the intent becomes an EURC transfer there. */
  async bankIntent(doc, intent) {
    if (intent?.type !== "bank_payout") return { intent, bank: null };
    if (!this.bank) throw new ApiError(404, "not_found", "no bank partner on this service");
    const payee = intent.payee ? this.usablePayee(doc.id, intent.payee) : null;
    if (payee && !payee.iban) throw bad("this payee has no IBAN");
    const out = await this.bank.preparePayout(this.vault(doc.id), { iban: payee?.iban ?? intent.iban, name: payee?.name ?? intent.name, holderType: payee?.holderType ?? intent.holderType, amount: intent.amount, reference: intent.reference ?? payee?.reference ?? "Euthyna" });
    return { intent: { type: "transfer", chain: out.chain, asset: out.token, amount: out.amount, to: out.depositAddress }, bank: { ...out, payee: payee ? { id: payee.id, name: payee.name } : null } };
  }

  /** A payment or a contract call from the vault's wallet (or a bank payout). */
  async proposeTransaction(vaultId, raw, by) {
    const doc = this.vault(vaultId);
    const { intent: body, bank } = await this.bankIntent(doc, raw);
    if (bank) Object.assign(body, { note: raw.note });
    const from = doc.wallets.evm;
    const chainId = Number(body.chain);
    const built = await this.intents.build(doc.id, body, { from, minNonce: this.nextNonce(from, chainId) });
    const { tx, view, signingHash } = built;
    const action = { SignForeign: { walletSecret: this.walletSecretOf(doc.state), domain: 0n, chain: tx.chainId, payload: signingHash.slice(2) } };
    const title = bank ? `Pay ${bank.fiatAmount ?? bank.amount} EUR to ${bank.name} (${bank.ibanHint})` : view.type === "transfer" ? `Send ${view.amount} ${view.asset} to ${view.payee?.name ?? short(view.to)}` : `Call ${view.function?.name ?? view.data?.slice(0, 10) ?? "contract"} on ${short(view.to)}`;
    return this.propose(doc.id, { action, foreign: { evmTx: tx }, meta: { intent: body, kind: bank ? "bank.payout" : view.type === "transfer" ? "payment" : "contract_call", title, view: { ...view, maxNetworkFee: built.maxNetworkFee, ...(bank ? { bank } : {}) }, note: body.note ?? null, createdBy: by, from, signingHash } });
  }

  async approve(vaultId, id, { address, signature, signer, bitcoin, starknet, solana }) {
    const p = this.rawProposal(vaultId, id);
    let who = signer ?? { kind: 1, id: address };
    let felts;
    if (starknet) {
      // The wallet's account says whether it signed the typed data Approval { digest }.
      if (!Array.isArray(starknet.signature) || !(await this.verifyStarknet(starknet.address, `0x${BigInt(p.digest).toString(16)}`, starknet.signature))) throw unprocessable("approval_refused", "starknet: the account does not accept this signature");
      who = { kind: 5, id: BigInt(starknet.address) };
      felts = wo.starknetSignatureFelts(starknet.signature);
    } else if (solana) {
      const message = wo.solanaMessage(p.digest);
      if (!solana.address || !wo.verifySolanaMessage(solana.address, message, solana.signature)) throw unprocessable("approval_refused", `solana: not a signature of "${message}" by ${solana.address}`);
      who = { kind: 6, id: BigInt(wo.solanaOwnerId(solana.address)) };
      felts = wo.solanaSignatureFelts(solana.address, solana.signature);
    } else if (bitcoin) {
      // BIP-137 signature of the digest as a message: the key recovered is the owner.
      const message = btc.bitcoinMessage(p.digest);
      try {
        const { publicKey } = btc.recoverBitcoinSigner(message, bitcoin.signature);
        who = { kind: 4, id: btc.bitcoinOwnerId(publicKey) };
        felts = btc.bitcoinSignatureFelts(message, bitcoin.signature);
      } catch (e) {
        throw unprocessable("approval_refused", `bitcoin: ${e.message}`);
      }
    } else {
      if (!who.id) throw bad("address: the approving owner's address (or bitcoin: { signature })");
      felts = ethSignatureFelts(signature);
    }
    try {
      await this.shielded.approve(p.id, { signer: who, signature: felts });
    } catch (e) {
      throw unprocessable("approval_refused", e.message);
    }
    this.events.emit(this.vault(vaultId).id, "proposal.approved", { proposal: p.id, by: String(who.id), approvals: p.approvals.length, threshold: p.threshold });
    return this.proposalView(p);
  }

  cancel(vaultId, id, by) {
    const p = this.rawProposal(vaultId, id);
    try {
      this.shielded.drop(p.id, "cancelled", { cancelledBy: by });
    } catch (e) {
      throw conflict(e.message);
    }
    this.events.emit(this.vault(vaultId).id, "proposal.cancelled", { proposal: p.id, by });
    return this.proposalView(p);
  }

  async retry(vaultId, id) {
    const p = this.rawProposal(vaultId, id);
    try {
      await this.shielded.retry(p.id);
    } catch (e) {
      throw conflict(e.message);
    }
    return this.proposalView(p);
  }

  /** Hook: a proposal is on chain. The vault moves to the next state; effects apply. */
  async published(p, next) {
    const vaultId = hex(sh.vaultId(p.state.idSeed));
    const doc = this.store.get("vaults", vaultId);
    if (!doc) return;
    const old = doc.commitment;
    const patch = { state: next, commitment: sh.stateCommitment(next) };
    if (p.action.ProposeConfig || p.action.ProposeRecovery) patch.pendingChange = p.meta?.change ?? null;
    if (p.action.CancelPending || p.action.ApplyPending) patch.pendingChange = null;
    this.store.update("vaults", vaultId, patch);
    try {
      await this.applyEffects(p, doc);
    } catch (e) {
      this.log(`effects of proposal ${p.id}: ${e.message}`);
    }
    this.events.emit(vaultId, "proposal.executed", { proposal: p.id, kind: p.meta?.kind, starknetTransaction: p.transactionHash });
    if (p.action.ApplyPending) this.events.emit(vaultId, "owners.changed", { proposal: p.id });
    // Other proposals on the old state can no longer run: they come back on the new one, to approve again.
    for (const q of [...this.shielded.proposals.values()]) {
      if (q.id === p.id || q.commitment !== old || !["pending", "approved", "failed"].includes(q.status)) continue;
      const chained = q.after !== undefined;
      this.shielded.drop(q.id, "stale", { reason: "the vault changed since: approve the new proposal" });
      if (chained || q.action.ApplyPending) continue;
      try {
        const again = await this.propose(vaultId, { action: q.action, foreign: q.foreign, meta: q.meta ?? { kind: Object.keys(q.action)[0], title: Object.keys(q.action)[0] } });
        q.replacedBy = again.id;
        this.shielded.persist();
        this.events.emit(vaultId, "proposal.stale", { proposal: q.id, replacedBy: again.id });
      } catch (e) {
        this.log(`rebase of proposal ${q.id}: ${e.message}`);
      }
    }
  }

  failed(p) {
    const vaultId = hex(sh.vaultId(p.state.idSeed));
    this.events.emit(vaultId, "proposal.failed", { proposal: p.id, error: p.error });
  }

  async applyEffects(p) {
    const m = p.meta ?? {};
    if (m.memberId && (p.action.RegisterRole || p.action.SetRole)) {
      const member = this.store.get("members", m.memberId);
      if (!member) return;
      if (m.kind === "member.remove") {
        this.store.update("members", member.id, { status: "removed", removedAt: new Date(this.now()).toISOString() });
        this.events.emit(member.vaultId, "member.removed", { member: member.id, role: member.roleId });
        return;
      }
      const leaf = m.leaf;
      const index = p.action.RegisterRole ? await this.gate.leafIndex(p.transactionHash, leaf.leaf) : leaf.index;
      this.store.update("members", member.id, { status: "active", leaf: { ...leaf, index }, activatedAt: new Date(this.now()).toISOString() });
      if (m.spec) this.store.update("roles", member.roleId, (r) => ({ live: m.spec, liveVersion: m.version, status: rolesStatus(r.draft, m.spec) }));
      this.events.emit(member.vaultId, p.action.RegisterRole ? "member.added" : "role.updated", { member: member.id, role: member.roleId });
    }
  }

  // ------------------------------------------------------------------ owners and recovery

  async proposeOwners(vaultId, body, by) {
    const doc = this.vault(vaultId);
    const c = doc.state.config;
    await this.preverify(body.owners ?? [], body.guardians ?? []);
    const owners = body.owners ? body.owners.map((o, i) => this.signer(o, `owners[${i}]`, doc.id)) : null;
    const guardians = body.guardians ? body.guardians.map((o, i) => this.signer(o, `guardians[${i}]`, doc.id)) : null;
    const config = {
      owners: owners ? owners.map((o) => o.owner) : c.owners,
      threshold: Number(body.threshold ?? c.threshold),
      guardians: guardians ? guardians.map((o) => o.owner) : c.guardians ?? [],
      guardianThreshold: Number(body.guardianThreshold ?? c.guardianThreshold ?? 0),
      adminDelay: body.adminDelayHours !== undefined ? BigInt(Math.round(Number(body.adminDelayHours) * 3600)) : BigInt(c.adminDelay ?? 0),
      recoveryDelay: body.recoveryDelayDays !== undefined ? BigInt(Math.round(Number(body.recoveryDelayDays) * 86400)) : BigInt(c.recoveryDelay ?? 0),
    };
    if (!config.owners.length || config.threshold < 1 || config.threshold > config.owners.length) throw bad(`threshold: 1 to ${config.owners.length}`);
    if (config.guardians.length && (config.guardianThreshold < 1 || config.guardianThreshold > config.guardians.length)) throw bad("guardianThreshold out of range");
    const names = Object.fromEntries([...(owners ?? []), ...(guardians ?? [])].filter((o) => o.name).map((o) => [o.identity, o.name]));
    const displays = Object.fromEntries([...(owners ?? []), ...(guardians ?? [])].map((o) => [o.identity, o.display]));
    const via = Object.fromEntries([...(owners ?? []), ...(guardians ?? [])].filter((o) => o.via).map((o) => [o.identity, o.via]));
    this.store.update("vaults", doc.id, (d) => ({ names: { ...d.names, ...names }, displays: { ...d.displays, ...displays }, via: { ...d.via, ...via } }));
    for (const k of body.boxKeys ?? []) this.addBoxKey(doc.id, k);
    return this.propose(doc.id, { action: { ProposeConfig: config }, meta: { kind: "owners.change", title: "Change owners and signatures", view: { owners: config.owners.map((o) => hex(o.id)), threshold: config.threshold, guardians: config.guardians.map((o) => hex(o.id)), guardianThreshold: config.guardianThreshold, adminDelayHours: Number(config.adminDelay) / 3600 }, change: { config }, createdBy: by } });
  }

  async proposeRecovery(vaultId, body, by) {
    const doc = this.vault(vaultId);
    await this.preverify(body.owners ?? []);
    const owners = (body.owners ?? []).map((o, i) => this.signer(o, `owners[${i}]`, doc.id));
    const threshold = Number(body.threshold ?? 1);
    if (!owners.length || threshold < 1 || threshold > owners.length) throw bad("owners and threshold required");
    this.store.update("vaults", doc.id, (d) => ({ via: { ...d.via, ...Object.fromEntries(owners.filter((o) => o.via).map((o) => [o.identity, o.via])) }, displays: { ...d.displays, ...Object.fromEntries(owners.map((o) => [o.identity, o.display])) }, names: { ...d.names, ...Object.fromEntries(owners.filter((o) => o.name).map((o) => [o.identity, o.name])) } }));
    if ([...this.shielded.proposals.values()].some((p) => this.vaultIdOf(p) === doc.id && p.action.ProposeRecovery && p.status === "pending")) throw conflict("a recovery is already waiting for the guardians");
    if (!(doc.state.config.guardians ?? []).length) throw conflict("this vault has no guardians");
    for (const k of body.boxKeys ?? []) this.addBoxKey(doc.id, k);
    return this.propose(doc.id, { action: { ProposeRecovery: { owners: owners.map((o) => o.owner), threshold } }, meta: { kind: "recovery", title: "Recover the vault", view: { owners: owners.map((o) => o.identity), threshold }, change: { recovery: { owners: owners.map((o) => o.owner), threshold } }, createdBy: by } });
  }

  async cancelPending(vaultId, by) {
    const doc = this.vault(vaultId);
    if (BigInt(doc.state.pendingKind) === 0n) throw conflict("nothing pending");
    return this.propose(doc.id, { action: { CancelPending: true }, meta: { kind: "owners.cancel", title: "Cancel the pending change", createdBy: by } });
  }

  /** Applies due changes (anyone may: no approval needed); called by the service loop. */
  async applyDue() {
    const nowS = BigInt(Math.floor(this.now() / 1000));
    for (const doc of this.store.list("vaults", (d) => BigInt(d.state.pendingKind) !== 0n && d.pendingChange && BigInt(d.state.pendingAfter) <= nowS)) {
      const busy = [...this.shielded.proposals.values()].some((p) => p.commitment === doc.commitment && p.action.ApplyPending && ["pending", "queued", "proving"].includes(p.status));
      if (busy) continue;
      const change = doc.pendingChange;
      const config = change.config ?? { ...doc.state.config, owners: change.recovery.owners, threshold: change.recovery.threshold };
      await this.propose(doc.id, { action: { ApplyPending: change.config ?? change.recovery }, meta: { kind: "owners.apply", title: "Apply the change of owners", view: { threshold: Number(config.threshold) } } }).catch((e) => this.log(`apply ${doc.id}: ${e.message}`));
    }
  }

  // ------------------------------------------------------------------ roles

  role(vaultId, roleId) {
    const r = this.store.get("roles", roleId);
    if (!r || r.vaultId !== hex(vaultId) || r.status === "deleted") throw notFound("role");
    return r;
  }

  contextFor(doc, role, spec) {
    return makeContext({ self: role.wallet.address, chains: this.chains, prices: spec.limits?.prices ?? {}, payee: (id) => this.usablePayee(doc.id, id).address });
  }

  compile(doc, role, spec) {
    return compileRole(spec, this.contextFor(doc, role, spec), { now: this.now() });
  }

  async createRole(vaultId, spec, by) {
    const doc = this.vault(vaultId);
    let wallet;
    if (spec.wallet === "separate") {
      const index = (doc.walletIndex ?? 0) + 1;
      const w = await this.deriveWallets(doc.state, index);
      this.store.update("vaults", doc.id, { walletIndex: index });
      wallet = { index, address: w.evm };
    } else wallet = { index: 0, address: doc.wallets.evm };
    const role = { id: newId("rol"), vaultId: doc.id, name: spec.name, description: spec.description ?? null, wallet, draft: clean(spec), live: null, version: 1, liveVersion: 0, status: "draft", createdBy: by, createdAt: new Date(this.now()).toISOString() };
    this.compile(doc, role, role.draft);
    this.store.put("roles", role);
    return this.roleView(role);
  }

  updateRole(vaultId, roleId, spec) {
    const doc = this.vault(vaultId);
    const role = this.role(doc.id, roleId);
    const draft = clean({ ...role.draft, ...spec, wallet: undefined });
    this.compile(doc, role, draft);
    this.store.update("roles", role.id, (r) => ({ draft, name: draft.name, description: draft.description ?? r.description, version: r.version + 1, status: rolesStatus(draft, r.live) }));
    return this.roleView(this.role(doc.id, roleId));
  }

  deleteRole(vaultId, roleId) {
    const role = this.role(vaultId, roleId);
    if (this.members(vaultId, { role: role.id }).some((m) => m.status !== "removed")) throw conflict("remove its members first");
    this.store.update("roles", role.id, { status: "deleted" });
    return { deleted: true };
  }

  roleView(role) {
    const doc = this.vault(role.vaultId);
    let compiled = null;
    let error = null;
    try {
      compiled = this.compile(doc, role, role.draft);
    } catch (e) {
      error = e.message;
    }
    const members = this.members(role.vaultId, { role: role.id });
    return {
      id: role.id, vaultId: role.vaultId, name: role.name, description: role.description, status: role.status, version: role.version, liveVersion: role.liveVersion,
      wallet: role.wallet.address, separateWallet: role.wallet.index !== 0,
      draft: role.draft, live: role.live, changes: diffSpecs(role.live, role.draft),
      permissions: compiled ? describe(compiled.permissions) : [], compileError: error,
      limits: compiled ? { budgetUsd: usd(compiled.policy.budget.limit), periodDays: Number(compiled.policy.budget.period) / 86400, expiresAt: iso(compiled.policy.expiresAt), chains: compiled.policy.chainIds, maxValuePerTx: formatUnits(compiled.policy.maxValue, 18), maxNetworkFee: formatUnits(compiled.policy.maxGasCost, 18) } : null,
      members: members.map((m) => this.memberView(m)), createdAt: role.createdAt, updatedAt: role.updatedAt ?? null,
    };
  }

  listRoles(vaultId) {
    return this.store.list("roles", (r) => r.vaultId === hex(vaultId) && r.status !== "deleted").map((r) => this.roleView(r));
  }

  /** The leaf of one member under a role spec (fresh secrets; `epoch` bumps on updates). */
  leafFor(doc, role, spec, publicKey, prev) {
    const { permissions, policy: base } = this.compile(doc, role, spec);
    const tree = g.permissionTree(permissions);
    const policy = { ...base, permissionsRoot: tree.root, permissionsDepth: tree.depth, salt: g.randomSalt() };
    const walletSecret = this.walletSecretOf(doc.state, role.wallet.index);
    const r = g.newRole({ gate: this.gate.address, vault: sh.vaultId(doc.state.idSeed), publicKey, policy, walletSecret, roleSecret: prev?.roleSecret ?? g.randomSalt(), epoch: prev ? BigInt(prev.epoch) + 1n : 0n });
    return { publicKey: BigInt(publicKey), policy, permissions, walletSecret, roleSecret: r.roleSecret, epoch: r.epoch, inner: r.inner, leaf: r.leaf, note: r.note, firstNoteCommitment: r.firstNoteCommitment, ownerSalt: prev?.ownerSalt ?? v.randomSecret(), index: prev?.index };
  }

  /** Owners' proposals that put the draft on chain: one per member (chained, approved together). */
  async publishRole(vaultId, roleId, by) {
    const doc = this.vault(vaultId);
    const role = this.role(doc.id, roleId);
    const members = this.members(doc.id, { role: role.id }).filter((m) => m.status === "active");
    if (!members.length) {
      // Nothing on chain yet: the draft becomes the spec new members get.
      this.store.update("roles", role.id, (r) => ({ live: r.draft, liveVersion: r.version, status: "active" }));
      this.events.emit(doc.id, "role.updated", { role: role.id });
      return { role: this.roleView(this.role(doc.id, roleId)), proposals: [] };
    }
    const proposals = [];
    let state = doc.state;
    let prev = null;
    for (const m of members) {
      const leaf = this.leafFor(doc, role, role.draft, m.publicKey, m.leaf);
      const action = { SetRole: { index: BigInt(m.leaf.index), ownerSalt: leaf.ownerSalt, inner: leaf.inner, budgetNote: leaf.firstNoteCommitment } };
      const newSalt = v.randomSecret();
      const meta = { kind: "role.update", title: `Update role ${role.name}${members.length > 1 ? ` (${m.name})` : ""}`, memberId: m.id, leaf, spec: role.draft, version: role.version, createdBy: by, view: { role: role.id, member: m.id, changes: diffSpecs(role.live, role.draft) }, predictedState: state };
      const p = await this.propose(doc.id, { action, meta, newSalt, after: prev ?? undefined });
      proposals.push(p);
      state = sh.nextState(state, action, { newSalt, now: 0n });
      prev = p.id;
    }
    this.store.update("roles", role.id, { status: "pending" });
    return { role: this.roleView(this.role(doc.id, roleId)), proposals };
  }

  // ------------------------------------------------------------------ members

  members(vaultId, { role } = {}) {
    return this.store.list("members", (m) => m.vaultId === hex(vaultId) && (!role || m.roleId === role));
  }

  member(vaultId, memberId) {
    const m = this.store.get("members", memberId);
    if (!m || m.vaultId !== hex(vaultId)) throw notFound("member");
    return m;
  }

  memberView(m) {
    const role = this.store.get("roles", m.roleId);
    const note = m.leaf?.note;
    const period = m.leaf ? BigInt(m.leaf.policy.budget.period) : 0n;
    const nowS = BigInt(Math.floor(this.now() / 1000));
    const inWindow = note && nowS < BigInt(note.windowStart) + period;
    return {
      id: m.id, vaultId: m.vaultId, roleId: m.roleId, role: role?.name ?? null, name: m.name, kind: m.kind, status: m.status, publicKey: hex(m.publicKey),
      wallet: role?.wallet.address ?? null,
      budget: m.leaf ? { limitUsd: usd(m.leaf.policy.budget.limit), spentUsd: inWindow ? usd(note.spent) : "0", periodDays: Number(period) / 86400, resetsAt: inWindow ? iso(BigInt(note.windowStart) + period) : null } : null,
      expiresAt: m.leaf ? iso(m.leaf.policy.expiresAt) : null, createdAt: m.createdAt, activatedAt: m.activatedAt ?? null, lastRequestAt: m.lastRequestAt ?? null,
    };
  }

  /** `publicKey`: the member's Stark public key (it keeps the private key: it signs its requests). */
  async addMember(vaultId, roleId, body, by) {
    const doc = this.vault(vaultId);
    const role = this.role(doc.id, roleId);
    if (!body.name) throw bad("name required");
    if (!["agent", "person"].includes(body.kind ?? "agent")) throw bad("kind: agent or person");
    let pub;
    try {
      pub = BigInt(body.publicKey);
    } catch {
      throw bad("publicKey: the member's Stark public key (0x…)");
    }
    if (this.members(doc.id).some((m) => m.status !== "removed" && BigInt(m.publicKey) === pub)) throw conflict("this key is already a member");
    const spec = role.live ?? role.draft;
    const leaf = this.leafFor(doc, role, spec, pub, null);
    const member = { id: newId("mem"), vaultId: doc.id, roleId: role.id, name: body.name, kind: body.kind ?? "agent", publicKey: pub, status: "pending", leaf: null, createdBy: by, createdAt: new Date(this.now()).toISOString() };
    this.store.put("members", member);
    const proposal = await this.propose(doc.id, { action: { RegisterRole: { inner: leaf.inner, budgetNote: leaf.firstNoteCommitment, ownerSalt: leaf.ownerSalt } }, meta: { kind: "member.add", title: `Give ${body.name} the role ${role.name}`, memberId: member.id, leaf, spec, version: role.live ? role.liveVersion : role.version, createdBy: by, view: { role: role.id, member: member.id, name: body.name, kind: member.kind } } });
    this.store.update("members", member.id, { proposalId: proposal.id });
    return { member: this.memberView(member), proposal };
  }

  async removeMember(vaultId, memberId, by) {
    const doc = this.vault(vaultId);
    const m = this.member(doc.id, memberId);
    if (m.status === "pending") {
      if (m.proposalId) this.shielded.drop(m.proposalId, "cancelled", { cancelledBy: by });
      this.store.update("members", m.id, { status: "removed" });
      return { member: this.memberView(m), proposal: null };
    }
    if (m.status === "removed") throw conflict("already removed");
    const proposal = await this.propose(doc.id, { action: { SetRole: { index: BigInt(m.leaf.index), ownerSalt: m.leaf.ownerSalt, inner: 0n, budgetNote: 0n } }, meta: { kind: "member.remove", title: `Remove ${m.name}`, memberId: m.id, leaf: m.leaf, createdBy: by, view: { member: m.id, name: m.name } } });
    return { member: this.memberView(m), proposal };
  }

  /** Stops the service from proving the member's requests (immediate; removal is on chain). */
  pauseMember(vaultId, memberId, paused) {
    const m = this.member(vaultId, memberId);
    if (!["active", "paused"].includes(m.status)) throw conflict(`member ${m.status}`);
    this.store.update("members", m.id, { status: paused ? "paused" : "active" });
    this.events.emit(m.vaultId, "member.paused", { member: m.id, paused });
    return this.memberView(m);
  }

  // ------------------------------------------------------------------ checks (simulate) and requests

  /** Every check the proof makes, on a transaction, for a member (or the role's draft). */
  check(doc, role, { tx, leaf, spec }) {
    const compiled = leaf ? { permissions: leaf.permissions, policy: leaf.policy } : this.compile(doc, role, spec);
    const { permissions, policy } = compiled;
    const checks = [];
    const add = (ok, label, detail) => checks.push({ ok, label, detail: detail ?? null });
    const nowS = BigInt(Math.floor(this.now() / 1000));
    add(nowS <= BigInt(policy.expiresAt), "Role valid", `until ${iso(policy.expiresAt)}`);
    add(policy.chainIds.map(Number).includes(Number(tx.chainId)), "Chain allowed", String(tx.chainId));
    add(BigInt(tx.value) <= BigInt(policy.maxValue), "ETH sent within the limit", `${formatUnits(BigInt(tx.value), 18)} ≤ ${formatUnits(BigInt(policy.maxValue), 18)}`);
    const fee = BigInt(tx.gas) * BigInt(tx.maxFeePerGas);
    add(fee <= BigInt(policy.maxGasCost), "Network fee within the limit", `${formatUnits(fee, 18)} ≤ ${formatUnits(BigInt(policy.maxGasCost), 18)} ETH`);
    let match = null;
    let best = null;
    permissions.forEach((p, i) => {
      if (match || p.kind !== "evm") return;
      const r = checkCall(p, tx, policy.selfAddress);
      if (r.ok) match = { index: i, permission: p, charged: r.charged };
      else if (r.reason !== "FUNCTION_NOT_ALLOWED" && !best) best = { permission: p, reason: r.reason };
    });
    if (match) add(true, "Allowed by", match.permission.label);
    else if (best) add(false, `Parameters allowed by ${best.permission.label}`, best.reason);
    else add(false, "Function allowed", `${tx.to} ${String(tx.data).slice(0, 10)}`);
    let charged = match?.charged ?? 0n;
    if (match && leaf?.note) {
      const note = leaf.note;
      const rolled = nowS >= BigInt(note.windowStart) + BigInt(policy.budget.period);
      const spent = (rolled ? 0n : BigInt(note.spent)) + charged;
      add(spent <= BigInt(policy.budget.limit), "Within the budget", `$${usd(rolled ? 0n : note.spent)} + $${usd(charged)} ≤ $${usd(policy.budget.limit)}`);
    } else if (match) add(charged <= BigInt(policy.budget.limit), "Within the budget", `$${usd(charged)} ≤ $${usd(policy.budget.limit)}`);
    return { allowed: checks.every((c) => c.ok), checks, permission: match ? { index: match.index, label: match.permission.label } : null, chargedUsd: usd(charged), charged, finality: BigInt(policy.finalAbove ?? 0) > 0n && charged > BigInt(policy.finalAbove) };
  }

  async simulate(vaultId, roleId, body) {
    const doc = this.vault(vaultId);
    const role = this.role(doc.id, roleId);
    const member = body.member ? this.member(doc.id, body.member) : null;
    const spec = body.use === "live" && role.live ? role.live : role.draft;
    const { tx, view } = await this.intents.build(doc.id, body.intent ?? body, { from: role.wallet.address, minNonce: 0 });
    const r = this.check(doc, role, { tx, leaf: member?.leaf && body.use !== "draft" ? member.leaf : null, spec });
    return { allowed: r.allowed, checks: r.checks, permission: r.permission, chargedUsd: r.chargedUsd, transaction: txJson(tx), details: view };
  }

  /** A member asks: the request is checked here (refused at once if it would fail the proof), then
   *  waits for the member's signature (or runs, if `signature` came with it). */
  async createRequest(member, body) {
    const m = this.store.get("members", member.id);
    if (m.status !== "active") throw unprocessable("member_inactive", `member ${m.status}`);
    const doc = this.vault(m.vaultId);
    const role = this.store.get("roles", m.roleId);
    const { intent, bank } = await this.bankIntent(doc, body.intent ?? body);
    const from = role.wallet.address;
    const { tx, view } = await this.intents.build(doc.id, intent, { from, minNonce: this.nextNonce(from, Number(intent.chain ?? intent.transaction?.chainId)) });
    const r = this.check(doc, role, { tx, leaf: m.leaf });
    const payload = { evm: tx };
    const { digest } = payloadTargets(payload);
    const signingHash = g.roleRequestHash({ chainId: await this.gate.chainId(), gate: this.gate.address, leaf: m.leaf.leaf, payloadHash: digest });
    // Outside its rules: refused, or (the role allows it, the default) proposed to the owners, who
    // decide. The member's request follows the owners' proposal.
    const spec = role.live ?? role.draft;
    const canAsk = (spec.outsideRules ?? "ask_owners") === "ask_owners" && body.escalate !== false;
    const reason = r.allowed ? null : whyNot(r.checks) ?? "refused";
    const req = {
      id: newId("req"), vaultId: doc.id, memberId: m.id, roleId: role.id, from, transaction: txJson(tx), details: view, note: body.note ?? null,
      checks: r.checks, permission: r.permission, chargedUsd: r.chargedUsd, charged: r.charged,
      status: r.allowed ? "awaiting_signature" : canAsk ? "awaiting_approval" : "refused", reason,
      signingHash: hex(signingHash), createdAt: new Date(this.now()).toISOString(),
    };
    if (body.dryRun) return requestView({ ...req, ...(req.status === "awaiting_approval" ? { status: "refused", wouldAskOwners: true } : {}) }, this.chains);
    if (req.status === "awaiting_approval") {
      const signing = keccak256(serializeTransaction({ type: "eip1559", ...tx }));
      const title = bank ? `${m.name} asks: pay ${bank.fiatAmount ?? bank.amount} EUR to ${bank.name} (${bank.ibanHint})` : view.type === "transfer" ? `${m.name} asks: send ${view.amount} ${view.asset} to ${view.payee?.name ?? short(view.to)}` : `${m.name} asks: ${view.function?.name ?? "call"} on ${short(view.to)}`;
      const proposal = await this.propose(doc.id, {
        action: { SignForeign: { walletSecret: this.walletSecretOf(doc.state, role.wallet.index), domain: 0n, chain: tx.chainId, payload: signing.slice(2) } },
        foreign: { evmTx: tx },
        meta: { intent, roleId: role.id, kind: bank ? "bank.payout" : "member.request", title, view: { ...view, ...(bank ? { bank } : {}), request: req.id, member: { id: m.id, name: m.name, kind: m.kind }, role: { id: role.id, name: role.name }, outsideRules: r.checks.filter((c) => !c.ok) }, note: body.note ?? null, createdBy: `member:${m.id}`, from, signingHash: signing },
      });
      req.proposalId = proposal.id;
    }
    this.store.put("requests", req);
    this.store.update("members", m.id, { lastRequestAt: req.createdAt });
    this.events.emit(doc.id, r.allowed ? "request.created" : req.status === "awaiting_approval" ? "request.escalated" : "request.refused", { request: req.id, member: m.id, reason: req.reason, ...(req.proposalId ? { proposal: req.proposalId } : {}) });
    if (r.allowed && body.signature) return this.signRequest(m, req.id, body.signature);
    return requestView(req, this.chains);
  }

  request(id, { vaultId, memberId } = {}) {
    const r = this.store.get("requests", id);
    if (!r || (vaultId && r.vaultId !== hex(vaultId)) || (memberId && r.memberId !== memberId)) throw notFound("request");
    return r;
  }

  listRequests({ vaultId, memberId }) {
    return this.store.list("requests", (r) => (!vaultId || r.vaultId === hex(vaultId)) && (!memberId || r.memberId === memberId)).map((r) => requestView(r, this.chains));
  }

  /** `signature`: `{ r, s }` of the member's key over `signingHash`. Then proved and published in
   *  the member's order (budget notes chain), signed by NEAR, broadcast. */
  async signRequest(member, id, signature) {
    const req = this.request(id, { memberId: member.id });
    if (req.status !== "awaiting_signature") throw conflict(`request ${req.status}`);
    const m = this.store.get("members", member.id);
    if (!signature || !verifyStark(m.publicKey, req.signingHash, signature)) throw unprocessable("bad_signature", "signature: { r, s } of the member's key over signingHash");
    this.store.update("requests", req.id, { status: "queued", signature: { r: hex(signature.r), s: hex(signature.s) } });
    const run = (this.memberQueues.get(m.id) ?? Promise.resolve()).then(() => this.runRequest(req.id)).catch(() => {});
    this.memberQueues.set(m.id, run);
    return requestView(this.request(req.id), this.chains);
  }

  runRequest(id) {
    return this.runGroup([id]);
  }

  /** Requests of one member proved together: each one's budget note follows the one before, inside
   *  one proof; their signatures are asked together, their transactions sent in order. A group too
   *  big for the prover is cut in two (and the size remembered). True: all published. */
  async runGroup(ids) {
    if (ids.length > (this.groupMax ?? Infinity)) return this.runHalves(ids);
    const reqs = ids.map((id) => this.request(id));
    const m = this.store.get("members", reqs[0].memberId);
    const set = (id, patch) => this.store.update("requests", id, patch);
    const keys = [];
    try {
      if (m.status !== "active") throw new Error(`member ${m.status}`);
      const leaf = m.leaf;
      const doc = this.vault(m.vaultId);
      const role = this.store.get("roles", m.roleId);
      // Checked again on the latest note (an earlier request may have used the budget).
      const steps = this.checkChain(doc, role, leaf, reqs.map((r) => txFromJson(r.transaction)));
      const bad = steps.findIndex((s) => !s.allowed);
      if (bad >= 0) {
        for (const [k, r] of reqs.entries()) {
          const reason = k === bad || bad >= steps.length ? whyNot(steps[bad].checks) ?? "refused" : "another step of the same batch is refused";
          set(r.id, { status: "refused", reason, ...(steps[k] ? { checks: steps[k].checks } : {}) });
          this.events.emit(m.vaultId, "request.refused", { request: r.id, member: m.id });
        }
        return false;
      }
      const first = steps[0].tx;
      const onChain = await this.chainNonce(reqs[0].from, first.chainId).catch(() => null);
      if (onChain !== null && Number(first.nonce) < onChain) throw new Error(`nonce ${first.nonce} was used meanwhile: send the request again`);
      for (const r of reqs) set(r.id, { status: "proving" });
      const tree = g.permissionTree(leaf.permissions);
      const vaultId = sh.vaultId(doc.state.idSeed);
      const [chainId, roles] = await Promise.all([this.gate.chainId(), this.gate.roleTree()]);
      const salts = steps.map(() => g.randomSalt());
      // Watched before it is published: the relayer must not pass its block before knowing it.
      for (const { tx } of steps) keys.push(this.relayer.expect({ path: v.walletPath({ vault: vaultId, walletSecret: leaf.walletSecret, domain: 0n, chain: tx.chainId }), domain: 0n, foreign: { evmTx: tx }, after: keys.at(-1) }).key);
      const notesAt = (now) => {
        const notes = [leaf.note];
        for (const [k, s] of steps.entries()) notes.push(g.nextBudgetNote({ note: notes[k], period: leaf.policy.budget.period, limit: leaf.policy.budget.limit, amount: s.charged, now, newSalt: salts[k] }));
        return notes;
      };
      const build = (now) => {
        const notes = notesAt(now);
        return steps.map((s, k) => g.roleRequest({ chainId, gate: this.gate.address, role: { vault: vaultId, publicKey: leaf.publicKey, policy: leaf.policy, walletSecret: leaf.walletSecret, roleSecret: leaf.roleSecret, epoch: leaf.epoch }, index: leaf.index, tree: roles, tx: s.tx, note: notes[k], newSalt: salts[k], permission: tree.witness(s.permission.index), signature: reqs[k].signature }));
      };
      const out = await this.gate.submitMany(build);
      const note = notesAt(out.provedAt).at(-1);
      this.store.update("members", m.id, (x) => ({ leaf: { ...x.leaf, note } }));
      const starknetBlock = (await this.gate.blockOf?.(out.transactionHash).catch(() => null)) ?? null;
      for (const [k, r] of reqs.entries()) set(r.id, { status: "published", starknetTransaction: out.transactionHash, starknetBlock, requestKey: keys[k], chargedUsd: steps[k].chargedUsd, ...(k ? { after: keys[k - 1] } : {}) });
      this.relayer.poll?.({ background: true })?.catch?.(() => {});
      return true;
    } catch (e) {
      for (const key of keys) this.relayer.pending?.delete(key);
      if (ids.length > 1 && e.fromProver && !/unreachable/.test(e.message)) {
        this.groupMax = ids.length - 1;
        this.log(`${ids.length} requests do not fit one proof (${String(e.message).slice(0, 120)}): in two`);
        return this.runHalves(ids);
      }
      for (const r of reqs) {
        set(r.id, { status: "failed", reason: String(e.message ?? e).slice(0, 300) });
        this.events.emit(m.vaultId, "request.failed", { request: r.id, member: m.id, error: String(e.message ?? e).slice(0, 300) });
      }
      return false;
    }
  }

  async runHalves(ids) {
    const half = Math.ceil(ids.length / 2);
    if (await this.runGroup(ids.slice(0, half))) return this.runGroup(ids.slice(half));
    for (const id of ids.slice(half)) this.store.update("requests", id, { status: "failed", reason: "the step before it did not go through" });
    return false;
  }

  /** `check` of transactions one after another: each counts on the budget the previous ones leave. */
  checkChain(doc, role, leaf, txs) {
    const now = BigInt(Math.floor(this.now() / 1000));
    let note = leaf.note;
    const out = [];
    for (const tx of txs) {
      const r = this.check(doc, role, { tx, leaf: { ...leaf, note } });
      out.push({ ...r, tx });
      if (!r.allowed) break;
      note = g.nextBudgetNote({ note, period: leaf.policy.budget.period, limit: leaf.policy.budget.limit, amount: r.charged, now, newSalt: 0n });
    }
    return out;
  }

  /** Several transactions of a member, in order, as one: all inside its role or none is taken.
   *  The answer lists them with what to sign (`signingHash` of each). */
  async createBatch(member, body) {
    const m = this.store.get("members", member.id);
    if (m.status !== "active") throw unprocessable("member_inactive", `member ${m.status}`);
    const intents = body.intents;
    if (!Array.isArray(intents) || !intents.length || intents.length > 10) throw bad("intents: 1 to 10, in order");
    if (new Set(intents.map((x) => Number(x?.chain))).size > 1) throw bad("intents: on one chain");
    if (intents.some((x) => x?.type === "bank_payout")) throw bad("intents: transfers and calls only");
    const doc = this.vault(m.vaultId);
    const role = this.store.get("roles", m.roleId);
    const from = role.wallet.address;
    const first = await this.intents.build(doc.id, intents[0], { from, minNonce: this.nextNonce(from, Number(intents[0].chain)) });
    const built = [first, ...(await Promise.all(intents.slice(1).map((x, k) => this.intents.build(doc.id, x, { from, minNonce: Number(first.tx.nonce) + k + 1 }))))];
    built.forEach((b, k) => { b.tx.nonce = Number(first.tx.nonce) + k; });
    const steps = this.checkChain(doc, role, m.leaf, built.map((b) => b.tx));
    const chainId = await this.gate.chainId();
    const allowed = steps.length === built.length && steps.every((s) => s.allowed);
    const id = newId("bat");
    const reqs = built.map(({ tx, view }, k) => {
      const s = steps[k];
      const reason = s ? whyNot(s.checks) ?? null : "a step before it is refused";
      return {
        id: newId("req"), vaultId: doc.id, memberId: m.id, roleId: role.id, from, transaction: txJson(tx), details: view, note: body.note ?? null, batch: { id, index: k, size: built.length },
        checks: s?.checks ?? [], permission: s?.permission ? { index: s.permission.index, label: s.permission.label } : null, chargedUsd: s?.chargedUsd ?? "0", charged: s?.charged ?? 0n,
        status: allowed ? "awaiting_signature" : "refused", reason,
        signingHash: hex(g.roleRequestHash({ chainId, gate: this.gate.address, leaf: m.leaf.leaf, payloadHash: payloadTargets({ evm: tx }).digest })), createdAt: new Date(this.now()).toISOString(),
      };
    });
    if (allowed && !body.dryRun) {
      for (const r of reqs) {
        this.store.put("requests", r);
        this.events.emit(doc.id, "request.created", { request: r.id, member: m.id, reason: null });
      }
      this.store.update("members", m.id, { lastRequestAt: reqs[0].createdAt });
    }
    return { id, status: allowed ? "awaiting_signature" : "refused", requests: reqs.map((r) => requestView(r, this.chains)) };
  }

  batch(member, id) {
    const reqs = this.store.list("requests", (r) => r.batch?.id === id && r.memberId === member.id).sort((a, b) => a.batch.index - b.batch.index);
    if (!reqs.length) throw notFound("batch");
    return reqs;
  }

  batchView(member, id) {
    return { id, requests: this.batch(member, id).map((r) => requestView(r, this.chains)) };
  }

  /** `signatures`: one `{ r, s }` per request, over its `signingHash`. */
  signBatch(member, id, signatures) {
    const reqs = this.batch(member, id);
    const m = this.store.get("members", member.id);
    if (reqs.some((r) => r.status !== "awaiting_signature")) throw conflict("this batch is not waiting for signatures");
    if (!Array.isArray(signatures) || signatures.length !== reqs.length || reqs.some((r, k) => !signatures[k] || !verifyStark(m.publicKey, r.signingHash, signatures[k]))) throw unprocessable("bad_signature", "signatures: one { r, s } of the member's key per request, over its signingHash");
    reqs.forEach((r, k) => this.store.update("requests", r.id, { status: "queued", signature: { r: hex(signatures[k].r), s: hex(signatures[k].s) } }));
    const run = (this.memberQueues.get(m.id) ?? Promise.resolve()).then(() => this.runGroup(reqs.map((r) => r.id))).catch(() => {});
    this.memberQueues.set(m.id, run);
    return this.batchView(member, id);
  }

  // ------------------------------------------------------------------ payees

  payee(vaultId, id) {
    const p = this.store.get("payees", id);
    if (!p || p.vaultId !== hex(vaultId) || p.deletedAt) throw notFound("payee");
    return p;
  }

  /** A payee that may be paid: added by an owner, or confirmed by one. */
  usablePayee(vaultId, id) {
    const p = this.payee(vaultId, id);
    if (p.unconfirmed) throw unprocessable("payee_unconfirmed", `${p.name}: an owner must confirm this payee first (console, Payees)`);
    return p;
  }

  /** A confirmed payee at this address (named in what the owners read). */
  payeeAt(vaultId, address) {
    return this.listPayees(vaultId).find((p) => !p.unconfirmed && p.address?.toLowerCase() === String(address).toLowerCase());
  }

  listPayees(vaultId) {
    return this.store.list("payees", (p) => p.vaultId === hex(vaultId) && !p.deletedAt);
  }

  /** `owner`: asked by an owner's session. From an API key (a server, an admin agent), a payee
   *  waits for an owner: a name on the wrong address is how a payment gets diverted. */
  createPayee(vaultId, body, by, { owner = true } = {}) {
    const doc = this.vault(vaultId);
    if (!body.name) throw bad("name required");
    const iban = body.iban ? String(body.iban).replace(/\s+/g, "").toUpperCase() : null;
    if (iban && !/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(iban)) throw bad("iban: an IBAN");
    if (!iban && !/^0x[0-9a-fA-F]{40}$/.test(body.address ?? "")) throw bad("address: an EVM address (or iban for a bank payee)");
    if (body.holderType && !["Business", "Individual"].includes(body.holderType)) throw bad("holderType: Business or Individual");
    const p = { id: newId("pay"), vaultId: doc.id, name: body.name, rail: iban ? "sepa" : "crypto", address: iban ? null : body.address, iban, holderType: iban ? body.holderType ?? "Business" : null, chains: body.chains ?? null, email: body.email ?? null, reference: body.reference ?? null, ...(owner ? {} : { unconfirmed: true }), createdBy: by, createdAt: new Date(this.now()).toISOString() };
    this.store.put("payees", p);
    this.events.emit(doc.id, owner ? "payee.created" : "payee.proposed", { payee: p.id });
    return p;
  }

  updatePayee(vaultId, id, body, by, { owner = true } = {}) {
    const p = this.payee(vaultId, id);
    if (body.address !== undefined && !/^0x[0-9a-fA-F]{40}$/.test(body.address)) throw bad("address: an EVM address");
    const allowed = Object.fromEntries(["name", "address", "chains", "email", "reference", "holderType"].filter((k) => body[k] !== undefined).map((k) => [k, body[k]]));
    const { name, address, chains, ...rest } = allowed;
    const sensitive = Object.fromEntries(Object.entries({ name, address, chains }).filter(([k, v]) => v !== undefined && JSON.stringify(v) !== JSON.stringify(p[k])));
    if (!owner && Object.keys(sensitive).length) {
      // Who is paid changes only with an owner: the current payee stays in use until then.
      this.store.update("payees", p.id, { ...rest, proposed: { ...sensitive, by, at: new Date(this.now()).toISOString() } });
      this.events.emit(p.vaultId, "payee.proposed", { payee: p.id });
      return this.payee(vaultId, id);
    }
    this.store.update("payees", p.id, { ...allowed, ...(owner ? { unconfirmed: false, proposed: null } : {}) });
    this.events.emit(p.vaultId, "payee.updated", { payee: p.id });
    return this.payee(vaultId, id);
  }

  /** An owner accepts what an API key asked for (a new payee, or a change of name or address). */
  confirmPayee(vaultId, id, by) {
    const p = this.payee(vaultId, id);
    if (!p.unconfirmed && !p.proposed) throw conflict("nothing to confirm");
    const { by: _b, at: _a, ...change } = p.proposed ?? {};
    this.store.update("payees", p.id, { ...change, unconfirmed: false, proposed: null, confirmedBy: by });
    this.events.emit(p.vaultId, "payee.confirmed", { payee: p.id, by });
    return this.payee(vaultId, id);
  }

  rejectPayee(vaultId, id) {
    const p = this.payee(vaultId, id);
    if (p.unconfirmed) return this.deletePayee(vaultId, id);
    if (!p.proposed) throw conflict("nothing to reject");
    this.store.update("payees", p.id, { proposed: null });
    return this.payee(vaultId, id);
  }

  // ------------------------------------------------------------------ what moved

  /** The account's operations, latest first: payments, swaps (one line each), calls. */
  transactions(vaultId) {
    const id = hex(vaultId);
    return transactionsOf({ requests: this.store.list("requests", (r) => r.vaultId === id), members: this.members(id), payments: this.listProposals(id), chains: this.chains });
  }

  /** Broadcast requests: mined or not, and what they moved (kept with the request). */
  async settle() {
    this.settling ??= new Set();
    const open = this.store.list("requests", (r) => r.status === "executed" && r.transactionHash && !r.settled && !this.settling.has(r.id)).slice(0, 10);
    await Promise.all(open.map(async (r) => {
      this.settling.add(r.id);
      try {
        const { status, transfers } = await receiptOf(this.intents, { chainId: Number(r.transaction.chainId), hash: r.transactionHash, wallet: r.from });
        if (status === "pending") return;
        this.store.update("requests", r.id, { settled: { status, transfers, at: new Date(this.now()).toISOString() } });
        if (status === "reverted") this.events.emit(r.vaultId, "transaction.reverted", { request: r.id, member: r.memberId, transactionHash: r.transactionHash });
      } finally {
        this.settling.delete(r.id);
      }
    }));
  }

  // ------------------------------------------------------------------ swaps

  /** Prices a swap from the wallet a member acts on, with the transactions it takes. */
  quoteSwap(member, body) {
    return quoteSwap(this.intents, this.store.get("roles", member.roleId).wallet.address, body);
  }

  requestReceipt(member, id) {
    const r = this.request(id, { memberId: member.id });
    return receiptOf(this.intents, { chainId: Number(r.transaction.chainId), hash: r.transactionHash, wallet: r.from });
  }

  deletePayee(vaultId, id) {
    const p = this.payee(vaultId, id);
    this.store.update("payees", p.id, { deletedAt: new Date(this.now()).toISOString() });
    this.events.emit(p.vaultId, "payee.deleted", { payee: p.id });
    return { deleted: true };
  }

  // ------------------------------------------------------------------ service loop

  /** After a restart: published requests wait for their NEAR signature again; interrupted ones
   *  are failed (the member sends them again). */
  async resume() {
    for (const r of this.store.list("requests", (x) => ["queued", "proving"].includes(x.status))) this.store.update("requests", r.id, { status: "failed", reason: "interrupted by a restart: send it again" });
    for (const r of this.store.list("requests", (x) => x.status === "published")) {
      const m = this.store.get("members", r.memberId);
      const doc = this.store.get("vaults", r.vaultId);
      if (!m?.leaf || !doc) continue;
      const tx = txFromJson(r.transaction);
      const path = v.walletPath({ vault: sh.vaultId(doc.state.idSeed), walletSecret: m.leaf.walletSecret, domain: 0n, chain: tx.chainId });
      this.relayer.expect({ path, domain: 0n, foreign: { evmTx: tx }, after: r.after });
      // The relayer looks again from the request's block.
      const block = r.starknetBlock ?? (await this.gate.blockOf?.(r.starknetTransaction).catch(() => null));
      if (block !== null && block !== undefined) this.relayer.cursor = Math.min(this.relayer.cursor ?? block, block);
    }
  }

  /** Signed and broadcast results (proposals and requests), due changes, webhooks. */
  async tick() {
    for (const p of this.shielded.proposals.values()) {
      if (p.action.SignForeign && p.result && !p.resultSeen) {
        p.resultSeen = true;
        this.shielded.persist();
        const vaultId = hex(sh.vaultId(p.state.idSeed));
        const hash = typeof p.result.broadcast === "string" ? p.result.broadcast : null;
        this.events.emit(vaultId, hash ? "transaction.broadcast" : "transaction.signed", { proposal: p.id, transactionHash: hash, error: p.result.broadcast?.error ?? null });
      }
    }
    for (const r of this.store.list("requests", (x) => x.status === "published" && x.requestKey)) {
      const done = this.relayer.done.get(r.requestKey);
      if (!done) continue;
      const hash = typeof done.broadcast === "string" ? done.broadcast : null;
      this.store.update("requests", r.id, { status: hash ? "executed" : "signed", transactionHash: hash, signedTransaction: done.signedTransaction ?? null, broadcastError: done.broadcast?.error ?? null });
      this.events.emit(r.vaultId, "request.executed", { request: r.id, member: r.memberId, transactionHash: hash });
    }
    for (const r of this.store.list("requests", (x) => x.status === "awaiting_approval" && x.proposalId)) {
      let p = this.shielded.proposals.get(String(r.proposalId));
      while (p?.replacedBy) p = this.shielded.proposals.get(String(p.replacedBy));
      if (!p) continue;
      if (p.id !== r.proposalId) this.store.update("requests", r.id, { proposalId: p.id });
      if (p.status === "cancelled" || (p.status === "stale" && !p.replacedBy)) {
        this.store.update("requests", r.id, { status: "rejected", reason: "the owners did not approve it" });
        this.events.emit(r.vaultId, "request.rejected", { request: r.id, member: r.memberId, proposal: p.id });
      } else if (p.result) {
        const hash = typeof p.result.broadcast === "string" ? p.result.broadcast : null;
        this.store.update("requests", r.id, { status: hash ? "executed" : "signed", transactionHash: hash, approvedByOwners: true, broadcastError: p.result.broadcast?.error ?? null });
        this.events.emit(r.vaultId, "request.executed", { request: r.id, member: r.memberId, transactionHash: hash, approvedByOwners: true });
      }
    }
    this.settle().catch((e) => this.log(`receipts: ${e.message}`));
    await this.applyDue();
    await this.events.deliver();
  }
}

/** Why a check failed, in words (the checks' labels say what should hold). */
const WHY = { "Role valid": "the role has expired", "Chain allowed": "this chain is not in the role", "ETH sent within the limit": "more ETH than the role may send at once", "Network fee within the limit": "the network fee is over the role's limit", "Function allowed": "this action is not in the role", "Within the budget": "over the budget" };
const whyNot = (checks) => {
  const c = checks.find((x) => !x.ok);
  return c ? WHY[c.label] ?? (c.label.startsWith("Parameters allowed by ") ? `a value is outside the rule "${c.label.slice(22)}"` : c.label) : undefined;
};
const short = (a) => (a ? `${String(a).slice(0, 6)}…${String(a).slice(-4)}` : "?");
const clean = (spec) => JSON.parse(JSON.stringify(spec ?? {}));
const rolesStatus = (draft, live) => (!live ? "draft" : JSON.stringify(draft) === JSON.stringify(live) ? "active" : "changed");
const txJson = (tx) => ({ chainId: Number(tx.chainId), nonce: Number(tx.nonce), to: tx.to, value: String(tx.value), data: tx.data, gas: String(tx.gas), maxFeePerGas: String(tx.maxFeePerGas), maxPriorityFeePerGas: String(tx.maxPriorityFeePerGas) });
const txFromJson = (t) => ({ chainId: t.chainId, nonce: t.nonce, to: t.to, value: BigInt(t.value), data: t.data, gas: BigInt(t.gas), maxFeePerGas: BigInt(t.maxFeePerGas), maxPriorityFeePerGas: BigInt(t.maxPriorityFeePerGas) });

function requestView(r, chains) {
  const chain = chains[Number(r.transaction?.chainId)];
  const { charged: _c, requestKey: _k, signature: _s, ...rest } = r;
  return { ...rest, explorer: r.transactionHash && chain?.explorer ? `${chain.explorer}/tx/${r.transactionHash}` : null };
}

/** What changes between the live role and the draft, permission by permission and in the limits. */
export function diffSpecs(live, draft) {
  if (!draft) return [];
  if (!live) return [{ change: "added", what: "role", detail: draft.name }];
  const key = (p) => (p.protocol ? `${p.protocol}@${p.chain}` : `${p.type}:${p.to ?? (p.tokens ?? []).join(",")}@${p.chain}:${p.function ?? ""}`);
  const label = (p) => p.label ?? (p.protocol ? `${p.protocol} on ${p.chain}` : p.type === "transfer" ? `transfers of ${(p.tokens ?? []).join(", ")}` : `${p.function ?? "any function"} on ${p.to}`);
  const out = [];
  const a = new Map((live.permissions ?? []).map((p) => [key(p), p]));
  const b = new Map((draft.permissions ?? []).map((p) => [key(p), p]));
  for (const [k, p] of b) if (!a.has(k)) out.push({ change: "added", what: "permission", detail: label(p) });
  for (const [k, p] of a) if (!b.has(k)) out.push({ change: "removed", what: "permission", detail: label(p) });
  for (const [k, p] of b) if (a.has(k) && JSON.stringify(a.get(k)) !== JSON.stringify(p)) out.push({ change: "modified", what: "permission", detail: label(p), before: a.get(k), after: p });
  if (JSON.stringify(live.limits ?? {}) !== JSON.stringify(draft.limits ?? {})) out.push({ change: "modified", what: "limits", before: live.limits ?? {}, after: draft.limits ?? {} });
  if (live.name !== draft.name) out.push({ change: "modified", what: "name", before: live.name, after: draft.name });
  return out;
}

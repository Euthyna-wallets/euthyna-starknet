// The API's domain: vaults, proposals (what the owners approve), owners and recovery, roles and
// their members, members' requests, payees. HTTP lives in app.mjs; this is plain methods, tested
// offline with mocked chains.
//
// Trust: the service holds the vaults' states and the roles' hidden policies (its prover sees them
// anyway). It cannot move funds: every action needs the owners' signatures, every member request
// the member's own key, and the proofs check both. Knowing a vault's secret does not help: its id
// commits to its first owners, and later states only come out of proven actions.
import { erc20Abi, formatUnits, keccak256, serializeTransaction } from "viem";
import * as g from "../gate.mjs";
import * as sh from "../shielded.mjs";
import * as v from "../vault.mjs";
import * as box from "../state_box.mjs";
import { checkCall, checkSolana, feeCharge, priceIn } from "../permissions/evaluate.mjs";
import { PROGRAMS as SOLANA_PROGRAMS, isSolana, keyBytes as solanaKey } from "../protocols/solana.mjs";
import { decodeMessage, explorerOf, feeOf } from "./solana.mjs";
import { bytesToHex, hexToBytes } from "../bytes.mjs";
import { payloadTargets } from "../role_payloads.mjs";
import { verifyStark, ownerIdentity } from "./auth.mjs";
import * as btc from "../bitcoin_owner.mjs";
import * as wo from "../wallet_owners.mjs";
import { quoteSwap, receiptOf } from "./swap.mjs";
import { transactionsOf } from "./transactions.mjs";
import { allowedBy, budgetOf, explainTransaction, whyAsked } from "./explain.mjs";
import { contractAbi } from "./abi.mjs";
import { ApiError, bad, conflict, notFound } from "./http.mjs";
import { NO_CAP, compileRole, describe, foreignTokens, makeContext, priceNeeds } from "./roles.mjs";
import { newId } from "./store.mjs";
import { readMessage } from "../messages.mjs";

const hex = (x) => `0x${BigInt(x).toString(16)}`;
const usd = (micro) => formatUnits(BigInt(micro ?? 0), 6);
const iso = (s) => new Date(Number(s) * 1000).toISOString();
const MASK = (1n << 128n) - 1n;
const OPEN = new Set(["pending", "approved", "queued", "proving"]);
const IN_FLIGHT = new Set(["approved", "queued", "proving"]);
const unprocessable = (code, message, details) => new ApiError(422, code, message, details);

/** 65-byte signature (hex) -> the five felts the vault checks; `typed`: made on the action itself
 *  (EIP-712), not on its digest (EIP-191). Felts pass through. */
export function ethSignatureFelts(signature, { typed = false } = {}) {
  if (Array.isArray(signature)) return signature.map(BigInt);
  const h = String(signature ?? "").replace(/^0x/, "");
  if (h.length !== 130) throw bad("signature: 65 bytes hex (personal_sign of the digest)");
  const r = BigInt(`0x${h.slice(0, 64)}`);
  const s = BigInt(`0x${h.slice(64, 128)}`);
  const y = parseInt(h.slice(128, 130), 16);
  return [r & MASK, r >> 128n, s & MASK, s >> 128n, BigInt(y >= 27 ? y - 27 : y), ...(typed ? [1n] : [])];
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

const boxKeyHex = (key) => {
  const k = Buffer.from(String(key ?? "").replace(/^0x/, ""), "hex").toString("hex");
  if (k.length !== 64) throw bad("boxKey: a public box key (32 bytes, hex)");
  return k;
};

export class VaultApi {
  /**
   * `shielded`: ShieldedService; `wallets.address(path, domain)`: NEAR-derived address;
   * `gate`: { address, chainId(), leafIndex(txHash, leaf), roleTree(), submitMany(build), prices(rules,
   *  block?) -> what the policy's prices count for, refreshPrices(pairs)? };
   * `prices`: Prices (prices.mjs), what tokens are worth when a role is made;
   * `relayer`: { expect, done }; `boxKey`: the service's own box key (always a recipient, so the
   * service can rebuild a vault from the chain); `solana`: cluster name of the vaults' Solana wallet.
   */
  /** `solanaApi`: SolanaService (api/solana.mjs): roles on Solana clusters. */
  constructor({ store, events, intents, chains, shielded, wallets, gate, relayer, boxKey, prices = null, bank = null, solana = "solana-devnet", solanaApi = null, starknet = null, fetchAbi = (chain, address) => contractAbi(chain, address, { raw: true }), now = () => Date.now(), log = () => {} }) {
    Object.assign(this, { store, events, intents, chains, shielded, wallets, gate, relayer, boxKey, prices, bank, solana, solanaApi, starknet, fetchAbi, now, log });
    shielded.onPublished = (p, next) => this.published(p, next);
    shielded.onFailed = (p) => this.failed(p);
    shielded.beforeExecute = (p) => this.nonceCheck(p);
    shielded.recipientsFor = (p, next) => this.readers(this.vault(p.state.id), next.config);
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
    return hex(p.state.id);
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
    const state = sh.firstState({ seed: v.randomSecret(), config });
    const id = hex(state.id);
    const labels = this.labelsOf([...owners, ...guardians]);
    const doc = { id, name: body.name ?? "Vault", state, commitment: sh.stateCommitment(state), boxKeys: {}, ...labels, createdBy: identity ?? null, createdAt: new Date(this.now()).toISOString(), walletIndex: 0 };
    // Whoever creates it reads its state from the chain with their own key.
    const mine = body.boxKey ?? body.boxKeys?.[0];
    if (mine) doc.boxKeys[identity ?? owners[0].identity] = boxKeyHex(mine);
    doc.creationTx = (await this.shielded.create({ state, recipients: this.readers(doc, config) })).transactionHash;
    doc.wallets = await this.deriveWallets(state);
    this.store.put("vaults", doc);
    this.events.emit(id, "vault.created", { transactionHash: doc.creationTx });
    return this.vaultView(doc);
  }

  /** What the console shows of people: `{ names, displays, via }` by identity. Labels only. */
  labelsOf(people) {
    const pick = (k) => Object.fromEntries(people.filter((o) => o[k]).map((o) => [o.identity, o[k]]));
    return { names: pick("name"), displays: pick("display"), via: pick("via") };
  }

  /** Box keys a state is sealed for: those the owners and guardians of its configuration gave for
   *  themselves, and the service's. Nobody can add a key for someone else. */
  readers(doc, config) {
    const keys = [...config.owners, ...(config.guardians ?? [])].map((o) => doc.boxKeys?.[ownerIdentity(o)]).filter(Boolean).map((k) => Uint8Array.from(Buffer.from(k, "hex")));
    return this.boxKey ? [...keys, this.boxKey.publicKey] : keys;
  }

  walletSecretOf(state, index = 0) {
    return v.walletSecret({ seed: state.seed, chain: 1, index });
  }

  async deriveWallets(state, index = 0) {
    const vaultId = state.id;
    const secret = this.walletSecretOf(state, index);
    const evm = await this.wallets.address(v.walletPath({ vault: vaultId, walletSecret: secret, domain: 0n, chain: 1 }), 0n);
    // The same secret on every chain: the account's Solana wallet is the one its roles on the
    // account's wallet act on.
    const sol = await this.wallets
      .address(v.walletPath({ vault: vaultId, walletSecret: secret, domain: 1n, chain: this.solana }), 1n)
      .catch(() => null);
    return { evm: evm.address ?? evm, ...(sol ? { solana: sol.address ?? sol, solanaCluster: this.solana } : {}) };
  }

  /** An owner or guardian, as people read them. `asked`: labels of a proposal not approved yet, for
   *  people the account does not know (a name it already has is never changed by a proposal). */
  personOf(doc, o, asked = {}) {
    const identity = ownerIdentity(o);
    const via = doc.via?.[identity] ?? asked.via?.[identity];
    return { address: BigInt(o.kind) === 1n && !via ? `0x${BigInt(o.id).toString(16).padStart(40, "0")}` : doc.displays?.[identity] ?? asked.displays?.[identity] ?? null, kind: via ?? ["starknet_account", "ethereum", "passkey", "email", "bitcoin", "starknet", "solana"][Number(o.kind)] ?? String(o.kind), identity, name: doc.names?.[identity] ?? asked.names?.[identity] ?? null, ...(via ? { key: `0x${BigInt(o.id).toString(16).padStart(40, "0")}` } : {}) };
  }

  vaultView(doc) {
    const c = doc.state.config;
    const person = (o) => this.personOf(doc, o);
    const waiting = (hash, after, more) => (BigInt(hash ?? 0) === 0n ? null : { appliesAt: iso(after), ...more });
    const asked = doc.pendingChange?.config;
    const recovery = doc.pendingRecovery;
    return {
      id: doc.id, name: doc.name, owners: c.owners.map(person), threshold: Number(c.threshold), guardians: (c.guardians ?? []).map(person), guardianThreshold: Number(c.guardianThreshold ?? 0),
      adminDelayHours: Number(c.adminDelay ?? 0) / 3600, recoveryDelayDays: Number(c.recoveryDelay ?? 0) / 86400,
      // What waits for its delay: the owners' change, and the guardians' recovery (the owners can cancel each).
      pending: waiting(doc.state.change, doc.state.changeAfter, asked ? { owners: asked.owners.map((o) => this.personOf(doc, o, doc.pendingChange.labels)), threshold: Number(asked.threshold) } : {}),
      recovery: waiting(doc.state.recovery, doc.state.recoveryAfter, recovery ? { owners: recovery.owners.map((o) => this.personOf(doc, o, recovery.labels)), threshold: Number(recovery.threshold) } : {}),
      wallets: [{ chain: "evm", address: doc.wallets?.evm ?? null, chains: Object.keys(this.chains).map(Number) }, ...(doc.wallets?.solana ? [{ chain: doc.wallets.solanaCluster, address: doc.wallets.solana }] : [])],
      createdAt: doc.createdAt, nonce: Number(doc.state.nonce),
    };
  }

  /** Labels. `owner`: an API key may rename the account, not the people (a name on the wrong address
   *  is how an approval gets stolen). */
  rename(id, { name, names }, { owner = true } = {}) {
    const doc = this.vault(id);
    if (names && !owner) throw new ApiError(403, "forbidden", "only an owner names the owners");
    this.store.update("vaults", doc.id, (d) => ({ name: name ?? d.name, names: { ...d.names, ...(names ?? {}) } }));
    return this.vaultView(doc);
  }

  /** An owner (or guardian) gives their own box key: the next sealed states open with it. */
  addBoxKey(id, identity, key) {
    const doc = this.vault(id);
    this.store.update("vaults", doc.id, (d) => ({ boxKeys: { ...d.boxKeys, [identity]: boxKeyHex(key) } }));
    return { identity, saved: true };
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
    if (!p || hex(p.state.id) !== hex(vaultId)) throw notFound("proposal");
    return p;
  }

  proposalView(p) {
    const doc = this.store.get("vaults", hex(p.state.id));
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
      result: p.foreign?.digest ? { status: result?.signature ? "signed" : p.status === "published" ? "signing" : null, signature: result?.signature ?? null } : sh.signatureOf(p.action) ? { status: broadcast ? "broadcast" : result?.broadcast?.error ? "broadcast_failed" : p.status === "published" ? "signing" : null, transactionHash: broadcast, explorer: broadcast && chain?.explorer ? `${chain.explorer}/tx/${broadcast}` : null, error: result?.broadcast?.error ?? null } : null,
    };
  }

  /** Where an action is: { step, seconds (in this step), took: { step: seconds } }.
   *  step: approvals | queued | proof | publish | sign | done | failed (with `failed`: at which). */
  progressOf(p, result) {
    const s = p.stages ?? {};
    const at = { queued: s.approved, proof: s.proving, publish: s.publishing, sign: p.publishedAt, done: s.signed };
    const sign = Boolean(sh.signatureOf(p.action));
    const reached = p.status === "failed" ? "failed" : ["cancelled", "stale"].includes(p.status) ? p.status : p.status === "pending" ? "approvals" : ["approved", "queued"].includes(p.status) ? "queued" : p.status === "proving" ? (s.publishing ? "publish" : "proof") : !sign || typeof result?.broadcast === "string" || (p.foreign?.digest && result?.signature) ? "done" : result?.broadcast?.error ? "failed" : "sign";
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
    const said = (o) => { const x = this.personOf(doc, o, m.labels); return `${x.name ? `${x.name} · ` : ""}${x.address ?? x.kind}`; };
    const role = (r) => { const x = this.store.get("roles", r); return x && x.vaultId === doc.id ? x : null; };
    const plain = (type, headline, rows = [], more = {}) => ({ type, headline, about: null, rows, warnings: [], contract: null, function: null, why: null, ...more });
    const rules = (spec) => [...allowedBy(spec, about).map((value, k) => ({ label: k ? "" : "On its own, it may", value })), ...(budgetOf(spec) ? [{ label: "Up to", value: budgetOf(spec) }] : []), { label: "Beyond that", value: spec?.outsideRules === "refuse" ? "Refused" : "It asks the owners" }];

    if (p.foreign?.digest) {
      const chain = this.chains[Number(view.chain)] ?? null;
      const read = view.read ?? readMessage(view.message, this.messageContext(chain, view.from));
      const asker = view.app ? `Asked by ${view.app.name ?? "a dApp"}${view.app.url ? ` (${view.app.url})` : ""}. ` : "";
      return plain(read.kind, read.headline, read.rows, { about: `${asker}The account's wallet signs it once the owners approve; no transaction is sent.`, warnings: read.warnings, network: chain?.name ?? null, digest: view.digest });
    }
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
    if (p.action.ProposeRecovery) return plain("owners", "Recovers the account: the guardians replace its owners", [...p.action.ProposeRecovery.owners.map((o) => ({ label: "New owner", value: said(o) })), { label: "Signatures needed", value: `${p.action.ProposeRecovery.threshold} of ${p.action.ProposeRecovery.owners.length}` }], { about: "It applies after the recovery delay, unless a current owner cancels it.", warnings: ["Make sure it is really them: call the person who asks."] });
    if (m.kind === "owners.apply") return plain("owners", p.action.ApplyRecovery ? "Puts the recovery into effect" : "Puts the approved change of owners into effect", [], { about: "Already approved: nothing to sign." });
    if (p.action.CancelChange) return plain("owners", "Cancels the change of owners that is waiting", []);
    if (p.action.CancelRecovery) return plain("owners", "Cancels the recovery the guardians asked for", []);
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
    return [...this.shielded.proposals.values()].filter((p) => hex(p.state.id) === id && (!status || status.split(",").includes(p.status))).map((p) => this.proposalView(p));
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
    const vaultId = hex(p.state.id);
    const doc = this.vault(vaultId);
    const role = p.meta.roleId ? this.store.get("roles", p.meta.roleId) : null;
    const index = role ? role.wallet.index : 0;
    const built = await this.intents.build(doc.id, p.meta.intent, { from: p.meta.from, minNonce: this.nextNonce(p.meta.from, p.foreign.evmTx.chainId) });
    const action = { SignEvm: { walletSecret: this.walletSecretOf(doc.state, index), tx: built.tx } };
    const again = await this.propose(doc.id, { action, foreign: { evmTx: built.tx }, meta: { ...p.meta, signingHash: built.signingHash, view: { ...p.meta.view, ...built.view, maxNetworkFee: built.maxNetworkFee } } });
    p.replacedBy = again.id;
    this.shielded.persist();
    this.events.emit(doc.id, "proposal.stale", { proposal: p.id, replacedBy: again.id, reason: "nonce" });
    return again;
  }

  async propose(vaultId, { action, foreign, meta, after }) {
    // Never on a state used up elsewhere: the chain's newest first.
    if (!after) await this.catchUp(vaultId).catch((e) => { if (e instanceof ApiError) throw e; this.log(`catch-up of ${vaultId}: ${e.message}`); });
    const doc = this.vault(vaultId);
    const state = after ? meta.predictedState : doc.state;
    const out = await this.shielded.propose({ state, action, foreign, after, meta: { ...meta, predictedState: undefined } });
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

  /** A payment or a contract call from the vault's wallet (or a bank payout, or a message a dApp
   *  asks it to sign). `app`: { name, url } of the dApp that asks, shown to the owners. */
  async proposeTransaction(vaultId, raw, by) {
    const doc = this.vault(vaultId);
    if (raw?.type === "message" || raw?.type === "typed_data") return this.proposeMessage(doc, raw, by);
    const app = appOf(raw?.app);
    const { intent: body, bank } = await this.bankIntent(doc, raw);
    delete body.app;
    if (bank) Object.assign(body, { note: raw.note });
    const from = doc.wallets.evm;
    const chainId = Number(body.chain);
    const built = await this.intents.build(doc.id, body, { from, minNonce: this.nextNonce(from, chainId) });
    const { tx, view, signingHash } = built;
    const action = { SignEvm: { walletSecret: this.walletSecretOf(doc.state), tx } };
    // A call without data sends the chain's coin: said as a payment.
    const coin = !view.data || view.data === "0x";
    const named = (to) => this.payeeAt(doc.id, to)?.name ?? doc.state.config.owners.map((o) => this.personOf(doc, o)).find((o) => o.address?.toLowerCase() === String(to).toLowerCase())?.name ?? short(to);
    const said = bank ? `Pay ${bank.fiatAmount ?? bank.amount} EUR to ${bank.name} (${bank.ibanHint})` : view.type === "transfer" ? `Send ${view.amount} ${view.asset} to ${view.payee?.name ?? short(view.to)}` : coin ? `Send ${formatUnits(BigInt(tx.value), 18)} ${this.chains[chainId]?.symbol ?? "ETH"} to ${named(view.to)}` : `Call ${view.function?.name ?? view.data?.slice(0, 10) ?? "contract"} on ${short(view.to)}`;
    const title = app?.name ? `${said} · ${app.name}` : said;
    return this.propose(doc.id, { action, foreign: { evmTx: tx }, meta: { intent: body, kind: bank ? "bank.payout" : view.type === "transfer" || coin ? "payment" : "contract_call", title, view: { ...view, maxNetworkFee: built.maxNetworkFee, ...(bank ? { bank } : {}), ...(app ? { app } : {}) }, note: body.note ?? null, createdBy: by, from, signingHash } });
  }

  /** A message a dApp asks the account's EVM wallet to sign (`personal_sign`, EIP-712): read in
   *  words (or refused), the owners approve its hash, the vault signs it; the proposal's
   *  `result.signature` is what the dApp gets. */
  async proposeMessage(doc, raw, by) {
    const { chain, message, hash } = this.intents.message(raw);
    const from = doc.wallets.evm;
    let read;
    try {
      read = readMessage(message, this.messageContext(chain, from));
    } catch (e) {
      throw bad(`refused: ${e.message}`);
    }
    const app = appOf(raw.app);
    const action = { SignForeign: { walletSecret: this.walletSecretOf(doc.state), domain: 0n, chain: BigInt(chain.id), payload: hash.slice(2) } };
    const title = `${read.headline}${app?.name ? ` · ${app.name}` : ""}`;
    return this.propose(doc.id, { action, foreign: { digest: hash }, meta: { kind: "message", title, view: { type: raw.type, chain: chain.id, from, message, read, digest: hash, ...(app ? { app } : {}) }, note: raw.note ?? null, createdBy: by, from } });
  }

  messageContext(chain, account) {
    const tokenAt = (a) => Object.values(chain?.tokens ?? {}).find((x) => String(x.address).toLowerCase() === String(a).toLowerCase()) ?? null;
    return { account, chainId: chain?.id, tokenAt, amountOf: (raw, x) => (x ? `${formatUnits(BigInt(raw), x.decimals)} ${x.symbol}` : `${BigInt(raw)} units of an unknown token`) };
  }

  /** What an owner signs, whole: their device recomputes the digest from it (verify.mjs) instead of
   *  trusting this service. Guardians get the action and the state's hash only. */
  signing(vaultId, id, identity) {
    const p = this.rawProposal(vaultId, id);
    const doc = this.vault(vaultId);
    const owner = doc.state.config.owners.some((o) => ownerIdentity(o) === identity);
    const m = p.meta ?? {};
    return {
      owner, contract: this.shielded.contract, state: owner ? p.state : null, commitment: p.commitment, action: p.action, digest: p.digest,
      // What a role's hash stands for: its rules and the member's key.
      ...(owner && m.leaf ? { leaf: { publicKey: m.leaf.publicKey, policy: m.leaf.policy, walletSecret: m.leaf.walletSecret, roleSecret: m.leaf.roleSecret, epoch: m.leaf.epoch }, spec: m.spec ?? null } : {}),
    };
  }

  /** `typed`: the Ethereum signature is of the action itself (EIP-712, clear_signing.mjs). */
  async approve(vaultId, id, { address, signature, typed, signer, bitcoin, starknet, solana }) {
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
      felts = ethSignatureFelts(signature, { typed: Boolean(typed) });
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
    const vaultId = hex(p.state.id);
    const doc = this.store.get("vaults", vaultId);
    if (!doc) return;
    const old = doc.commitment;
    const patch = { state: next, commitment: sh.stateCommitment(next) };
    if (p.action.ProposeConfig) patch.pendingChange = { config: p.action.ProposeConfig, labels: p.meta?.labels ?? {} };
    if (p.action.ProposeRecovery) patch.pendingRecovery = { ...p.action.ProposeRecovery, labels: p.meta?.labels ?? {} };
    // Their names become the account's when they come in, not when someone asks.
    const applied = p.action.ApplyConfig ? doc.pendingChange : p.action.ApplyRecovery ? doc.pendingRecovery : null;
    if (applied) for (const k of ["names", "displays", "via"]) patch[k] = { ...applied.labels?.[k], ...doc[k] };
    if (BigInt(next.change) === 0n) patch.pendingChange = null;
    if (BigInt(next.recovery) === 0n) patch.pendingRecovery = null;
    this.store.update("vaults", vaultId, patch);
    try {
      await this.applyEffects(p, doc);
    } catch (e) {
      this.log(`effects of proposal ${p.id}: ${e.message}`);
    }
    this.events.emit(vaultId, "proposal.executed", { proposal: p.id, kind: p.meta?.kind, starknetTransaction: p.transactionHash });
    if (applied) this.events.emit(vaultId, "owners.changed", { proposal: p.id, ...(p.action.ApplyRecovery ? { recovery: true } : {}) });
    if (p.action.ProposeRecovery) this.events.emit(vaultId, "recovery.started", { proposal: p.id, appliesAt: iso(next.recoveryAfter) });
    // Other proposals on the old state can no longer run: they come back on the new one, to approve again.
    await this.rebase(vaultId, old, next, p.id);
  }

  async rebase(vaultId, old, next, except = null) {
    for (const q of [...this.shielded.proposals.values()]) {
      if (q.id === except || q.commitment !== old || !["pending", "approved", "failed"].includes(q.status)) continue;
      const chained = q.after !== undefined;
      this.shielded.drop(q.id, "stale", { reason: "the vault changed since: approve the new proposal" });
      if (chained || q.action.ApplyConfig || q.action.ApplyRecovery || !this.stillMakesSense(q.action, next)) continue;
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

  /** Cancelling what no longer waits, or a recovery without guardians: not asked again. */
  stillMakesSense(action, state) {
    if (action.CancelChange) return BigInt(state.change) !== 0n;
    if (action.CancelRecovery) return BigInt(state.recovery) !== 0n;
    if (action.ProposeRecovery) return Number(state.config.guardianThreshold ?? 0) > 0;
    return true;
  }

  failed(p) {
    const vaultId = hex(p.state.id);
    this.events.emit(vaultId, "proposal.failed", { proposal: p.id, error: p.error });
    // Its state was used up elsewhere (an owner acting alone): catch up, it comes back on the new one.
    if (/STATE_SPENT/.test(String(p.error ?? ""))) this.catchUp(vaultId).catch((e) => this.log(`catch-up of ${vaultId}: ${e.message}`));
  }

  /** The account moved on outside this service (an owner acting alone, exit/ in docs/EXIT.md): the
   *  newest state sealed for the service's key, read from the chain, becomes the vault's, and the
   *  proposals on the old one come back on it, to approve again. Nothing while the vault's state is
   *  still the chain's. */
  async catchUp(vaultId) {
    const chain = this.shielded.starknet;
    const doc = this.store.get("vaults", vaultId);
    if (!doc?.state || !chain?.isSpent || !chain.stateEvents || !this.boxKey) return null;
    if (!(await chain.isSpent(sh.stateNullifier(doc.state)))) return null;
    const { events } = await chain.stateEvents();
    const opened = await box.syncVault({ events, boxKey: this.boxKey, isSpent: (nf) => chain.isSpent(nf), isState: (c) => chain.isState(c) });
    const found = opened.find((s) => BigInt(s.state.id) === BigInt(doc.state.id));
    if (!found || BigInt(found.state.nonce) <= BigInt(doc.state.nonce)) throw conflict("this account moved on outside the service, in a state not sealed for it: the owner who acted alone must keep the service among its readers (docs/EXIT.md)");
    const next = found.state;
    const old = doc.commitment;
    const patch = { state: next, commitment: sh.stateCommitment(next) };
    if (BigInt(next.change) === 0n) patch.pendingChange = null;
    if (BigInt(next.recovery) === 0n) patch.pendingRecovery = null;
    this.store.update("vaults", vaultId, patch);
    this.log(`vault ${vaultId}: moved on outside the service, now at change #${next.nonce}`);
    await this.rebase(vaultId, old, next);
    return next;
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
    const hours = Number(config.adminDelay) / 3600;
    const days = Number(config.recoveryDelay) / 86400;
    if (!(hours >= 0 && hours <= 8760) || !(days >= 0 && days <= 365)) throw bad("delays: a year at most");
    // Names travel with the proposal: they become the account's only when it applies.
    const labels = this.labelsOf([...(owners ?? []), ...(guardians ?? [])]);
    return this.propose(doc.id, { action: { ProposeConfig: config }, meta: { kind: "owners.change", title: "Change owners and signatures", view: { owners: config.owners.map((o) => hex(o.id)), threshold: config.threshold, guardians: config.guardians.map((o) => hex(o.id)), guardianThreshold: config.guardianThreshold, adminDelayHours: hours }, labels, createdBy: by } });
  }

  /** Someone who lost their keys asks the guardians for new owners. Open to anyone who knows the
   *  account's id, so it changes nothing by itself: no name, no key, no other request is touched,
   *  until the guardians approve and the delay has passed. */
  async proposeRecovery(vaultId, body, by, { open = false } = {}) {
    const doc = this.vault(vaultId);
    if (!(doc.state.config.guardians ?? []).length || !Number(doc.state.config.guardianThreshold)) throw conflict("this account has no guardians");
    await this.preverify(body.owners ?? []);
    const owners = (body.owners ?? []).map((o, i) => (open ? ethOwner(o, `owners[${i}]`) : this.signer(o, `owners[${i}]`, doc.id)));
    const threshold = Number(body.threshold ?? 1);
    if (!owners.length || owners.length > 20 || !Number.isInteger(threshold) || threshold < 1 || threshold > owners.length) throw bad("owners and threshold required");
    if (new Set(owners.map((o) => o.identity)).size !== owners.length) throw bad("owners: duplicates");
    // Several may wait side by side; of those nobody approved, only the latest few are kept.
    if (open) {
      const waiting = [...this.shielded.proposals.values()].filter((p) => p.meta?.open && p.status === "pending" && !p.approvals.length && this.vaultIdOf(p) === doc.id);
      for (const p of waiting.slice(0, Math.max(0, waiting.length - 9))) this.shielded.drop(p.id, "cancelled", { reason: "replaced by newer requests" });
    }
    const recovery = { owners: owners.map((o) => o.owner), threshold };
    return this.propose(doc.id, { action: { ProposeRecovery: recovery }, meta: { kind: "recovery", title: "Recover the account", view: { owners: owners.map((o) => o.identity), threshold }, labels: this.labelsOf(owners), createdBy: by, ...(open ? { open: true } : {}) } });
  }

  /** `what`: "change" (the owners') or "recovery" (the guardians'); by default the one that waits. */
  async cancelPending(vaultId, by, what) {
    const doc = this.vault(vaultId);
    const waits = { change: BigInt(doc.state.change) !== 0n, recovery: BigInt(doc.state.recovery) !== 0n };
    const which = what ?? (waits.recovery ? "recovery" : "change");
    if (!["change", "recovery"].includes(which)) throw bad("what: change or recovery");
    if (!waits[which]) throw conflict("nothing pending");
    return this.propose(doc.id, { action: which === "change" ? { CancelChange: true } : { CancelRecovery: true }, meta: { kind: "owners.cancel", title: which === "change" ? "Cancel the change of owners" : "Cancel the recovery", createdBy: by } });
  }

  /** Applies due changes (anyone may: no approval needed); called by the service loop. */
  async applyDue() {
    const nowS = BigInt(Math.floor(this.now() / 1000));
    const due = (hash, after) => BigInt(hash) !== 0n && BigInt(after) <= nowS;
    for (const doc of this.store.list("vaults", (d) => (due(d.state.change, d.state.changeAfter) && d.pendingChange) || (due(d.state.recovery, d.state.recoveryAfter) && d.pendingRecovery))) {
      const busy = [...this.shielded.proposals.values()].some((p) => p.commitment === doc.commitment && (p.action.ApplyConfig || p.action.ApplyRecovery) && ["pending", "queued", "proving"].includes(p.status));
      if (busy) continue;
      // Both due: in the order their delays ended.
      const change = due(doc.state.change, doc.state.changeAfter) && !(due(doc.state.recovery, doc.state.recoveryAfter) && BigInt(doc.state.recoveryAfter) < BigInt(doc.state.changeAfter));
      const { owners, threshold } = doc.pendingRecovery ?? {};
      await this.propose(doc.id, { action: change ? { ApplyConfig: doc.pendingChange.config } : { ApplyRecovery: { owners, threshold } }, meta: { kind: "owners.apply", title: change ? "Apply the change of owners" : "Apply the recovery" } }).catch((e) => this.log(`apply ${doc.id}: ${e.message}`));
    }
  }

  // ------------------------------------------------------------------ roles

  role(vaultId, roleId) {
    const r = this.store.get("roles", roleId);
    if (!r || r.vaultId !== hex(vaultId) || r.status === "deleted") throw notFound("role");
    return r;
  }

  contextOf(doc, role, spec) {
    return { self: role.wallet.address, chains: this.chains, prices: spec.limits?.prices ?? {}, reference: spec.limits?.reference ?? {}, tokens: spec.tokens ?? {}, payee: (id) => this.usablePayee(doc.id, id).address, solanaSelf: (cluster) => role.wallet?.solana?.[cluster] ?? null };
  }

  compile(doc, role, spec) {
    return compileRole(spec, makeContext(this.contextOf(doc, role, spec)), { now: this.now() });
  }

  /** The spec with what the service finds for it, on the day the owners read it: tokens named by
   *  their address (symbol, decimals), and the price of each token and coin its budget counts. A
   *  price the owners set stays theirs; none found is said when the role is compiled. */
  async priced(doc, role, spec) {
    const tokens = structuredClone(spec.tokens ?? {});
    // Solana: the role's wallet on each cluster it uses, and the decimals of mints named by address.
    for (const p of spec.permissions ?? []) {
      if (!isSolana(p.chain)) continue;
      if (!this.solanaApi) throw bad(`${p.chain}: no Solana on this service`);
      await this.roleSolana(doc, role, String(p.chain));
      for (const s of [p.tokens, p.params?.tokensIn, p.params?.tokensOut].flat().filter(Boolean)) {
        const t = await this.solanaApi.token(String(p.chain), s).catch(() => null);
        if (t && !t.native && !t.stable && t.symbol?.endsWith("…")) (tokens[p.chain] ??= {})[s] = { symbol: t.symbol, decimals: t.decimals };
      }
      // Orca pools given by address: their mints, read on chain.
      for (const a of p.protocol === "orca" ? p.params?.pools ?? [] : []) {
        const pool = await this.solanaApi.whirlpool(String(p.chain), a);
        (tokens[p.chain] ??= {})[a] = { mintA: pool.mintA, mintB: pool.mintB };
      }
    }
    await Promise.all(foreignTokens(spec, this.chains).map(async ({ chainId, address }) => {
      (tokens[chainId] ??= {})[address.toLowerCase()] = await this.intents.tokenInfo(chainId, address);
    }));
    const out = { ...spec, tokens, limits: { ...spec.limits, reference: { ...spec.limits?.reference } } };
    if (!this.prices) return out;
    await Promise.all(priceNeeds(out, this.contextOf(doc, role, out)).filter((n) => !n.given).map(async (n) => {
      const found = await this.prices.of(n);
      if (found) out.limits.reference[n.key] = { symbol: n.symbol, ...found };
    }));
    return out;
  }

  /** What each token of a role counts for: `[{ symbol, usd, source, at, live }]` (`live`: follows
   *  the market when there is a recent price on Starknet). */
  priceList(doc, role, spec) {
    try {
      return priceNeeds(spec, this.contextOf(doc, role, spec)).map((n) => {
        const found = spec.limits?.reference?.[n.key];
        return n.given ? { symbol: n.symbol, usd: String(spec.limits.prices[n.symbol]), source: "owners", at: null, live: false } : { symbol: n.symbol, usd: found?.usd ?? null, source: found?.source ?? null, at: found?.at ?? null, live: Boolean(n.feed) };
      });
    } catch {
      return [];
    }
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
    const role = { id: newId("rol"), vaultId: doc.id, name: spec.name, description: spec.description ?? null, wallet, draft: null, live: null, version: 1, liveVersion: 0, status: "draft", createdBy: by, createdAt: new Date(this.now()).toISOString() };
    role.draft = await this.priced(doc, role, clean(spec));
    this.compile(doc, role, role.draft);
    this.store.put("roles", role);
    return this.roleView(role);
  }

  async updateRole(vaultId, roleId, spec) {
    const doc = this.vault(vaultId);
    const role = this.role(doc.id, roleId);
    const draft = await this.priced(doc, role, clean({ ...role.draft, ...spec, wallet: undefined }));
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
      wallet: role.wallet.address, separateWallet: role.wallet.index !== 0, solanaWallets: role.wallet.solana ?? {},
      draft: role.draft, live: role.live, changes: diffSpecs(role.live, role.draft),
      permissions: compiled ? describe(compiled.permissions) : [], compileError: error,
      // null: no cap of its own, the budget is the limit (it counts network fees and coins sent too).
      limits: compiled ? { budgetUsd: usd(compiled.policy.budget.limit), periodDays: Number(compiled.policy.budget.period) / 86400, expiresAt: iso(compiled.policy.expiresAt), chains: compiled.policy.chains.map((c) => c.id), maxValuePerTx: capped(compiled.policy.maxValue), maxNetworkFee: capped(compiled.policy.maxGasCost) } : null,
      prices: this.priceList(doc, role, role.draft),
      members: members.map((m) => this.memberView(m)), createdAt: role.createdAt, updatedAt: role.updatedAt ?? null,
    };
  }

  listRoles(vaultId) {
    return this.store.list("roles", (r) => r.vaultId === hex(vaultId) && r.status !== "deleted").map((r) => this.roleView(r));
  }

  /** The leaf of one member under a role spec (fresh secrets; `epoch` bumps on updates). New rules
   *  do not give the budget back: what is spent in the current period stays spent. */
  leafFor(doc, role, spec, publicKey, prev) {
    const { permissions, policy: base } = this.compile(doc, role, spec);
    const tree = g.permissionTree(permissions);
    const policy = { ...base, permissionsRoot: tree.root, permissionsDepth: tree.depth, salt: g.randomSalt() };
    const walletSecret = this.walletSecretOf(doc.state, role.wallet.index);
    const r = g.newRole({ gate: this.gate.address, vault: doc.state.id, publicKey, policy, walletSecret, roleSecret: prev?.roleSecret ?? g.randomSalt(), epoch: prev ? BigInt(prev.epoch) + 1n : 0n, ...(prev?.note ? { firstNote: { windowStart: BigInt(prev.note.windowStart), spent: BigInt(prev.note.spent), salt: g.randomSalt() } } : {}) });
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
    const spec = await this.priced(doc, role, role.draft);
    this.store.update("roles", role.id, { draft: spec });
    for (const m of members) {
      const leaf = this.leafFor(doc, role, spec, m.publicKey, m.leaf);
      const action = { SetRole: { index: BigInt(m.leaf.index), ownerSalt: leaf.ownerSalt, inner: leaf.inner, budgetNote: leaf.firstNoteCommitment } };
      const meta = { kind: "role.update", title: `Update role ${role.name}${members.length > 1 ? ` (${m.name})` : ""}`, memberId: m.id, leaf, spec, version: role.version, createdBy: by, view: { role: role.id, member: m.id, changes: diffSpecs(role.live, spec) }, predictedState: state };
      const p = await this.propose(doc.id, { action, meta, after: prev ?? undefined });
      proposals.push(p);
      state = sh.nextState(state, action);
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
      wallet: role?.wallet.address ?? null, solanaWallets: role?.wallet.solana ?? {},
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
    // One key can hold several roles (its requests name the role's leaf: one role's signature is
    // worth nothing for another); the same role twice, no.
    if (this.members(doc.id, { role: role.id }).some((m) => m.status !== "removed" && BigInt(m.publicKey) === pub)) throw conflict("this key already has this role");
    const spec = await this.priced(doc, role, role.live ?? role.draft);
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

  /** What a policy's prices count for now (`block`: on that block, as a proof made on it): live
   *  prices where the gate has recent ones, else those the owners approved. */
  async pricesOf(policy, block) {
    const approved = policy.prices.map((p) => BigInt(p.reference));
    if (!this.gate.prices || !policy.prices.some((p) => p.pair)) return approved;
    return this.gate.prices(policy.prices, block);
  }

  /** Every check the proof makes, on a transaction, for a member (or the role's draft). `prices`:
   *  from `pricesOf` (default: those the owners approved); `now`: seconds. */
  check(doc, role, { tx, leaf, spec, prices, now }) {
    const compiled = leaf ? { permissions: leaf.permissions, policy: leaf.policy } : this.compile(doc, role, spec);
    const { permissions, policy } = compiled;
    const checks = [];
    const add = (ok, label, detail) => checks.push({ ok, label, detail: detail ?? null });
    const nowS = BigInt(now ?? Math.floor(this.now() / 1000));
    const worth = prices ?? policy.prices.map((p) => BigInt(p.reference));
    const rule = policy.chains.find((c) => String(c.id) === String(tx.chainId));
    const coin = rule ? worth[Number(rule.native)] : 0n;
    const symbol = this.chains[Number(tx.chainId)]?.symbol ?? "ETH";
    add(nowS <= BigInt(policy.expiresAt), "Role valid", `until ${iso(policy.expiresAt)}`);
    add(Boolean(rule), "Chain allowed", String(tx.chainId));
    if (BigInt(policy.maxValue) < NO_CAP) add(BigInt(tx.value) <= BigInt(policy.maxValue), "ETH sent within the limit", `${formatUnits(BigInt(tx.value), 18)} ≤ ${formatUnits(BigInt(policy.maxValue), 18)}`);
    const fee = BigInt(tx.gas) * BigInt(tx.maxFeePerGas);
    if (BigInt(policy.maxGasCost) < NO_CAP) add(fee <= BigInt(policy.maxGasCost), "Network fee within the limit", `${formatUnits(fee, 18)} ≤ ${formatUnits(BigInt(policy.maxGasCost), 18)} ${symbol}`);
    let match = null;
    let best = null;
    permissions.forEach((p, i) => {
      if (match || p.kind !== "evm") return;
      const r = checkCall(p, tx, { self: policy.selfAddress, prices: worth, coin });
      if (r.ok) match = { index: i, permission: p, charged: r.charged };
      else if (r.reason !== "FUNCTION_NOT_ALLOWED" && !best) best = { permission: p, reason: r.reason };
    });
    if (match) add(true, "Allowed by", match.permission.label);
    else if (best) add(false, `Parameters allowed by ${best.permission.label}`, best.reason);
    else add(false, "Function allowed", `${tx.to} ${String(tx.data).slice(0, 10)}`);
    // The budget counts what is spent and the network fee, at its maximum.
    const charged = (match?.charged ?? 0n) + (coin ? feeCharge(tx, coin) : 0n);
    if (match) {
      const note = leaf?.note;
      const rolled = !note || nowS >= BigInt(note.windowStart) + BigInt(policy.budget.period);
      const spent = rolled ? 0n : BigInt(note.spent);
      add(spent + charged <= BigInt(policy.budget.limit), "Within the budget", `${note ? `$${usd(spent)} + ` : ""}$${usd(charged)} ≤ $${usd(policy.budget.limit)}`);
    }
    return { allowed: checks.every((c) => c.ok), checks, permission: match ? { index: match.index, label: match.permission.label } : null, chargedUsd: usd(charged), charged, finality: BigInt(policy.finalAbove ?? 0) > 0n && charged >= BigInt(policy.finalAbove) };
  }

  async simulate(vaultId, roleId, body) {
    const doc = this.vault(vaultId);
    const role = this.role(doc.id, roleId);
    const member = body.member ? this.member(doc.id, body.member) : null;
    const spec = body.use === "live" && role.live ? role.live : role.draft;
    const { tx, view } = await this.intents.build(doc.id, body.intent ?? body, { from: role.wallet.address, minNonce: 0 });
    const leaf = member?.leaf && body.use !== "draft" ? member.leaf : null;
    const r = this.check(doc, role, { tx, leaf, spec, prices: await this.pricesOf((leaf ?? this.compile(doc, role, spec)).policy) });
    return { allowed: r.allowed, checks: r.checks, permission: r.permission, chargedUsd: r.chargedUsd, transaction: txJson(tx), details: view };
  }

  /** A member asks: the request is checked here (refused at once if it would fail the proof), then
   *  waits for the member's signature (or runs, if `signature` came with it). */
  async createRequest(member, body) {
    const m = this.store.get("members", member.id);
    if (m.status !== "active") throw unprocessable("member_inactive", `member ${m.status}`);
    const doc = this.vault(m.vaultId);
    const role = this.store.get("roles", m.roleId);
    if (isSolana((body.intent ?? body).chain)) return this.createSolanaRequest(m, doc, role, body);
    const { intent, bank } = await this.bankIntent(doc, body.intent ?? body);
    const from = role.wallet.address;
    const { tx, view } = await this.intents.build(doc.id, intent, { from, minNonce: this.nextNonce(from, Number(intent.chain ?? intent.transaction?.chainId)) });
    this.gate.refreshPrices?.(m.leaf.policy.prices)?.catch?.((e) => this.log(`prices: ${e.message}`));
    const r = this.check(doc, role, { tx, leaf: m.leaf, prices: await this.pricesOf(m.leaf.policy) });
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
        action: { SignEvm: { walletSecret: this.walletSecretOf(doc.state, role.wallet.index), tx } },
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
    if (reqs[0].solana) return this.runSolana(reqs[0]);
    const m = this.store.get("members", reqs[0].memberId);
    const set = (id, patch) => this.store.update("requests", id, patch);
    const txs = reqs.map((r) => txFromJson(r.transaction));
    const keys = [];
    let ran = null; // what the last proof was built from: { steps, note }
    const refuse = (steps) => {
      const at = steps.findIndex((s) => !s.allowed);
      for (const [k, r] of reqs.entries()) {
        set(r.id, { status: "refused", reason: k === at ? whyNot(steps[at].checks) ?? "refused" : "another step of the same batch is refused", ...(steps[k] ? { checks: steps[k].checks } : {}) });
        this.events.emit(m.vaultId, "request.refused", { request: r.id, member: m.id });
      }
      return false;
    };
    const published = async (transactionHash) => {
      this.store.update("members", m.id, (x) => ({ leaf: { ...x.leaf, note: ran.note, next: null } }));
      const starknetBlock = transactionHash ? (await this.gate.blockOf?.(transactionHash).catch(() => null)) ?? null : null;
      for (const [k, r] of reqs.entries()) set(r.id, { status: "published", starknetTransaction: transactionHash, starknetBlock, requestKey: keys[k], chargedUsd: ran.steps[k].chargedUsd, ...(k ? { after: keys[k - 1] } : {}) });
      this.relayer.poll?.({ background: true })?.catch?.(() => {});
      return true;
    };
    try {
      if (m.status !== "active") throw new Error(`member ${m.status}`);
      const leaf = await this.settledLeaf(m);
      const doc = this.vault(m.vaultId);
      const role = this.store.get("roles", m.roleId);
      // Checked again on the latest note (an earlier request may have used the budget).
      const now = this.checkChain(doc, role, leaf, txs, { prices: await this.pricesOf(leaf.policy) });
      if (now.some((s) => !s.allowed)) return refuse(now);
      const first = txs[0];
      const onChain = await this.chainNonce(reqs[0].from, first.chainId).catch(() => null);
      if (onChain !== null && Number(first.nonce) < onChain) throw new Error(`nonce ${first.nonce} was used meanwhile: send the request again`);
      for (const r of reqs) set(r.id, { status: "proving" });
      const tree = g.permissionTree(leaf.permissions);
      const chainId = await this.gate.chainId();
      const salts = txs.map(() => g.randomSalt());
      // Watched before it is published: the relayer must not pass its block before knowing it.
      for (const tx of txs) keys.push(this.relayer.expect({ path: v.walletPath({ vault: doc.state.id, walletSecret: leaf.walletSecret, domain: 0n, chain: tx.chainId }), domain: 0n, foreign: { evmTx: tx }, after: keys.at(-1) }).key);
      // Built for the block the proof runs on: its time (the budget's window), its prices, and the
      // role tree as it is then (another vault's change in between makes older ones useless).
      const build = async ({ now: at, block }) => {
        const [roles, prices] = await Promise.all([this.gate.roleTree(), this.pricesOf(leaf.policy, block)]);
        const steps = this.checkChain(doc, role, leaf, txs, { prices, now: at });
        if (steps.some((s) => !s.allowed)) throw Object.assign(new Error("refused"), { steps });
        const notes = [leaf.note];
        for (const [k, s] of steps.entries()) notes.push(g.nextBudgetNote({ note: notes[k], period: leaf.policy.budget.period, limit: leaf.policy.budget.limit, amount: s.charged, now: at, newSalt: salts[k] }));
        ran = { steps, note: notes.at(-1) };
        // Kept before it is published: if the answer is lost, the chain says which note is the last.
        this.store.update("members", m.id, (x) => ({ leaf: { ...x.leaf, next: ran.note } }));
        return steps.map((s, k) => g.roleRequest({ chainId, gate: this.gate.address, role: { vault: doc.state.id, publicKey: leaf.publicKey, policy: leaf.policy, walletSecret: leaf.walletSecret, roleSecret: leaf.roleSecret, epoch: leaf.epoch }, index: leaf.index, tree: roles, tx: s.tx, note: notes[k], newSalt: salts[k], permission: tree.witness(s.permission.index), signature: reqs[k].signature }));
      };
      const { transactionHash } = await this.gate.submitMany(build);
      return await published(transactionHash);
    } catch (e) {
      if (e.steps) {
        for (const key of keys) this.relayer.pending?.delete(key);
        return refuse(e.steps);
      }
      // It may have gone through all the same (a node that stopped answering).
      if (ran && !e.fromProver && (await this.noteOnChain(m.leaf, ran.note))) return published(null);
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

  /** Whether the gate knows a member's budget note. */
  async noteOnChain(leaf, note) {
    if (!this.gate.isBudgetNote || !note) return false;
    return this.gate.isBudgetNote(g.roleNoteCommitment({ gate: this.gate.address, roleSecret: leaf.roleSecret, epoch: leaf.epoch, note })).catch(() => false);
  }

  /** The member's leaf with its last budget note: one published just before a crash is found on
   *  chain (the note before it cannot be used again, the member would be stuck). */
  async settledLeaf(m) {
    const { next, ...leaf } = m.leaf;
    if (!next || BigInt(next.salt) === BigInt(leaf.note.salt)) return leaf;
    const note = (await this.noteOnChain(leaf, next)) ? next : leaf.note;
    this.store.update("members", m.id, (x) => ({ leaf: { ...x.leaf, note, next: null } }));
    return { ...leaf, note };
  }

  async runHalves(ids) {
    const half = Math.ceil(ids.length / 2);
    if (await this.runGroup(ids.slice(0, half))) return this.runGroup(ids.slice(half));
    for (const id of ids.slice(half)) this.store.update("requests", id, { status: "failed", reason: "the step before it did not go through" });
    return false;
  }

  /** `check` of transactions one after another: each counts on the budget the previous ones leave. */
  checkChain(doc, role, leaf, txs, { prices, now } = {}) {
    const at = BigInt(now ?? Math.floor(this.now() / 1000));
    let note = leaf.note;
    const out = [];
    for (const tx of txs) {
      const r = this.check(doc, role, { tx, leaf: { ...leaf, note }, prices, now: at });
      out.push({ ...r, tx });
      if (!r.allowed) break;
      note = g.nextBudgetNote({ note, period: leaf.policy.budget.period, limit: leaf.policy.budget.limit, amount: r.charged, now: at, newSalt: 0n });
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
    this.gate.refreshPrices?.(m.leaf.policy.prices)?.catch?.((e) => this.log(`prices: ${e.message}`));
    const steps = this.checkChain(doc, role, m.leaf, built.map((b) => b.tx), { prices: await this.pricesOf(m.leaf.policy) });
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
    const doc = this.vault(id);
    const people = [...doc.state.config.owners, ...(doc.state.config.guardians ?? [])].map((o) => this.personOf(doc, o));
    const nameOf = (a) => this.payeeAt(doc.id, a)?.name ?? people.find((o) => o.address?.toLowerCase() === String(a).toLowerCase())?.name ?? null;
    return transactionsOf({ requests: this.store.list("requests", (r) => r.vaultId === id), members: this.members(id), payments: this.listProposals(id), chains: this.chains, nameOf });
  }

  /** Broadcast requests: mined or not, and what they moved (kept with the request). */
  async settle() {
    this.settling ??= new Set();
    const open = this.store.list("requests", (r) => r.status === "executed" && r.transactionHash && !r.settled && !this.settling.has(r.id)).slice(0, 10);
    await Promise.all(open.map(async (r) => {
      this.settling.add(r.id);
      try {
        const { status, transfers } = r.solana
          ? await this.solanaApi.receipt(r.solana.cluster, r.transactionHash, r.from).then((x) => ({ ...x, status: x.status === "failed" ? "reverted" : x.status }))
          : await receiptOf(this.intents, { chainId: Number(r.transaction.chainId), hash: r.transactionHash, wallet: r.from });
        if (status === "pending") return;
        this.store.update("requests", r.id, { settled: { status, transfers, at: new Date(this.now()).toISOString() } });
        if (status === "reverted") this.events.emit(r.vaultId, "transaction.reverted", { request: r.id, member: r.memberId, transactionHash: r.transactionHash });
      } finally {
        this.settling.delete(r.id);
      }
    }));
  }

  // ------------------------------------------------------------------ Solana (roles)

  /** The role's wallet on a Solana cluster (an MPC ed25519 key of its path), found once. */
  async roleSolana(doc, role, cluster) {
    const have = role.wallet?.solana?.[cluster];
    if (have) return have;
    const path = v.walletPath({ vault: doc.state.id, walletSecret: this.walletSecretOf(doc.state, role.wallet.index), domain: 1n, chain: cluster });
    const w = await this.wallets.address(path, 1n);
    const address = w.address ?? w;
    role.wallet = { ...role.wallet, solana: { ...(role.wallet.solana ?? {}), [cluster]: address } };
    if (this.store.get("roles", role.id)) this.store.update("roles", role.id, (r) => ({ wallet: { ...r.wallet, solana: { ...(r.wallet.solana ?? {}), [cluster]: address } } }));
    return address;
  }

  /** Every check the proof makes on a Solana message: each instruction (compute budget aside) is
   *  allowed by a permission of the role, in order; the fees and what leaves count in the budget. */
  checkSolana(doc, role, { message, cluster, leaf, spec, prices, now }) {
    const { permissions, policy } = leaf ? { permissions: leaf.permissions, policy: leaf.policy } : this.compile(doc, role, spec);
    const checks = [];
    const add = (ok, label, detail) => checks.push({ ok, label, detail: detail ?? null });
    const nowS = BigInt(now ?? Math.floor(this.now() / 1000));
    const worth = prices ?? policy.prices.map((p) => BigInt(p.reference));
    add(nowS <= BigInt(policy.expiresAt), "Role valid", `until ${iso(policy.expiresAt)}`);
    const rule = policy.chains.find((c) => String(c.id) === cluster);
    add(Boolean(rule), "Network allowed", cluster);
    const msg = decodeMessage(hexToBytes(message));
    const keyHex = (b58) => `0x${bytesToHex(solanaKey(b58))}`;
    const indexes = [];
    let charged = 0n;
    for (const ix of msg.instructions) {
      if (ix.program === SOLANA_PROGRAMS.computeBudget) continue;
      const one = { program: keyHex(ix.program), accounts: ix.accounts.map(keyHex), data: `0x${bytesToHex(ix.data)}` };
      let found = null;
      let why = null;
      permissions.forEach((p, i) => {
        if (found || p.kind !== "solana" || p.cluster !== cluster) return;
        const r = checkSolana(p, one, { prices: worth });
        if (r.ok) found = { i, p, charged: r.charged ?? 0n };
        else if (r.reason !== "FUNCTION_NOT_ALLOWED" && !why) why = { p, reason: r.reason };
      });
      if (found) {
        indexes.push(found.i);
        charged += found.charged;
        add(true, `Allowed by ${found.p.label}`);
      } else add(false, why ? `Parameters allowed by ${why.p.label}` : "Instruction allowed", why?.reason ?? `${short(ix.program)} ${bytesToHex(ix.data.slice(0, 8))}`);
    }
    const coin = rule ? worth[Number(rule.native)] : 0n;
    const fee = feeOf(msg);
    charged += coin ? priceIn(fee, coin, 9) : 0n;
    if (indexes.length && checks.every((c) => c.ok)) {
      const note = leaf?.note;
      const rolled = !note || nowS >= BigInt(note.windowStart) + BigInt(policy.budget.period);
      const spent = rolled ? 0n : BigInt(note.spent);
      add(spent + charged <= BigInt(policy.budget.limit), "Within the budget", `${note ? `$${usd(spent)} + ` : ""}$${usd(charged)} ≤ $${usd(policy.budget.limit)}`);
    }
    return { allowed: checks.every((c) => c.ok), checks, permissions: indexes, chargedUsd: usd(charged), charged };
  }

  /** A member's Solana request: the message its role's wallet signs (the wallet's durable nonce is
   *  created first, once: then `setup`), checked as the proof will. */
  async createSolanaRequest(m, doc, role, body) {
    if (!this.solanaApi) throw new ApiError(404, "not_found", "no Solana on this service");
    const intent = body.intent ?? body;
    const cluster = this.solanaApi.cluster(String(intent.chain));
    const wallet = await this.roleSolana(doc, role, cluster);
    const nonce = await this.solanaApi.nonce(cluster, wallet);
    if (!nonce.value) {
      // Created already, not visible yet: the cluster confirms it in a few seconds.
      const fresh = this.store.list("requests", (x) => x.from === wallet && x.solana?.setup && ["queued", "proving", "published", "executed"].includes(x.status) && Date.parse(x.createdAt) > this.now() - 180_000);
      if (fresh.length) throw conflict("this wallet's durable nonce is being created: ask again in a few seconds");
    }
    const built = nonce.value ? await this.solanaApi.build(cluster, wallet, intent, nonce) : await this.solanaApi.nonceSetup(cluster, wallet);
    const r = this.checkSolana(doc, role, { message: built.message, cluster, leaf: m.leaf, prices: await this.pricesOf(m.leaf.policy) });
    const { digest } = payloadTargets({ solana: { cluster, message: built.message } });
    const signingHash = g.roleRequestHash({ chainId: await this.gate.chainId(), gate: this.gate.address, leaf: m.leaf.leaf, payloadHash: digest });
    const req = {
      id: newId("req"), vaultId: doc.id, memberId: m.id, roleId: role.id, from: wallet,
      solana: { cluster, message: built.message, permissions: r.permissions, setup: Boolean(built.setup) },
      details: built.view, note: body.note ?? null, checks: r.checks, chargedUsd: r.chargedUsd, charged: r.charged,
      status: r.allowed ? "awaiting_signature" : "refused", reason: r.allowed ? null : whyNot(r.checks) ?? "refused",
      signingHash: hex(signingHash), createdAt: new Date(this.now()).toISOString(),
      ...(built.setup ? { setup: true, next: "This wallet's durable nonce first (once): sign this request; once it is executed, ask again." } : {}),
    };
    if (body.dryRun) return requestView(req, this.chains);
    this.store.put("requests", req);
    this.store.update("members", m.id, { lastRequestAt: req.createdAt });
    this.events.emit(doc.id, r.allowed ? "request.created" : "request.refused", { request: req.id, member: m.id, reason: req.reason });
    if (r.allowed && body.signature && !built.setup) return this.signRequest(m, req.id, body.signature);
    return requestView(req, this.chains);
  }

  /** A Solana request, proved alone: its budget note, its permissions (one per instruction), then
   *  NEAR signs the message and the relayer sends it. */
  async runSolana(r) {
    const set = (patch) => this.store.update("requests", r.id, patch);
    const m = this.store.get("members", r.memberId);
    let key = null;
    let ran = null;
    const refuse = (step) => {
      set({ status: "refused", reason: whyNot(step.checks) ?? "refused", checks: step.checks });
      this.events.emit(m.vaultId, "request.refused", { request: r.id, member: m.id });
      return false;
    };
    const published = async (transactionHash) => {
      this.store.update("members", m.id, (x) => ({ leaf: { ...x.leaf, note: ran.note, next: null } }));
      const starknetBlock = transactionHash ? (await this.gate.blockOf?.(transactionHash).catch(() => null)) ?? null : null;
      set({ status: "published", starknetTransaction: transactionHash, starknetBlock, requestKey: key, chargedUsd: ran.step.chargedUsd });
      this.relayer.poll?.({ background: true })?.catch?.(() => {});
      return true;
    };
    try {
      if (m.status !== "active") throw new Error(`member ${m.status}`);
      const leaf = await this.settledLeaf(m);
      const doc = this.vault(m.vaultId);
      const role = this.store.get("roles", m.roleId);
      const { cluster, message } = r.solana;
      const first = this.checkSolana(doc, role, { message, cluster, leaf, prices: await this.pricesOf(leaf.policy) });
      if (!first.allowed) return refuse(first);
      set({ status: "proving" });
      const tree = g.permissionTree(leaf.permissions);
      const chainId = await this.gate.chainId();
      const salt = g.randomSalt();
      const path = v.walletPath({ vault: doc.state.id, walletSecret: leaf.walletSecret, domain: 1n, chain: cluster });
      key = this.relayer.expect({ path, domain: 1n, foreign: { solanaMessage: hexToBytes(message), cluster } }).key;
      const build = async ({ now: at, block }) => {
        const [roles, prices] = await Promise.all([this.gate.roleTree(), this.pricesOf(leaf.policy, block)]);
        const step = this.checkSolana(doc, role, { message, cluster, leaf, prices, now: at });
        if (!step.allowed) throw Object.assign(new Error("refused"), { solanaStep: step });
        const note = g.nextBudgetNote({ note: leaf.note, period: leaf.policy.budget.period, limit: leaf.policy.budget.limit, amount: step.charged, now: at, newSalt: salt });
        ran = { step, note };
        this.store.update("members", m.id, (x) => ({ leaf: { ...x.leaf, next: note } }));
        return [g.roleRequest({ chainId, gate: this.gate.address, role: { vault: doc.state.id, publicKey: leaf.publicKey, policy: leaf.policy, walletSecret: leaf.walletSecret, roleSecret: leaf.roleSecret, epoch: leaf.epoch }, index: leaf.index, tree: roles, payload: { solana: { cluster, message } }, note: leaf.note, newSalt: salt, permission: step.permissions.map((i) => tree.witness(i)), signature: r.signature })];
      };
      const { transactionHash } = await this.gate.submitMany(build);
      return await published(transactionHash);
    } catch (e) {
      if (key) this.relayer.pending?.delete(key);
      if (e.solanaStep) return refuse(e.solanaStep);
      if (ran && !e.fromProver && (await this.noteOnChain(m.leaf, ran.note))) return published(null);
      set({ status: "failed", reason: String(e.message).slice(0, 300) });
      this.events.emit(m.vaultId, "request.failed", { request: r.id, member: m.id, reason: String(e.message).slice(0, 200) });
      return false;
    }
  }

  /** A member's balances: its wallet on each EVM chain, and on each Solana cluster its role uses. */
  async memberBalances(m, chain) {
    const role = this.store.get("roles", m.roleId);
    const evm = chain && isSolana(chain) ? [] : await this.balancesOf(role.wallet.address, chain);
    const sol = this.solanaApi ? await Promise.all(Object.entries(role.wallet.solana ?? {}).filter(([c]) => !chain || c === chain).map(([c, a]) => this.solanaApi.balances(c, a).catch(() => null))) : [];
    return [...evm, ...sol.filter(Boolean)];
  }

  // ------------------------------------------------------------------ swaps

  /** Prices a swap from the wallet a member acts on, with the transactions it takes. */
  quoteSwap(member, body) {
    return quoteSwap(this.intents, this.store.get("roles", member.roleId).wallet.address, body);
  }

  requestReceipt(member, id) {
    const r = this.request(id, { memberId: member.id });
    if (r.solana) return this.solanaApi.receipt(r.solana.cluster, r.transactionHash, r.from).then((x) => ({ ...x, status: x.status === "failed" ? "reverted" : x.status }));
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
      if (r.solana) {
        const path = v.walletPath({ vault: doc.state.id, walletSecret: m.leaf.walletSecret, domain: 1n, chain: r.solana.cluster });
        this.relayer.expect({ path, domain: 1n, foreign: { solanaMessage: hexToBytes(r.solana.message), cluster: r.solana.cluster } });
      } else {
        const tx = txFromJson(r.transaction);
        const path = v.walletPath({ vault: doc.state.id, walletSecret: m.leaf.walletSecret, domain: 0n, chain: tx.chainId });
        this.relayer.expect({ path, domain: 0n, foreign: { evmTx: tx }, after: r.after });
      }
      // The relayer looks again from the request's block.
      const block = r.starknetBlock ?? (await this.gate.blockOf?.(r.starknetTransaction).catch(() => null));
      if (block !== null && block !== undefined) this.relayer.cursor = Math.min(this.relayer.cursor ?? block, block);
    }
  }

  /** Signed and broadcast results (proposals and requests), due changes, webhooks. */
  async tick() {
    for (const p of this.shielded.proposals.values()) {
      if (sh.signatureOf(p.action) && p.result && !p.resultSeen) {
        p.resultSeen = true;
        this.shielded.persist();
        const vaultId = hex(p.state.id);
        const hash = typeof p.result.broadcast === "string" ? p.result.broadcast : null;
        if (p.foreign?.digest) this.events.emit(vaultId, "message.signed", { proposal: p.id, signature: p.result.signature ?? null });
        else this.events.emit(vaultId, hash ? "transaction.broadcast" : "transaction.signed", { proposal: p.id, transactionHash: hash, error: p.result.broadcast?.error ?? null });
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
/** The dApp that asks (a label the owners see): { name, url } or null. */
const appOf = (a) => (a && typeof a === "object" && (a.name || a.url) ? { name: String(a.name ?? "").slice(0, 80) || null, url: /^https?:\/\//.test(String(a.url ?? "")) ? String(a.url).slice(0, 200) : null } : null);
const capped = (x) => (BigInt(x) >= NO_CAP ? null : formatUnits(BigInt(x), 18));
/** A spec as people write it: what the service adds to it (`priced`) is never taken from outside. */
const clean = (spec) => {
  const { tokens: _t, limits, ...rest } = JSON.parse(JSON.stringify(spec ?? {}));
  if (!limits) return rest;
  const { reference: _r, ...written } = limits;
  return { ...rest, limits: written };
};
const sameSpec = (a, b) => JSON.stringify(clean(a)) === JSON.stringify(clean(b));
const rolesStatus = (draft, live) => (!live ? "draft" : sameSpec(draft, live) ? "active" : "changed");
const txJson = (tx) => ({ chainId: Number(tx.chainId), nonce: Number(tx.nonce), to: tx.to, value: String(tx.value), data: tx.data, gas: String(tx.gas), maxFeePerGas: String(tx.maxFeePerGas), maxPriorityFeePerGas: String(tx.maxPriorityFeePerGas) });
const txFromJson = (t) => ({ chainId: t.chainId, nonce: t.nonce, to: t.to, value: BigInt(t.value), data: t.data, gas: BigInt(t.gas), maxFeePerGas: BigInt(t.maxFeePerGas), maxPriorityFeePerGas: BigInt(t.maxPriorityFeePerGas) });

function requestView(r, chains) {
  const chain = chains[Number(r.transaction?.chainId)];
  const { charged: _c, requestKey: _k, signature: _s, ...rest } = r;
  if (r.solana) return { ...rest, explorer: r.transactionHash ? explorerOf(r.solana.cluster, r.transactionHash) : null };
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
  const limits = (s) => clean(s).limits ?? {};
  if (JSON.stringify(limits(live)) !== JSON.stringify(limits(draft))) out.push({ change: "modified", what: "limits", before: limits(live), after: limits(draft) });
  if (live.name !== draft.name) out.push({ change: "modified", what: "name", before: live.name, after: draft.name });
  return out;
}

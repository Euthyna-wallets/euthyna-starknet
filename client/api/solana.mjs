// Solana for roles, on the service's side: the cluster's RPC, the messages a role's wallet signs
// (legacy messages the proof reads, the role's durable nonce first), transfers and Jupiter swaps,
// sending what NEAR signed, and what a transaction moved.
//   Messages: `{ message (hex), instructions: [{ program, accounts, data }], view }`.
import { bytesToHex, hexToBytes } from "../bytes.mjs";
import { JUPITER, MARINADE, MINTS, NONCE_SEED, NONCE_SPACE, ORCA, PROGRAMS, SOLANA_TOKENS, SYSVARS, anchorDiscriminator, ataAddress, base58Encode, findProgramAddress, jupiterRoute, keyBytes, nonceAddress } from "../protocols/solana.mjs";
import { bad } from "./errors.mjs";

export const RPC = { solana: "https://api.mainnet-beta.solana.com", "solana-devnet": "https://api.devnet.solana.com" };
export const CLUSTER_NAMES = { solana: "Solana", "solana-devnet": "Solana devnet" };
export const explorerOf = (cluster, signature) => `https://explorer.solana.com/tx/${signature}${cluster === "solana-devnet" ? "?cluster=devnet" : ""}`;
const LAMPORTS = 1_000_000_000n;

const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, Number(n), true); return b; };
const u64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b; };
const cat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let i = 0; for (const p of parts) { out.set(p, i); i += p.length; } return out; };
const shortvec = (n) => { const out = []; let v = n; for (;;) { const b = v & 0x7f; v >>= 7; if (!v) { out.push(b); break; } out.push(b | 0x80); } return Uint8Array.from(out); };
const amountOf = (text, decimals, what) => {
  if (typeof text !== "string" || !/^\d+(\.\d+)?$/.test(text)) throw bad(`${what}: a decimal string, e.g. "12.5"`);
  const [i, f = ""] = text.split(".");
  if (f.length > decimals) throw bad(`${what}: at most ${decimals} decimals`);
  return BigInt(i) * 10n ** BigInt(decimals) + BigInt((f + "0".repeat(decimals)).slice(0, decimals));
};
const readable = (raw, decimals) => { const s = BigInt(raw).toString().padStart(decimals + 1, "0"); const f = s.slice(-decimals).replace(/0+$/, ""); return `${s.slice(0, -decimals)}${f ? `.${f}` : ""}`; };
export const isBase58Key = (x) => { try { return typeof x === "string" && keyBytes(x).length === 32 && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(x); } catch { return false; } };

/** An instruction: `{ program, keys: [{ pubkey, signer, writable }], data (bytes) }` (base58 keys). */
const ix = (program, keys, data) => ({ program, keys, data });
const meta = (pubkey, signer = false, writable = false) => ({ pubkey, signer, writable });

export const instructions = {
  transferSol: (from, to, lamports) => ix(PROGRAMS.system, [meta(from, true, true), meta(to, false, true)], cat(u32(2), u64(lamports))),
  createNonce: (wallet, lamports) => ix(PROGRAMS.system, [meta(wallet, true, true), meta(nonceAddress(wallet), false, true)], cat(u32(3), keyBytes(wallet), u64(NONCE_SEED.length), new TextEncoder().encode(NONCE_SEED), u64(lamports), u64(NONCE_SPACE), keyBytes(PROGRAMS.system))),
  initNonce: (wallet) => ix(PROGRAMS.system, [meta(nonceAddress(wallet), false, true), meta(SYSVARS.recentBlockhashes), meta(SYSVARS.rent)], cat(u32(6), keyBytes(wallet))),
  advanceNonce: (wallet) => ix(PROGRAMS.system, [meta(nonceAddress(wallet), false, true), meta(SYSVARS.recentBlockhashes), meta(wallet, true, false)], u32(4)),
  createAta: (payer, owner, mint) => ix(PROGRAMS.ata, [meta(payer, true, true), meta(ataAddress(owner, mint), false, true), meta(owner), meta(mint), meta(PROGRAMS.system), meta(PROGRAMS.token)], Uint8Array.of(1)),
  transferToken: (owner, mint, to, amount, decimals) => ix(PROGRAMS.token, [meta(ataAddress(owner, mint), false, true), meta(mint), meta(ataAddress(to, mint), false, true), meta(owner, true, false)], cat(Uint8Array.of(12), u64(amount), Uint8Array.of(decimals))),
  syncNative: (account) => ix(PROGRAMS.token, [meta(account, false, true)], Uint8Array.of(17)),
  closeAccount: (account, to, owner) => ix(PROGRAMS.token, [meta(account, false, true), meta(to, false, true), meta(owner, true, false)], Uint8Array.of(9)),
};

const pda = (seeds, program) => base58Encode(findProgramAddress(seeds.map((s) => (typeof s === "string" && s.length < 32 ? new TextEncoder().encode(s) : keyBytes(s))), program));
const disc = (name) => hexToBytes(anchorDiscriminator(name));
const le = (d, at, n) => { let v = 0n; for (let j = n - 1; j >= 0; j--) v = v * 256n + BigInt(d[at + j]); return v; };
const bytesOf = (info) => (info?.value?.data?.[0] ? Uint8Array.from(atob(info.value.data[0]), (c) => c.charCodeAt(0)) : null);
const MIN_SQRT_PRICE = 4_295_048_016n;
const MAX_SQRT_PRICE = 79_226_673_515_401_279_992_447_579_055n;
const u128 = (n) => { const b = new Uint8Array(16); let v = BigInt(n); for (let i = 0; i < 16; i++) { b[i] = Number(v & 0xffn); v >>= 8n; } return b; };

/** An Orca Whirlpool, read from its account: mints, vaults, price, tick, fee. */
export function readWhirlpool(data) {
  const i16 = (at) => new DataView(data.buffer, data.byteOffset).getUint16(at, true);
  const i32 = (at) => new DataView(data.buffer, data.byteOffset).getInt32(at, true);
  return {
    tickSpacing: i16(41), feeRate: i16(45), sqrtPrice: le(data, 65, 16), tick: i32(81),
    mintA: base58Encode(data.slice(101, 133)), vaultA: base58Encode(data.slice(133, 165)),
    mintB: base58Encode(data.slice(181, 213)), vaultB: base58Encode(data.slice(213, 245)),
  };
}

/** The three tick arrays a swap crosses, from the current tick (as Orca's SDK picks them). */
export function tickArrays(pool, address, aToB) {
  const span = pool.tickSpacing * 88;
  const shifted = pool.tick + (aToB ? 0 : pool.tickSpacing);
  const base = Math.floor(shifted / span);
  return [0, 1, 2].map((k) => pda(["tick_array", address, String((base + (aToB ? -k : k)) * span)], ORCA.program));
}

/** A legacy message: the payer first, then signers, writable accounts, the rest (programs). */
export function compileMessage({ payer, instructions: list, blockhash }) {
  const order = new Map();
  const add = (pubkey, signer, writable) => {
    const k = order.get(pubkey) ?? { pubkey, signer: false, writable: false };
    order.set(pubkey, { pubkey, signer: k.signer || signer, writable: k.writable || writable });
  };
  add(payer, true, true);
  for (const i of list) {
    for (const k of i.keys) add(k.pubkey, k.signer, k.writable);
    add(i.program, false, false);
  }
  const all = [...order.values()];
  const rank = (k) => (k.pubkey === payer ? 0 : k.signer && k.writable ? 1 : k.signer ? 2 : k.writable ? 3 : 4);
  const keys = all.map((k, i) => ({ ...k, i })).sort((a, b) => rank(a) - rank(b) || a.i - b.i);
  const signers = keys.filter((k) => k.signer);
  const header = Uint8Array.of(signers.length, signers.filter((k) => !k.writable).length, keys.filter((k) => !k.signer && !k.writable).length);
  const index = new Map(keys.map((k, i) => [k.pubkey, i]));
  if (keys.length > 255) throw bad("too many accounts for one transaction");
  const body = list.map((i) => cat(Uint8Array.of(index.get(i.program)), shortvec(i.keys.length), Uint8Array.from(i.keys.map((k) => index.get(k.pubkey))), shortvec(i.data.length), i.data));
  return cat(header, shortvec(keys.length), ...keys.map((k) => keyBytes(k.pubkey)), keyBytes(blockhash), shortvec(list.length), ...body);
}

/** A message read back (legacy, or v0 without lookup tables): signatures, keys, instructions. */
export function decodeMessage(bytes) {
  let at = 0;
  const byte = () => { if (at >= bytes.length) throw bad("not a Solana message"); return bytes[at++]; };
  const sv = () => { let v = 0; let shift = 0; for (let i = 0; i < 3; i++) { const b = byte(); v |= (b & 0x7f) << shift; if (b < 0x80) return v; shift += 7; } throw bad("not a Solana message"); };
  const v0 = bytes[0] >= 0x80;
  if (v0) { if (bytes[0] !== 0x80) throw bad("only legacy and v0 messages"); at = 1; }
  const header = [byte(), byte(), byte()];
  const n = sv();
  const keys = [];
  for (let i = 0; i < n; i++) { keys.push(base58Encode(bytes.slice(at, at + 32))); at += 32; }
  const blockhash = base58Encode(bytes.slice(at, at + 32));
  at += 32;
  const count = sv();
  const list = [];
  for (let k = 0; k < count; k++) {
    const program = keys[byte()];
    const accounts = Array.from({ length: sv() }, () => keys[byte()]);
    const len = sv();
    const data = bytes.slice(at, at + len);
    at += len;
    list.push({ program, accounts, data });
  }
  if (v0 && sv() !== 0) throw bad("address lookup tables are not read by the proof: ask for a legacy transaction");
  if (at !== bytes.length) throw bad("not a Solana message");
  return { signatures: header[0], header, keys, blockhash, instructions: list };
}

/** What the proof charges for fees: its signatures and its priority fee (at most), in lamports. */
export function feeOf(message) {
  let units = null;
  let price = null;
  for (const i of message.instructions) {
    if (i.program !== PROGRAMS.computeBudget) continue;
    const d = i.data;
    const le = (from, n) => { let v = 0n; for (let j = n - 1; j >= 0; j--) v = v * 256n + BigInt(d[from + j]); return v; };
    if (d[0] === 2 && d.length === 5 && units === null) units = le(1, 4);
    else if (d[0] === 3 && d.length === 9 && price === null) price = le(1, 8);
    else throw bad("a compute budget instruction the proof refuses (only SetComputeUnitLimit and SetComputeUnitPrice, once each)");
  }
  return BigInt(message.signatures) * 5000n + ((units ?? 1_400_000n) * (price ?? 0n) + 999_999n) / 1_000_000n;
}

export class SolanaService {
  /** `rpc`: { cluster: url }; `jupiter`: Jupiter's swap API (mainnet only). */
  constructor({ rpc = {}, jupiter = "https://lite-api.jup.ag/swap/v1", fetch: f = globalThis.fetch, log = () => {} } = {}) {
    Object.assign(this, { rpc: { ...RPC, ...rpc }, jupiter, fetchFn: f, log });
  }

  cluster(id) {
    if (!this.rpc[id]) throw bad(`Solana cluster ${id} is not served (${Object.keys(this.rpc).join(", ")})`);
    return id;
  }

  async call(cluster, method, params = []) {
    const res = await this.fetchFn(this.rpc[this.cluster(cluster)], { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(15_000) });
    const out = await res.json();
    if (out.error) throw new Error(`Solana ${method}: ${out.error.message ?? JSON.stringify(out.error)}`);
    return out.result;
  }

  /** The tokens known on `cluster`, and any mint by its address (decimals read on chain). */
  async token(cluster, asset) {
    const known = SOLANA_TOKENS[cluster]?.[asset] ?? Object.entries(SOLANA_TOKENS[cluster] ?? {}).map(([symbol, t]) => ({ symbol, ...t })).find((t) => t.address === asset);
    if (known) return { symbol: known.symbol ?? asset, ...known };
    if (!isBase58Key(asset)) throw bad(`token ${asset} unknown on ${cluster}: give its mint address`);
    const info = await this.call(cluster, "getAccountInfo", [asset, { encoding: "jsonParsed" }]);
    const decimals = info?.value?.data?.parsed?.info?.decimals;
    if (decimals === undefined) throw bad(`${asset} is not a token mint on ${cluster}`);
    return { symbol: `${asset.slice(0, 4)}…`, address: asset, decimals };
  }

  /** The role wallet's durable nonce: `{ address, value (base58) | null }`. */
  async nonce(cluster, wallet) {
    const address = nonceAddress(wallet);
    const info = await this.call(cluster, "getAccountInfo", [address, { encoding: "base64", commitment: "confirmed" }]);
    const data = info?.value?.data?.[0] ? Uint8Array.from(atob(info.value.data[0]), (c) => c.charCodeAt(0)) : null;
    // Versions u32, state u32 (1: initialized), authority 32, blockhash 32, fee calculator.
    if (!data || data.length < 72 || data[4] !== 1) return { address, value: null };
    return { address, value: base58Encode(data.slice(40, 72)) };
  }

  /** The message that creates the wallet's durable nonce (once, with a recent blockhash). */
  async nonceSetup(cluster, wallet) {
    const [rent, { value: { blockhash } }] = await Promise.all([this.call(cluster, "getMinimumBalanceForRentExemption", [NONCE_SPACE]), this.call(cluster, "getLatestBlockhash", [{ commitment: "confirmed" }])]);
    const list = [instructions.createNonce(wallet, rent), instructions.initNonce(wallet)];
    const message = compileMessage({ payer: wallet, instructions: list, blockhash });
    return { message: `0x${bytesToHex(message)}`, view: { type: "nonce_setup", chain: cluster, from: wallet, nonce: nonceAddress(wallet), rentSol: readable(rent, 9) }, setup: true };
  }

  /** An intent as the message the role's wallet signs (its durable nonce advanced first):
   *  `{ type: "transfer", chain, asset, amount, to }` or `{ type: "swap", chain, sell, buy, amount, slippagePercent }`. */
  async build(cluster, wallet, intent, nonce) {
    const list = [instructions.advanceNonce(wallet)];
    let view;
    if (intent.type === "transfer") {
      if (!isBase58Key(intent.to)) throw bad("to: a Solana wallet (base58)");
      const t = await this.token(cluster, intent.asset ?? "SOL");
      const raw = intent.amountRaw !== undefined ? BigInt(intent.amountRaw) : amountOf(intent.amount, t.decimals, "amount");
      if (raw <= 0n) throw bad("amount: above zero");
      if (t.native) list.push(instructions.transferSol(wallet, intent.to, raw));
      else {
        const dest = await this.call(cluster, "getAccountInfo", [ataAddress(intent.to, t.address), { encoding: "base64" }]);
        if (!dest?.value) list.push(instructions.createAta(wallet, intent.to, t.address));
        list.push(instructions.transferToken(wallet, t.address, intent.to, raw, t.decimals));
      }
      view = { type: "transfer", chain: cluster, from: wallet, asset: t.symbol, token: t.native ? null : t.address, to: intent.to, amount: readable(raw, t.decimals), amountRaw: raw.toString() };
    } else if (intent.type === "swap" && (intent.protocol === "orca" || cluster !== "solana")) {
      ({ view } = await this.orcaSwap(cluster, wallet, intent, list));
    } else if (intent.type === "stake" || intent.type === "unstake") {
      ({ view } = await this.marinade(cluster, wallet, intent, list));
    } else if (intent.type === "swap") {
      if (cluster !== "solana") throw bad("Jupiter swaps are on Solana mainnet only");
      const [sell, buy] = await Promise.all([this.token(cluster, intent.sell), this.token(cluster, intent.buy)]);
      const raw = amountOf(intent.amount, sell.decimals, "amount");
      const bps = Math.round(Number(intent.slippagePercent ?? 1) * 100);
      if (!(bps > 0 && bps <= 5000)) throw bad("slippagePercent: between 0.01 and 50");
      // Direct routes on the AMMs the rules can read (see JUPITER).
      const quote = await this.get(`${this.jupiter}/quote?inputMint=${sell.address}&outputMint=${buy.address}&amount=${raw}&slippageBps=${bps}&asLegacyTransaction=true&onlyDirectRoutes=true&dexes=${encodeURIComponent(JUPITER.dexes)}`);
      const built = await this.post(`${this.jupiter}/swap-instructions`, { quoteResponse: quote, userPublicKey: wallet, wrapAndUnwrapSol: true, useSharedAccounts: false, asLegacyTransaction: true, dynamicComputeUnitLimit: true });
      if (built.addressLookupTableAddresses?.length) throw bad("Jupiter gave a route with lookup tables: the proof cannot read it");
      const toIx = (i) => ix(i.programId, i.accounts.map((a) => meta(a.pubkey, a.isSigner, a.isWritable)), Uint8Array.from(atob(i.data), (c) => c.charCodeAt(0)));
      // Read as the program reads it: what Jupiter built is checked here too, not only by the proof.
      const route = built.swapInstruction?.programId === PROGRAMS.jupiter ? jupiterRoute(toIx(built.swapInstruction).data) : null;
      if (!route) throw bad(`Jupiter offered a route the rules cannot read (${(quote.routePlan ?? []).map((s) => s.swapInfo?.label).join(" → ") || "unknown"}): try another amount or pair`);
      if (route.inAmount !== raw || route.feeBps !== 0) throw bad("Jupiter's route does not sell the amount asked, or takes a fee: not used");
      list.unshift(...(built.computeBudgetInstructions ?? []).map(toIx));
      list.push(...(built.setupInstructions ?? []).map(toIx), toIx(built.swapInstruction), ...(built.cleanupInstruction ? [toIx(built.cleanupInstruction)] : []));
      view = { type: "swap", chain: cluster, from: wallet, sell: { symbol: sell.symbol, mint: sell.address, amount: readable(raw, sell.decimals) }, buy: { symbol: buy.symbol, mint: buy.address, amount: readable(quote.outAmount, buy.decimals), minimum: readable(quote.otherAmountThreshold, buy.decimals) }, slippagePercent: bps / 100, route: (quote.routePlan ?? []).map((s) => s.swapInfo?.label).filter(Boolean) };
    } else throw bad(`${intent.type}: on Solana, a transfer, a swap, or stake / unstake`);
    const message = compileMessage({ payer: wallet, instructions: list, blockhash: nonce.value });
    return { message: `0x${bytesToHex(message)}`, view };
  }

  async whirlpool(cluster, address) {
    const data = bytesOf(await this.call(cluster, "getAccountInfo", [address, { encoding: "base64" }]));
    if (!data) throw bad(`${address} is not an Orca pool on ${cluster}`);
    return readWhirlpool(data);
  }

  /** An exact-input swap on an Orca Whirlpool (a known pool of the cluster, or `intent.pool`): the
   *  role's own token accounts on both sides, SOL wrapped and unwrapped in its own account. */
  async orcaSwap(cluster, wallet, intent, list) {
    const [sell, buy] = await Promise.all([this.token(cluster, intent.sell), this.token(cluster, intent.buy)]);
    const known = Object.entries(ORCA.pools[cluster] ?? {});
    const address = intent.pool ?? known.find(([, p]) => (p.mintA === sell.address && p.mintB === buy.address) || (p.mintA === buy.address && p.mintB === sell.address))?.[0];
    if (!address) throw bad(`no Orca pool known for ${sell.symbol}/${buy.symbol} on ${cluster}: give "pool"`);
    const data = bytesOf(await this.call(cluster, "getAccountInfo", [address, { encoding: "base64" }]));
    if (!data) throw bad(`${address} is not an Orca pool on ${cluster}`);
    const pool = readWhirlpool(data);
    const aToB = pool.mintA === sell.address;
    if (!aToB && pool.mintB !== sell.address) throw bad("this pool does not trade these tokens");
    const raw = amountOf(intent.amount, sell.decimals, "amount");
    const bps = BigInt(Math.round(Number(intent.slippagePercent ?? 1) * 100));
    if (!(bps > 0n && bps <= 5000n)) throw bad("slippagePercent: between 0.01 and 50");
    // Out, at the pool's price less its fee; the least accepted, less the slippage.
    const q64 = 1n << 64n;
    const out = aToB ? (raw * pool.sqrtPrice * pool.sqrtPrice) / (q64 * q64) : (raw * q64 * q64) / (pool.sqrtPrice * pool.sqrtPrice);
    const net = (out * (1_000_000n - BigInt(pool.feeRate))) / 1_000_000n;
    const minimum = (net * (10_000n - bps)) / 10_000n;
    const [ataA, ataB] = [ataAddress(wallet, pool.mintA), ataAddress(wallet, pool.mintB)];
    const wsol = ataAddress(wallet, MINTS.SOL);
    for (const m of [pool.mintA, pool.mintB]) list.push(instructions.createAta(wallet, wallet, m));
    if (sell.address === MINTS.SOL) list.push(instructions.transferSol(wallet, wsol, raw), instructions.syncNative(wsol));
    const arrays = tickArrays(pool, address, aToB);
    const oracle = pda(["oracle", address], ORCA.program);
    list.push(ix(ORCA.program, [meta(PROGRAMS.token), meta(wallet, true, false), meta(address, false, true), meta(ataA, false, true), meta(pool.vaultA, false, true), meta(ataB, false, true), meta(pool.vaultB, false, true), ...arrays.map((a) => meta(a, false, true)), meta(oracle, false, true)],
      cat(disc("swap"), u64(raw), u64(minimum), u128(aToB ? MIN_SQRT_PRICE : MAX_SQRT_PRICE), Uint8Array.of(1), Uint8Array.of(aToB ? 1 : 0))));
    if (sell.address === MINTS.SOL || buy.address === MINTS.SOL) list.push(instructions.closeAccount(wsol, wallet, wallet));
    return { view: { type: "swap", protocol: "orca", chain: cluster, from: wallet, pool: address, sell: { symbol: sell.symbol, mint: sell.address, amount: readable(raw, sell.decimals) }, buy: { symbol: buy.symbol, mint: buy.address, amount: readable(net, buy.decimals), minimum: readable(minimum, buy.decimals) }, slippagePercent: Number(bps) / 100, route: ["Orca"] } };
  }

  /** Marinade: `stake` SOL into mSOL, `unstake` mSOL back to SOL (its liquidity pool). */
  async marinade(cluster, wallet, intent, list) {
    const state = MARINADE.state;
    const info = bytesOf(await this.call(cluster, "getAccountInfo", [state, { encoding: "base64" }]));
    if (!info) throw bad(`Marinade is not on ${cluster}`);
    const msolMint = base58Encode(info.slice(8, 40));
    const treasury = base58Encode(info.slice(104, 136));
    const p = (seed) => pda([state, seed], MARINADE.program);
    const [reserve, mintAuthority, liqSol, legAuthority] = [p("reserve"), p("st_mint"), p("liq_sol"), p("liq_st_sol_authority")];
    const legs = await this.call(cluster, "getTokenAccountsByOwner", [legAuthority, { mint: msolMint }, { encoding: "base64" }]);
    const msolLeg = legs?.value?.[0]?.pubkey;
    if (!msolLeg) throw bad("Marinade's mSOL liquidity account was not found");
    const own = ataAddress(wallet, msolMint);
    const raw = amountOf(intent.amount, 9, "amount");
    list.push(instructions.createAta(wallet, wallet, msolMint));
    if (intent.type === "stake") {
      list.push(ix(MARINADE.program, [meta(state, false, true), meta(msolMint, false, true), meta(liqSol, false, true), meta(msolLeg, false, true), meta(legAuthority), meta(reserve, false, true), meta(wallet, true, true), meta(own, false, true), meta(mintAuthority), meta(PROGRAMS.system), meta(PROGRAMS.token)], cat(disc("deposit"), u64(raw))));
    } else {
      list.push(ix(MARINADE.program, [meta(state, false, true), meta(msolMint, false, true), meta(liqSol, false, true), meta(msolLeg, false, true), meta(treasury, false, true), meta(own, false, true), meta(wallet, true, false), meta(wallet, true, true), meta(PROGRAMS.system), meta(PROGRAMS.token)], cat(disc("liquid_unstake"), u64(raw))));
    }
    return { view: { type: intent.type, protocol: "marinade", chain: cluster, from: wallet, asset: intent.type === "stake" ? "SOL" : "mSOL", amount: readable(raw, 9), receives: intent.type === "stake" ? "mSOL" : "SOL" } };
  }

  async get(url) {
    const res = await this.fetchFn(url, { signal: AbortSignal.timeout(15_000) });
    if (!res.ok) throw bad(`Jupiter: ${(await res.text()).slice(0, 200)}`);
    return res.json();
  }

  async post(url, body) {
    const res = await this.fetchFn(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(15_000) });
    if (!res.ok) throw bad(`Jupiter: ${(await res.text()).slice(0, 200)}`);
    return res.json();
  }

  /** A signed transaction: [signatures][message] -> its signature (base58), sent. */
  async send(cluster, signatures, messageHex) {
    const msg = hexToBytes(messageHex.startsWith("0x") ? messageHex : `0x${messageHex}`);
    const tx = cat(shortvec(signatures.length), ...signatures.map((s) => hexToBytes(s.startsWith("0x") ? s : `0x${s}`)), msg);
    let b = "";
    for (const x of tx) b += String.fromCharCode(x);
    return this.call(cluster, "sendTransaction", [btoa(b), { encoding: "base64", skipPreflight: false, preflightCommitment: "confirmed" }]);
  }

  /** What a transaction did for `wallet`: { status: pending | success | failed, transfers }. */
  async receipt(cluster, signature, wallet) {
    const tx = await this.call(cluster, "getTransaction", [signature, { encoding: "jsonParsed", commitment: "confirmed", maxSupportedTransactionVersion: 0 }]);
    if (!tx) return { status: "pending", transfers: [] };
    const keys = tx.transaction.message.accountKeys.map((k) => (typeof k === "string" ? k : k.pubkey));
    const me = keys.indexOf(wallet);
    const transfers = [];
    if (me >= 0) {
      const d = BigInt(tx.meta.postBalances[me]) - BigInt(tx.meta.preBalances[me]) + (me === 0 ? BigInt(tx.meta.fee) : 0n);
      if (d !== 0n) transfers.push({ token: MINTS.SOL, symbol: "SOL", direction: d > 0n ? "in" : "out", amount: readable(d > 0n ? d : -d, 9), amountRaw: (d > 0n ? d : -d).toString() });
    }
    const bal = (list) => new Map((list ?? []).filter((b) => b.owner === wallet).map((b) => [b.mint, BigInt(b.uiTokenAmount.amount)]));
    const pre = bal(tx.meta.preTokenBalances);
    const post = bal(tx.meta.postTokenBalances);
    for (const mint of new Set([...pre.keys(), ...post.keys()])) {
      if (mint === MINTS.SOL) continue;
      const d = (post.get(mint) ?? 0n) - (pre.get(mint) ?? 0n);
      const decimals = [...(tx.meta.postTokenBalances ?? []), ...(tx.meta.preTokenBalances ?? [])].find((b) => b.mint === mint)?.uiTokenAmount.decimals ?? 0;
      if (d !== 0n) transfers.push({ token: mint, direction: d > 0n ? "in" : "out", amount: readable(d > 0n ? d : -d, decimals), amountRaw: (d > 0n ? d : -d).toString() });
    }
    return { status: tx.meta.err ? "failed" : "success", transfers, fee: readable(BigInt(tx.meta.fee), 9) };
  }

  /** SOL and the known tokens of `wallet`. */
  async balances(cluster, wallet) {
    const [sol, accounts] = await Promise.all([
      this.call(cluster, "getBalance", [wallet]).then((r) => BigInt(r.value)).catch(() => null),
      this.call(cluster, "getTokenAccountsByOwner", [wallet, { programId: PROGRAMS.token }, { encoding: "jsonParsed" }]).then((r) => r.value).catch(() => []),
    ]);
    const known = Object.entries(SOLANA_TOKENS[cluster] ?? {});
    const tokens = accounts.map((a) => a.account.data.parsed.info).map((i) => ({ symbol: known.find(([, t]) => t.address === i.mint)?.[0] ?? null, mint: i.mint, balance: i.tokenAmount.uiAmountString }));
    return { chain: cluster, name: CLUSTER_NAMES[cluster], address: wallet, native: { symbol: "SOL", balance: sol === null ? null : readable(sol, 9) }, tokens };
  }
}

export { LAMPORTS };

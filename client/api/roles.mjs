// Roles as JSON (what the API and the console exchange), compiled into the hidden policy.
//
// {
//   "name": "Treasury · DeFi",
//   "permissions": [
//     { "protocol": "uniswap", "chain": 8453, "params": { "tokensIn": ["USDC", "WETH"], "tokensOut": ["USDC", "WETH", "cbBTC"] } },
//     { "protocol": "aave", "chain": 8453, "params": { "tokens": ["USDC"] } },
//     { "protocol": "across", "chain": 8453, "params": { "tokens": ["USDC"], "destinations": [42161] } },
//     { "type": "transfer", "chain": 8453, "tokens": ["USDC"], "recipients": ["pay_…", "0x…"] },
//     { "type": "call", "chain": 8453, "to": "0x…", "label": "Vendor escrow",
//       "function": "deposit(address token,uint256 amount,bytes memo)",
//       "where": { "token": { "oneOf": ["USDC", "WETH"] }, "amount": { "lte": "10000", "token": "USDC" }, "memo": { "maxLength": 64 } },
//       "$spend": { "token": "token", "amount": "amount", "tokens": ["USDC", "WETH"] }, "maxValue": "0" }
//   ],
//   "limits": { "budget": { "amountUsd": "1000", "periodDays": 1 }, "expiresAt": "2027-03-18T00:00:00Z" }
// }
// The budget counts everything that leaves: tokens spent, the chain's coin sent, and network fees at
// their maximum. Prices are found by the service (`limits.reference`, prices.mjs); optional limits:
// "prices": { "PEPE": "0.0000038" } (USD per token, instead of what is found), "maxValuePerTx" and
// "maxNetworkFee" (ETH, on top of the budget), "finalityAboveUsd": "25000".
// Tokens: a symbol of the catalog, or any token's address (`tokens`: its symbol and decimals, read
// on chain by the service). In transfers, the chain's coin too ("ETH").
// Conditions (`where`, by parameter name; structs nest): eq, oneOf, gt, lt, gte, lte, between, self
// (this account's wallet), budget ("USDC" or { decimals }: counts against the budget), maxLength,
// bytesEq, every, some, and, or, none, bitmask, any. Values: numbers as strings, addresses, token
// symbols (resolved on the permission's chain); amounts with "token" or "decimals" are in units.
import { parseUnits } from "viem";
import * as b from "../permissions/builder.mjs";
import * as evm from "../protocols/evm.mjs";
import * as sol from "../protocols/solana.mjs";
import { PriceBook, TOKENS } from "../protocols/tokens.mjs";
import { bad } from "./errors.mjs";

/** The catalog the API serves: params each protocol takes (strings are token symbols). */
export const PROTOCOLS = [
  { id: "uniswap", logo: "uniswap-v3", name: "Uniswap v3", category: "swap", chains: [1, 8453, 42161, 84532, 421614], params: { tokensIn: "symbols", tokensOut: "symbols" }, functions: ["exactInputSingle", "exactOutputSingle", "approve (router)", "wrap / unwrap ETH"], nativeEth: true, note: "\"ETH\" in the lists lets the role wrap and unwrap it." },
  { id: "velora", logo: "velora", name: "Velora (ParaSwap)", category: "swap", chains: [1, 8453, 42161], params: { tokensIn: "symbols", tokensOut: "symbols" }, functions: ["swapExactAmountIn", "approve (Augustus)"] },
  { id: "curve", logo: "curve-dex", name: "Curve", category: "swap", chains: [1, 8453, 42161], params: { pools: "[{ address, coins: symbols }]" }, functions: ["exchange", "approve (pool)"] },
  { id: "aave", logo: "aave-v3", name: "Aave v3", category: "lending", chains: [1, 8453, 42161], params: { tokens: "symbols", borrow: "boolean" }, functions: ["supply", "withdraw", "repay", "borrow (if allowed)", "approve (pool)"] },
  { id: "compound", logo: "compound-v3", name: "Compound v3", category: "lending", chains: [1, 8453, 42161], params: { tokens: "symbols" }, functions: ["supply", "withdraw", "approve (comet)"] },
  { id: "morpho", logo: "morpho-blue", name: "Morpho Blue", category: "lending", chains: [1, 8453], params: { tokens: "symbols", markets: "[{ loanToken, collateralToken, oracle, irm, lltv }]" }, functions: ["supply", "withdraw", "approve"] },
  { id: "erc4626", logo: null, name: "ERC-4626 vaults", category: "yield", chains: [1, 8453, 42161], params: { vaults: "[{ address, asset: symbol }]" }, functions: ["deposit", "withdraw", "redeem", "approve"] },
  { id: "pendle", logo: "pendle", name: "Pendle", category: "yield", chains: [1, 8453, 42161], params: { markets: "addresses", tokens: "symbols" }, functions: ["buy PT", "sell PT", "add liquidity", "remove liquidity", "redeem", "approve"] },
  { id: "lido", logo: "lido", name: "Lido", category: "staking", chains: [1], params: { maxEth: "decimal" }, functions: ["submit", "wrap", "unwrap", "request withdrawals"] },
  { id: "ethena", logo: "ethena", name: "Ethena (sUSDe)", category: "yield", chains: [1], params: {}, functions: ["deposit", "cooldown", "unstake"] },
  { id: "across", logo: "across", name: "Across", category: "bridge", chains: [1, 8453, 42161], params: { tokens: "symbols", destinations: "chain ids" }, functions: ["deposit", "depositV3", "approve (spoke)"], note: "Delivers only to this account's own address on the destination chain." },
  { id: "cctp", logo: "circle-cctp", name: "CCTP (Circle)", category: "bridge", chains: [1, 8453, 42161], params: { destinations: "chain ids" }, functions: ["depositForBurn", "approve"], note: "USDC minted only to this account's own address." },
  { id: "orca", logo: "orca", name: "Orca Whirlpools", category: "swap", chains: ["solana", "solana-devnet"], params: { tokensIn: "symbols or mints" }, functions: ["swap (exact input)", "create own token account", "wrap / unwrap SOL"], note: "On the cluster's known pools (SOL/USDC; on devnet SOL/devUSDC). Both token accounts are the role's own: the output can only land there." },
  { id: "marinade", logo: "marinade", name: "Marinade", category: "staking", chains: ["solana", "solana-devnet"], params: {}, functions: ["stake SOL for mSOL", "liquid unstake mSOL"], note: "mSOL in the role's own account; SOL staked counts in the budget." },
  { id: "jupiter", logo: "jupiter", name: "Jupiter", category: "swap", chains: ["solana"], params: { tokensIn: "symbols or mints", tokensOut: "symbols or mints" }, functions: ["route (direct, on Raydium, Meteora or Orca)", "create own token account", "wrap / unwrap SOL"], note: "Solana mainnet. Direct routes, read where Jupiter reads them; the output lands in the role's own token accounts; no platform fee." },
  { id: "cow", logo: "cowswap", name: "CoW Swap", category: "swap", chains: [1, 8453, 42161], params: { tokensIn: "symbols", tokensOut: "symbols" }, available: false, note: "Signed orders: typed-data requests come next." },
  { id: "hyperliquid", logo: "hyperliquid", name: "Hyperliquid", category: "perps", chains: ["hyperliquid"], params: { agents: "addresses" }, available: false, note: "Signed actions: typed-data requests come next." },
];
export const NOT_OFFERED = Object.entries(evm.UNSAFE_BRIDGES).map(([id, reason]) => ({ id, reason }));

const OPS = new Set(["eq", "oneOf", "gt", "lt", "gte", "lte", "between", "self", "budget", "maxLength", "bytesEq", "every", "some", "and", "or", "none", "bitmask", "any", "token", "decimals"]);

const micro = (usd, what) => {
  if (usd === undefined || usd === null || usd === "") return undefined;
  if (!/^\d+(\.\d+)?$/.test(String(usd))) throw bad(`${what}: a decimal USD amount`);
  return parseUnits(String(usd), 6);
};

/** No limit of its own: the budget is the limit. */
export const NO_CAP = (1n << 128n) - 1n;
const isAddr = (x) => /^0x[0-9a-fA-F]{40}$/.test(String(x));

/** Compile context: `self` (the role's wallet address), `tokensOf(chainId)` (symbol -> token),
 *  `payee(id)` -> address. Prices: `prices` (what the owners set, by symbol) before `reference` (what
 *  the service found, by price key); each one used gets a place in the policy's price list (`book`).
 *  `tokens`: `{ [chainId]: { [address]: { symbol, decimals } } }`, tokens outside the catalog.
 *  `needs`: collects the prices missing instead of refusing. */
export function makeContext({ self, chains, payee = () => null, prices = {}, reference = {}, tokens = {}, needs = null, solanaSelf = () => null }) {
  const book = new PriceBook();
  const tokensOf = (chainId) => ({ ...(TOKENS[chainId] ?? {}), ...Object.fromEntries(Object.entries(chains?.[chainId]?.tokens ?? {}).map(([s, t]) => [s, { ...(TOKENS[chainId]?.[s] ?? {}), ...t, ...(s === "WETH" ? { feed: "ETH/USD" } : {}) }])) });
  const find = (chainId, name) => {
    const list = tokensOf(chainId);
    if (list[name]) return { symbol: name, ...list[name] };
    if (!isAddr(name)) return null;
    const known = Object.entries(list).find(([, t]) => t.address.toLowerCase() === name.toLowerCase());
    if (known) return { symbol: known[0], ...known[1] };
    const other = tokens?.[chainId]?.[name.toLowerCase()];
    return other ? { ...other, address: name } : null;
  };
  const priceIndex = (asset, symbol) => {
    const usd = prices[symbol] ?? (symbol === "WETH" ? prices.ETH : symbol === "ETH" ? prices.WETH : undefined) ?? reference[asset.key]?.usd;
    if (needs) {
      needs.set(asset.key, { ...asset, symbol, given: prices[symbol] !== undefined });
      return 0;
    }
    if (usd === undefined || usd === "") throw bad(`no price found for ${symbol}: set limits.prices.${symbol} (USD per token), so it counts in the budget`);
    if (!/^\d+(\.\d+)?$/.test(String(usd)) || Number(usd) === 0) throw bad(`limits.prices.${symbol}: a decimal USD amount above zero`);
    return book.index(asset.key, { pair: asset.feed ?? null, usd: String(usd) });
  };
  const token = (chainId, name) => {
    const t = find(chainId, name);
    if (!t) throw bad(isAddr(name) ? `${name} is not a token on chain ${chainId}` : `token ${name} unknown on chain ${chainId}: give its address`);
    const price = t.stable ? undefined : priceIndex({ key: t.feed ?? `${chainId}:${t.address.toLowerCase()}`, feed: t.feed ?? null, chainId, address: t.address, decimals: t.decimals }, t.symbol);
    return { symbol: t.symbol, address: t.address, decimals: t.decimals, price };
  };
  /** The chain's own coin (its fees count in the budget). */
  const native = (chainId) => {
    const symbol = chains?.[chainId]?.symbol ?? "ETH";
    const feed = symbol === "ETH" ? "ETH/USD" : null;
    return priceIndex({ key: feed ?? `${chainId}:native`, feed, chainId, address: null, decimals: 18 }, symbol);
  };
  /** A Solana token by symbol or mint (`tokens[cluster][mint]`: { symbol, decimals } read on chain). */
  const solToken = (cluster, name) => {
    const list = sol.SOLANA_TOKENS[cluster] ?? {};
    const known = list[name] ? { symbol: name, ...list[name] } : Object.entries(list).map(([s, x]) => ({ symbol: s, ...x })).find((x) => x.address === name);
    const other = !known && tokens?.[cluster]?.[name];
    const t = known ?? (other ? { ...other, address: name } : null);
    if (!t) throw bad(`token ${name} unknown on ${cluster}: give its mint address`);
    const price = t.stable ? undefined : priceIndex({ key: t.feed ?? `solana:${t.address}`, feed: t.feed ?? null, chainId: cluster, address: t.native ? null : t.address, decimals: t.decimals }, t.symbol);
    return { symbol: t.symbol, address: t.address, decimals: t.decimals, price, native: Boolean(t.native) };
  };
  /** SOL, the fees of every Solana transaction (and SOL sent). */
  const solNative = (cluster) => priceIndex({ key: "SOL/USD", feed: "SOL/USD", chainId: cluster, address: null, decimals: 9 }, "SOL");
  /** An Orca pool given by address: its mints, read on chain when the role was made. */
  const solanaPool = (cluster, address) => (tokens?.[cluster]?.[address]?.mintA ? tokens[cluster][address] : null);
  return { self, token, tokensOf, find, payee, native, book, symbolOf: (chainId) => chains?.[chainId]?.symbol ?? "ETH", solToken, solNative, solanaSelf, solanaPool };
}

/** Tokens a role names by address, outside the catalog: `[{ chainId, address }]`. */
export function foreignTokens(spec, chains) {
  const ctx = makeContext({ chains, tokens: spec?.tokens });
  const out = new Map();
  const walk = (x, chainId) => {
    if (Array.isArray(x)) return x.forEach((y) => walk(y, chainId));
    if (typeof x === "string" && isAddr(x) && !ctx.find(chainId, x)) out.set(`${chainId}:${x.toLowerCase()}`, { chainId, address: x });
  };
  for (const p of spec?.permissions ?? []) for (const list of [p.tokens, p.params?.tokens, p.params?.tokensIn, p.params?.tokensOut, ...(p.params?.pools ?? []).map((x) => x.coins), ...(p.params?.vaults ?? []).map((x) => [x.asset]), p.$spend?.tokens]) walk(list, Number(p.chain));
  return [...out.values()];
}

/** The prices a role's budget needs: `[{ key, symbol, feed, chainId, address, decimals }]`. */
export function priceNeeds(spec, context) {
  const needs = new Map();
  compileRole(spec, makeContext({ ...context, needs }), { checkBudget: false });
  return [...needs.values()];
}

/** A value in a condition: token symbol -> address; amounts with `token` / `decimals` -> raw. */
function word(value, chainId, ctx, unit) {
  if (typeof value === "string" && /^[A-Za-z][A-Za-z0-9.]*$/.test(value)) {
    const t = ctx.tokensOf(chainId)[value];
    if (!t) throw bad(`unknown token ${value} on chain ${chainId}`);
    return t.address;
  }
  if (unit !== undefined && typeof value === "string" && /^\d+(\.\d+)?$/.test(value)) return parseUnits(value, unit);
  if (typeof value === "number") return BigInt(value);
  return value;
}

function unitOf(cond, chainId, ctx) {
  if (cond.decimals !== undefined) return Number(cond.decimals);
  if (cond.token) {
    const t = ctx.find(chainId, cond.token);
    if (!t) throw bad(`unknown token ${cond.token} on chain ${chainId}`);
    return t.decimals;
  }
  return undefined;
}

/** JSON condition -> builder condition (or nested fields for a struct). */
export function condition(cond, chainId, ctx, name = "parameter") {
  if (cond === "any" || cond === null) return b.any();
  if (typeof cond !== "object") return b.eq(word(cond, chainId, ctx));
  const keys = Object.keys(cond);
  if (!keys.some((k) => OPS.has(k))) return fields(cond, chainId, ctx, name);
  const unit = unitOf(cond, chainId, ctx);
  const v = (x) => word(x, chainId, ctx, unit);
  const parts = [];
  if (cond.any) parts.push(b.any());
  if (cond.eq !== undefined) parts.push(b.eq(v(cond.eq)));
  if (cond.oneOf !== undefined) {
    if (!Array.isArray(cond.oneOf) || !cond.oneOf.length) throw bad(`${name}.oneOf: a non-empty list`);
    parts.push(b.oneOf(cond.oneOf.map(v)));
  }
  if (cond.gt !== undefined) parts.push(b.gt(v(cond.gt)));
  if (cond.lt !== undefined) parts.push(b.lt(v(cond.lt)));
  if (cond.gte !== undefined) parts.push(b.gte(v(cond.gte)));
  if (cond.lte !== undefined) parts.push(b.lte(v(cond.lte)));
  if (cond.between !== undefined) parts.push(b.between(v(cond.between[0]), v(cond.between[1])));
  if (cond.self) parts.push(b.self());
  if (cond.budget !== undefined) {
    if (typeof cond.budget === "string") {
      const t = ctx.token(chainId, cond.budget);
      parts.push(t.price === undefined ? b.budget(t.decimals) : b.priced({ price: t.price, decimals: t.decimals }));
    } else if (cond.budget?.decimals !== undefined || unit !== undefined) parts.push(b.budget(cond.budget?.decimals ?? unit));
    else throw bad(`${name}.budget: a stablecoin symbol, or { "decimals": n }`);
  }
  if (cond.maxLength !== undefined) parts.push(b.maxLength(Number(cond.maxLength)));
  if (cond.bytesEq !== undefined) parts.push(b.bytesEq(cond.bytesEq));
  if (cond.every !== undefined) parts.push(b.every(condition(cond.every, chainId, ctx, name)));
  if (cond.some !== undefined) parts.push(b.some(condition(cond.some, chainId, ctx, name)));
  if (cond.and !== undefined) parts.push(b.and(...cond.and.map((c) => condition(c, chainId, ctx, name))));
  if (cond.or !== undefined) parts.push(b.or(...cond.or.map((c) => condition(c, chainId, ctx, name))));
  if (cond.none !== undefined) parts.push(b.none(...cond.none.map((c) => condition(c, chainId, ctx, name))));
  if (cond.bitmask !== undefined) parts.push(b.bitmask(cond.bitmask));
  if (!parts.length) throw bad(`${name}: no condition (use one of ${[...OPS].filter((o) => o !== "token" && o !== "decimals").join(", ")})`);
  return parts.length === 1 ? parts[0] : b.and(...parts);
}

function fields(where, chainId, ctx, name = "") {
  const out = {};
  for (const [k, c] of Object.entries(where ?? {})) {
    if (k === "$spend") continue;
    out[k] = condition(c, chainId, ctx, name ? `${name}.${k}` : k);
  }
  if (where?.$spend) {
    const { token, amount, tokens } = where.$spend;
    Object.assign(out, b.spend(token, amount, tokens.map((s) => ctx.token(chainId, s))));
  }
  return out;
}

const wei = (eth, what) => {
  if (eth === undefined || eth === null || eth === "") return 0n;
  if (!/^\d+(\.\d+)?$/.test(String(eth))) throw bad(`${what}: a decimal ETH amount`);
  return parseUnits(String(eth), 18);
};

/** A Solana permission: transfers of SOL and tokens to listed wallets, or Jupiter swaps (mainnet). */
function compileSolana(p, ctx, source) {
  const cluster = String(p.chain);
  const me = ctx.solanaSelf(cluster);
  if (!me) throw bad(`permissions[${source}]: this role has no wallet on ${cluster} yet`);
  const tag = (list) => list.map((x) => ({ ...x, source }));
  if (p.type === "transfer") {
    const tokens = (p.tokens ?? []).map((s) => ctx.solToken(cluster, s));
    const recipients = p.recipients ?? [];
    if (!tokens.length || !recipients.length) throw bad("transfer: give tokens and recipients");
    for (const r of recipients) if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(String(r))) throw bad(`transfer: ${r} is not a Solana wallet (base58)`);
    return tag(sol.solanaTransfers({ cluster, self: me, tokens, recipients }));
  }
  if (p.protocol === "orca") {
    // The pools: the cluster's known ones, or by address (read on chain when the role is made).
    const addresses = p.params?.pools?.length ? p.params.pools : Object.keys(sol.ORCA.pools[cluster] ?? {});
    const pools = addresses.map((a) => {
      const known = sol.ORCA.pools[cluster]?.[a] ?? ctx.solanaPool(cluster, a);
      if (!known) throw bad(`orca: pool ${a} unknown on ${cluster}`);
      return { address: a, mintA: known.mintA, mintB: known.mintB };
    });
    const tokensIn = (p.params?.tokensIn ?? []).map((s) => ctx.solToken(cluster, s));
    if (!tokensIn.length) throw bad("orca.tokensIn: the tokens it may sell");
    return tag(sol.orca({ cluster, self: me, pools, tokensIn }));
  }
  if (p.protocol === "marinade") return tag(sol.marinade({ cluster, self: me, sol: { price: ctx.solNative(cluster) } }));
  if (p.protocol === "jupiter") {
    if (cluster !== "solana") throw bad("Jupiter: on Solana mainnet only");
    const list = (x, what) => {
      if (!Array.isArray(x) || !x.length) throw bad(`jupiter.${what}: a list of token symbols or mints`);
      return x;
    };
    const tokensIn = list(p.params?.tokensIn, "tokensIn").map((s) => ctx.solToken(cluster, s));
    // Tokens only bought are never charged: no price needed.
    const tokensOut = list(p.params?.tokensOut, "tokensOut").map((s) => {
      const t = (sol.SOLANA_TOKENS[cluster] ?? {})[s] ?? { address: s, decimals: 0 };
      return { symbol: s, address: t.address, decimals: t.decimals };
    });
    return tag(sol.jupiter({ cluster, self: me, tokensIn, tokensOut }));
  }
  throw bad(`permissions[${source}]: on Solana, a "transfer", or the "jupiter", "orca" or "marinade" protocol`);
}

/** One JSON permission -> permission leaves (each with `label` and `source`: its index). */
export function compilePermission(p, ctx, source) {
  if (sol.isSolana(p.chain)) return compileSolana(p, ctx, source);
  const chainId = Number(p.chain);
  if (!Number.isInteger(chainId)) throw bad(`permissions[${source}].chain: a chain id`);
  const tag = (list) => list.map((x) => ({ ...x, source }));
  try {
    if (p.type === "call") {
      if (!p.function) return tag([b.allowAnyCall({ chainId, target: p.to, maxValue: wei(p.maxValue, "maxValue"), label: p.label ?? `Any function of ${p.to}` })]);
      const where = fields({ ...(p.where ?? {}), ...(p.$spend ? { $spend: p.$spend } : {}) }, chainId, ctx);
      return tag([b.allowCall({ chainId, target: p.to, fn: p.function, where, maxValue: wei(p.maxValue, "maxValue"), label: p.label ?? p.function.split("(")[0] })]);
    }
    if (p.type === "transfer") {
      // The chain's coin is sent by plain transfers, one permission per recipient.
      const coin = ctx.symbolOf(chainId);
      const names = p.tokens ?? [];
      const tokens = names.filter((s) => s !== coin && s !== "native").map((s) => ctx.token(chainId, s));
      const recipients = (p.recipients ?? []).map((r) => (String(r).startsWith("pay_") ? ctx.payee(r) : r));
      if (!names.length || !recipients.length) throw bad("transfer: give tokens and recipients");
      return tag([...evm.erc20Transfer({ chainId, tokens, recipients }), ...(tokens.length < names.length ? recipients.map((to) => b.allowTransfer({ chainId, target: to, label: `transfer ${coin} to ${short(to)}` })) : [])]);
    }
    const q = p.params ?? {};
    const toks = (list, what) => {
      if (!Array.isArray(list) || !list.length) throw bad(`${p.protocol}.${what}: a list of token symbols`);
      return list.map((s) => ctx.token(chainId, s));
    };
    const dest = (list) => {
      if (!Array.isArray(list) || !list.length) throw bad(`${p.protocol}.destinations: chain ids`);
      // One address on every EVM chain: the destination wallet is this account's own address.
      return list.map((id) => ({ chainId: Number(id), wallet: ctx.self }));
    };
    // Other functions of the protocol's contracts the owners chose (`extraFunctions`): their own
    // conditions only, like any contract.
    const extras = (p.extraFunctions ?? []).flatMap((x, k) => {
      if (!x?.to || !x?.function) throw bad(`${p.protocol}.extraFunctions[${k}]: { to, function, where? }`);
      return compilePermission({ type: "call", chain: chainId, to: x.to, function: x.function, where: x.where, maxValue: x.maxValue, label: x.label ?? `${p.protocol} ${x.function.split("(")[0]}` }, ctx, source);
    });
    return [...tag(customize(preset(p, q, ctx, chainId, toks, dest, wei), p, chainId, ctx)), ...extras];
  } catch (e) {
    if (e.status) throw e;
    throw bad(`permissions[${source}]: ${e.message}`);
  }
}

/** The protocol's functions the owners kept, with the conditions they added (`functions`,
 *  `conditions: { [function]: where }`). Token approvals stay: the functions need them. */
function customize(leaves, p, chainId, ctx) {
  const name = (l) => l.origin?.name;
  const support = (l) => l.origin?.support || name(l) === "approve";
  let out = leaves;
  if (Array.isArray(p.functions)) {
    const kept = leaves.filter((l) => !support(l) && p.functions.includes(name(l)));
    if (!kept.length) throw bad(`${p.protocol}: keep at least one function`);
    out = [...kept, ...leaves.filter(support)];
  }
  if (p.conditions && typeof p.conditions === "object") {
    out = out.map((l) => {
      const extra = p.conditions[name(l)];
      if (!extra || !l.origin) return l;
      const { chainId: c, target, fn, where, maxValue, keepsValue, label, support: s } = l.origin;
      return b.allowCall({ chainId: c, target, fn, where: mergeWhere(where, fields(extra, chainId, ctx)), maxValue, keepsValue, label, support: s });
    });
  }
  return out;
}

const isNode = (x) => x && typeof x === "object" && typeof x.kind === "string";
/** Conditions of both (an `and` where both constrain the same field; structs merge field by field). */
export function mergeWhere(a = {}, extra = {}) {
  const out = { ...a };
  for (const [k, v] of Object.entries(extra)) {
    if (!(k in out)) out[k] = v;
    else if (!isNode(out[k]) && !isNode(v) && k !== "$or") out[k] = mergeWhere(out[k], v);
    else if (isNode(out[k]) && isNode(v)) out[k] = b.and(out[k], v);
    else throw bad(`${k}: cannot add a condition here`);
  }
  return out;
}

function preset(p, q, ctx, chainId, toks, dest, wei) {
  // Tokens only bought are never charged: no price needed.
  const bought = (list) => {
    if (!Array.isArray(list) || !list.length) throw bad(`${p.protocol}.tokensOut: a list of token symbols`);
    return list.map((s) => {
      const t = ctx.find(chainId, s);
      if (!t) throw bad(`token ${s} unknown on chain ${chainId}: give its address`);
      return { symbol: t.symbol, address: t.address, decimals: t.decimals };
    });
  };
  {
    switch (p.protocol) {
      case "uniswap": {
        // "ETH" trades as WETH, plus the right to wrap it (sold) or unwrap it (bought).
        const has = (list) => Array.isArray(list) && list.includes("ETH");
        const weth = (list) => (Array.isArray(list) ? [...new Set(list.map((s) => (s === "ETH" ? "WETH" : s)))] : list);
        return evm.uniswap({ chainId, tokensIn: toks(weth(q.tokensIn), "tokensIn"), tokensOut: bought(weth(q.tokensOut)), wrap: has(q.tokensIn), unwrap: has(q.tokensOut) });
      }
      case "velora": return (evm.velora({ chainId, tokensIn: toks(q.tokensIn, "tokensIn"), tokensOut: bought(q.tokensOut) }));
      case "aave": return (evm.aave({ chainId, tokens: toks(q.tokens, "tokens"), borrow: Boolean(q.borrow) }));
      case "compound": return (evm.compound({ chainId, tokens: toks(q.tokens, "tokens") }));
      case "morpho": return (evm.morpho({ chainId, tokens: toks(q.tokens, "tokens"), markets: q.markets ?? [] }));
      case "pendle": return (evm.pendle({ chainId, markets: q.markets ?? [], tokens: toks(q.tokens, "tokens") }));
      case "erc4626": return (evm.erc4626({ chainId, vaults: (q.vaults ?? []).map((x) => ({ address: x.address, asset: ctx.token(chainId, x.asset) })) }));
      case "curve": return (evm.curve({ chainId, pools: (q.pools ?? []).map((x) => ({ address: x.address, coins: x.coins.map((s) => ctx.token(chainId, s)) })) }));
      case "lido": return (evm.lido({ maxEth: wei(q.maxEth ?? "1000000", "maxEth") }));
      case "ethena": return (evm.ethena());
      case "across": return (evm.across({ chainId, tokens: toks(q.tokens, "tokens"), destinations: dest(q.destinations) }));
      case "cctp": return (evm.cctp({ chainId, usdc: ctx.token(chainId, "USDC").address, destinations: dest(q.destinations).map((d) => ({ domain: evm.CCTP_DOMAIN[d.chainId], wallet: d.wallet })) }));
      default: {
        const known = PROTOCOLS.find((x) => x.id === p.protocol);
        throw bad(known ? `${known.name}: ${known.note ?? "not available"}` : `give "type": "call" | "transfer", or a "protocol" of GET /v1/protocols`);
      }
    }
  }
}

/** The role's permission leaves and its policy (without salt / root: per member). */
export function compileRole(spec, ctx, { now = Date.now(), checkBudget = true } = {}) {
  if (!spec || typeof spec !== "object") throw bad("role required");
  if (!spec.name) throw bad("name required");
  if (!Array.isArray(spec.permissions) || !spec.permissions.length) throw bad("permissions: at least one");
  const permissions = spec.permissions.flatMap((p, i) => compilePermission(p, ctx, i));
  // Each Solana cluster used: the role's durable nonce (created once, advanced by each transaction).
  const clusters = [...new Set(permissions.filter((x) => x.kind === "solana").map((x) => x.cluster))];
  for (const c of clusters) permissions.push(...sol.nonceRights({ cluster: c, self: ctx.solanaSelf(c), sol: { price: ctx.solNative(c) } }).map((x) => ({ ...x, source: "nonce" })));
  if (permissions.length > 256) throw bad(`too many permission leaves (${permissions.length} > 256)`);
  const l = spec.limits ?? {};
  const expiresAt = l.expiresAt ? Date.parse(l.expiresAt) : now + 90 * 86_400_000;
  if (!Number.isFinite(expiresAt) || expiresAt <= now) throw bad("limits.expiresAt: a future ISO date");
  const budget = l.budget ?? {};
  const periodDays = Number(budget.periodDays ?? 1);
  if (!(periodDays > 0)) throw bad("limits.budget.periodDays: positive");
  const limit = micro(budget.amountUsd ?? "0", "limits.budget.amountUsd");
  if (checkBudget && limit === 0n) throw bad("limits.budget.amountUsd: the most this role may cost per period, network fees included");
  const chainIds = [...new Set(permissions.filter((x) => x.chainId !== undefined).map((x) => Number(x.chainId)))];
  // The budget is the limit; a cap per transaction only when the owners set one.
  const cap = (x, what) => (x === undefined || x === null || x === "" ? NO_CAP : wei(x, what));
  const policy = {
    expiresAt: BigInt(Math.floor(expiresAt / 1000)),
    chains: [...chainIds.filter((id) => Number.isFinite(id)).map((id) => ({ id, native: ctx.native(id) })), ...clusters.map((c) => ({ id: c, native: ctx.solNative(c) }))],
    maxValue: permissions.some((x) => (x.maxValue ?? 0n) > 0n) ? cap(l.maxValuePerTx, "limits.maxValuePerTx") : 0n,
    maxGasCost: cap(l.maxNetworkFee, "limits.maxNetworkFee"),
    allowedTargets: [], erc20Limits: [], erc20Recipients: [],
    budget: { period: BigInt(Math.round(periodDays * 86_400)), limit },
    prices: ctx.book.rules,
    conditions: [],
    selfAddress: BigInt(ctx.self ?? 0),
    finalAbove: micro(l.finalityAboveUsd, "limits.finalityAboveUsd") ?? 0n,
  };
  return { permissions, policy };
}

/** Readable list of what a compiled role allows (for the console and agents). */
export const describe = (permissions) => permissions.map((p, i) => ({ index: i, source: p.source, label: p.label, chain: p.chainId ?? p.cluster, kind: p.kind, target: p.target ?? null, selector: p.selector !== undefined ? `0x${Number(p.selector).toString(16).padStart(8, "0")}` : null, anyFunction: p.call === "any", nativeTransfer: p.call === "transfer" }));

// ------------------------------------------------------------------ describing presets (role editor)

const short = (a) => `${String(a).slice(0, 6)}…${String(a).slice(-4)}`;

/** Readable rules of a builder `where` (token addresses named on the chain). */
export function describeWhere(where, nameOf, path = []) {
  const out = [];
  const label = (k) => [...path, k].join(".");
  const word = (v) => nameOf(v) ?? (typeof v === "string" && v.startsWith("0x") && v.length === 42 ? short(v) : String(v));
  const node = (n) => {
    switch (n.kind) {
      case "any": return "any value";
      case "eq": return `= ${word(n.value)}`;
      case "oneOf": return n.values.length === 1 ? `= ${word(n.values[0])}` : `one of ${n.values.map(word).join(", ")}`;
      case "gt": return `> ${n.value}`;
      case "lt": return `< ${n.value}`;
      case "self": return "= this account";
      case "budget":
      case "priced": return "counts against the budget";
      case "maxLength": return Number(n.n) === 0 ? "must be empty" : `length ≤ ${n.n}`;
      case "bytesEq": return "fixed value";
      case "every": return `every item ${node(n.cond)}`;
      case "some": return `some item ${node(n.cond)}`;
      case "and": return n.conds.map(node).join(" and ");
      case "or": return n.conds.map(node).join(" or ");
      case "nor": return `none of (${n.conds.map(node).join(", ")})`;
      default: return n.kind;
    }
  };
  for (const [k, v] of Object.entries(where ?? {})) {
    if (k === "$or") {
      // spend(): the token chosen, its amount charged.
      const tokens = v.map((br) => Object.entries(br).find(([, c]) => c.kind === "eq")).filter(Boolean);
      const amount = v[0] && Object.entries(v[0]).find(([, c]) => c.kind === "budget" || c.kind === "priced");
      if (tokens.length) out.push(`${label(tokens[0][0])} one of ${tokens.map(([, c]) => word(c.value)).join(", ")}`);
      if (amount) out.push(`${label(amount[0])} counts against the budget`);
      continue;
    }
    if (isNode(v)) out.push(`${label(k)} ${node(v)}`);
    else out.push(...describeWhere(v, nameOf, [...path, k]));
  }
  return out;
}

const flatInputs = (inputs, path = []) => inputs.flatMap((p) => (p.type === "tuple" ? flatInputs(p.components, [...path, p.name]) : [{ name: [...path, p.name].join("."), type: p.type }]));
const sigOf = (fn) => String(fn).replace(/^function\s+/, "");

/** The functions of a protocol preset, for the editor: what each enforces, its parameters. */
export function protocolFunctions(p, { chains } = {}) {
  const chainId = Number(p.chain);
  // No price is needed to describe a protocol.
  const ctx = makeContext({ self: "0x0000000000000000000000000000000000000001", chains, tokens: p.knownTokens, needs: new Map() });
  const leaves = compilePermission({ ...p, functions: undefined, conditions: undefined }, ctx, 0);
  const byAddress = Object.fromEntries(Object.entries(ctx.tokensOf(chainId)).map(([s, t]) => [String(t.address).toLowerCase(), s]));
  const nameOf = (v) => (typeof v === "string" ? byAddress[v.toLowerCase()] ?? null : null);
  const raw = PRESETS_RAW(p, ctx, chainId);
  const support = (l) => l.origin?.support || l.origin?.name === "approve";
  const actions = raw.filter((l) => l.origin && !support(l));
  const approvals = raw.filter(support);
  return {
    functions: actions.map((l) => ({ name: l.origin.name, label: l.origin.label ?? l.origin.name, signature: sigOf(l.origin.fn), target: l.origin.target, enforced: describeWhere(l.origin.where, nameOf), parameters: flatInputs(l.origin.inputs), maxValue: String(l.origin.maxValue ?? 0), enabled: !Array.isArray(p.functions) || p.functions.includes(l.origin.name) })),
    approvals: approvals.map((l) => (l.origin.where?.spender ? `${l.origin.label} to ${(l.origin.where.spender.values ?? []).map(short).join(", ")}` : l.origin.label)),
    // The contracts these functions call: the editor lists all their other functions.
    contracts: [...new Set(actions.map((l) => l.origin.target))],
    leaves: leaves.length,
  };
}

// The preset's leaves with their origin (before tagging).
function PRESETS_RAW(p, ctx, chainId) {
  const q = p.params ?? {};
  const toks = (list, what) => {
    if (!Array.isArray(list) || !list.length) throw bad(`${p.protocol}.${what}: a list of token symbols`);
    return list.map((x) => ctx.token(chainId, x));
  };
  const dest = (list) => (Array.isArray(list) && list.length ? list : [chainId === 8453 ? 42161 : 8453]).map((id) => ({ chainId: Number(id), wallet: ctx.self }));
  return preset(p, q, ctx, chainId, toks, dest, wei);
}

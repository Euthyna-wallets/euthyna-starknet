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
//   "limits": { "budget": { "amountUsd": "1000", "periodDays": 1 }, "prices": { "WETH": "3000", "ETH": "3000" },
//               "maxValuePerTx": "0.001", "maxNetworkFee": "0.01", "expiresAt": "2027-03-18T00:00:00Z",
//               "finalityAboveUsd": "25000" }
// }
// Conditions (`where`, by parameter name; structs nest): eq, oneOf, gt, lt, gte, lte, between, self
// (this account's wallet), budget ("USDC" or { decimals }: counts against the budget), maxLength,
// bytesEq, every, some, and, or, none, bitmask, any. Values: numbers as strings, addresses, token
// symbols (resolved on the permission's chain); amounts with "token" or "decimals" are in units.
import { parseUnits } from "viem";
import * as b from "../permissions/builder.mjs";
import * as evm from "../protocols/evm.mjs";
import { TOKENS } from "../protocols/tokens.mjs";
import { bad } from "./http.mjs";

/** The catalog the API serves: params each protocol takes (strings are token symbols). */
export const PROTOCOLS = [
  { id: "uniswap", name: "Uniswap v3", category: "swap", chains: [1, 8453, 42161], params: { tokensIn: "symbols", tokensOut: "symbols" }, functions: ["exactInputSingle", "exactOutputSingle", "approve (router)"] },
  { id: "velora", name: "Velora (ParaSwap)", category: "swap", chains: [1, 8453, 42161], params: { tokensIn: "symbols", tokensOut: "symbols" }, functions: ["swapExactAmountIn", "approve (Augustus)"] },
  { id: "curve", name: "Curve", category: "swap", chains: [1, 8453, 42161], params: { pools: "[{ address, coins: symbols }]" }, functions: ["exchange", "approve (pool)"] },
  { id: "aave", name: "Aave v3", category: "lending", chains: [1, 8453, 42161], params: { tokens: "symbols", borrow: "boolean" }, functions: ["supply", "withdraw", "repay", "borrow (if allowed)", "approve (pool)"] },
  { id: "compound", name: "Compound v3", category: "lending", chains: [1, 8453, 42161], params: { tokens: "symbols" }, functions: ["supply", "withdraw", "approve (comet)"] },
  { id: "morpho", name: "Morpho Blue", category: "lending", chains: [1, 8453], params: { tokens: "symbols", markets: "[{ loanToken, collateralToken, oracle, irm, lltv }]" }, functions: ["supply", "withdraw", "approve"] },
  { id: "erc4626", name: "ERC-4626 vaults", category: "yield", chains: [1, 8453, 42161], params: { vaults: "[{ address, asset: symbol }]" }, functions: ["deposit", "withdraw", "redeem", "approve"] },
  { id: "pendle", name: "Pendle", category: "yield", chains: [1, 8453, 42161], params: { markets: "addresses", tokens: "symbols" }, functions: ["buy PT", "sell PT", "add liquidity", "remove liquidity", "redeem", "approve"] },
  { id: "lido", name: "Lido", category: "staking", chains: [1], params: { maxEth: "decimal" }, functions: ["submit", "wrap", "unwrap", "request withdrawals"] },
  { id: "ethena", name: "Ethena (sUSDe)", category: "yield", chains: [1], params: {}, functions: ["deposit", "cooldown", "unstake"] },
  { id: "across", name: "Across", category: "bridge", chains: [1, 8453, 42161], params: { tokens: "symbols", destinations: "chain ids" }, functions: ["deposit", "depositV3", "approve (spoke)"], note: "Delivers only to this account's own address on the destination chain." },
  { id: "cctp", name: "CCTP (Circle)", category: "bridge", chains: [1, 8453, 42161], params: { destinations: "chain ids" }, functions: ["depositForBurn", "approve"], note: "USDC minted only to this account's own address." },
  { id: "cow", name: "CoW Swap", category: "swap", chains: [1, 8453, 42161], params: { tokensIn: "symbols", tokensOut: "symbols" }, available: false, note: "Signed orders: typed-data requests come next." },
  { id: "hyperliquid", name: "Hyperliquid", category: "perps", chains: ["hyperliquid"], params: { agents: "addresses" }, available: false, note: "Signed actions: typed-data requests come next." },
];
export const NOT_OFFERED = Object.entries(evm.UNSAFE_BRIDGES).map(([id, reason]) => ({ id, reason }));

const OPS = new Set(["eq", "oneOf", "gt", "lt", "gte", "lte", "between", "self", "budget", "maxLength", "bytesEq", "every", "some", "and", "or", "none", "bitmask", "any", "token", "decimals"]);

const micro = (usd, what) => {
  if (usd === undefined || usd === null || usd === "") return undefined;
  if (!/^\d+(\.\d+)?$/.test(String(usd))) throw bad(`${what}: a decimal USD amount`);
  return parseUnits(String(usd), 6);
};

/** Compile context: `self` (the role's wallet address), `tokens(chainId)` (symbol -> token),
 *  `payee(id)` -> address, `prices` (from limits). */
export function makeContext({ self, chains, payee = () => null, prices = {} }) {
  const tokensOf = (chainId) => ({ ...(TOKENS[chainId] ?? {}), ...Object.fromEntries(Object.entries(chains?.[chainId]?.tokens ?? {})) });
  const priceOf = (symbol) => micro(prices[symbol] ?? (symbol === "WETH" ? prices.ETH : undefined), `limits.prices.${symbol}`);
  const token = (chainId, symbol) => {
    const t = tokensOf(chainId)[symbol];
    if (!t) throw bad(`token ${symbol} unknown on chain ${chainId}`);
    const price = t.stable ? undefined : priceOf(symbol);
    if (!t.stable && price === undefined) throw bad(`${symbol} is not a stablecoin: set limits.prices.${symbol} (USD) so it counts against the budget`);
    return { symbol, address: t.address, decimals: t.decimals, priceMicroUsd: price };
  };
  return { self, token, tokensOf, payee, priceOf };
}

/** A value in a condition: token symbol -> address; amounts with `token` / `decimals` -> raw. */
function word(value, chainId, ctx, unit) {
  if (typeof value === "string" && /^[A-Za-z][A-Za-z0-9.]*$/.test(value) && !value.startsWith("0x")) {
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
    const t = ctx.tokensOf(chainId)[cond.token];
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
      parts.push(t.priceMicroUsd === undefined ? b.budget(t.decimals) : b.priced({ priceMicroUsd: t.priceMicroUsd, decimals: t.decimals }));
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

/** One JSON permission -> permission leaves (each with `label` and `source`: its index). */
export function compilePermission(p, ctx, source) {
  const chainId = Number(p.chain);
  if (!Number.isInteger(chainId)) throw bad(`permissions[${source}].chain: a chain id`);
  const tag = (list) => list.map((x) => ({ ...x, source }));
  try {
    if (p.type === "call") {
      if (!p.function) return tag([b.allowAnyCall({ chainId, target: p.to, maxValue: wei(p.maxValue, "maxValue"), label: p.label ?? `Any function of ${p.to}` })]);
      const where = fields({ ...(p.where ?? {}), ...(p.$spend ? { $spend: p.$spend } : {}) }, chainId, ctx);
      const charge = p.chargeValue ? ctx.priceOf("ETH") : undefined;
      return tag([b.allowCall({ chainId, target: p.to, fn: p.function, where, maxValue: wei(p.maxValue, "maxValue"), chargeValue: charge, label: p.label ?? p.function.split("(")[0] })]);
    }
    if (p.type === "transfer") {
      const tokens = (p.tokens ?? []).map((s) => ctx.token(chainId, s));
      const recipients = (p.recipients ?? []).map((r) => (String(r).startsWith("pay_") ? ctx.payee(r) : r));
      if (!tokens.length || !recipients.length) throw bad("transfer: give tokens and recipients");
      return tag(evm.erc20Transfer({ chainId, tokens, recipients }));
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
    switch (p.protocol) {
      case "uniswap": return tag(evm.uniswap({ chainId, tokensIn: toks(q.tokensIn, "tokensIn"), tokensOut: toks(q.tokensOut, "tokensOut") }));
      case "velora": return tag(evm.velora({ chainId, tokensIn: toks(q.tokensIn, "tokensIn"), tokensOut: toks(q.tokensOut, "tokensOut") }));
      case "aave": return tag(evm.aave({ chainId, tokens: toks(q.tokens, "tokens"), borrow: Boolean(q.borrow) }));
      case "compound": return tag(evm.compound({ chainId, tokens: toks(q.tokens, "tokens") }));
      case "morpho": return tag(evm.morpho({ chainId, tokens: toks(q.tokens, "tokens"), markets: q.markets ?? [] }));
      case "pendle": return tag(evm.pendle({ chainId, markets: q.markets ?? [], tokens: toks(q.tokens, "tokens") }));
      case "erc4626": return tag(evm.erc4626({ chainId, vaults: (q.vaults ?? []).map((x) => ({ address: x.address, asset: ctx.token(chainId, x.asset) })) }));
      case "curve": return tag(evm.curve({ chainId, pools: (q.pools ?? []).map((x) => ({ address: x.address, coins: x.coins.map((s) => ctx.token(chainId, s)) })) }));
      case "lido": return tag(evm.lido({ maxEth: wei(q.maxEth ?? "1000", "maxEth"), ethPriceMicroUsd: ctx.priceOf("ETH") ?? (() => { throw bad("lido: set limits.prices.ETH"); })() }));
      case "ethena": return tag(evm.ethena());
      case "across": return tag(evm.across({ chainId, tokens: toks(q.tokens, "tokens"), destinations: dest(q.destinations) }));
      case "cctp": return tag(evm.cctp({ chainId, usdc: ctx.token(chainId, "USDC").address, destinations: dest(q.destinations).map((d) => ({ domain: evm.CCTP_DOMAIN[d.chainId], wallet: d.wallet })) }));
      default: {
        const known = PROTOCOLS.find((x) => x.id === p.protocol);
        throw bad(known ? `${known.name}: ${known.note ?? "not available"}` : `permissions[${source}]: give "type": "call" | "transfer", or a "protocol" of GET /v1/protocols`);
      }
    }
  } catch (e) {
    if (e.status) throw e;
    throw bad(`permissions[${source}]: ${e.message}`);
  }
}

/** The role's permission leaves and its policy (without salt / root: per member). */
export function compileRole(spec, ctx, { now = Date.now() } = {}) {
  if (!spec || typeof spec !== "object") throw bad("role required");
  if (!spec.name) throw bad("name required");
  if (!Array.isArray(spec.permissions) || !spec.permissions.length) throw bad("permissions: at least one");
  const permissions = spec.permissions.flatMap((p, i) => compilePermission(p, ctx, i));
  if (permissions.length > 256) throw bad(`too many permission leaves (${permissions.length} > 256)`);
  const l = spec.limits ?? {};
  const expiresAt = l.expiresAt ? Date.parse(l.expiresAt) : now + 90 * 86_400_000;
  if (!Number.isFinite(expiresAt) || expiresAt <= now) throw bad("limits.expiresAt: a future ISO date");
  const budget = l.budget ?? {};
  const periodDays = Number(budget.periodDays ?? 1);
  if (!(periodDays > 0)) throw bad("limits.budget.periodDays: positive");
  const chainIds = [...new Set(permissions.filter((x) => x.chainId !== undefined).map((x) => Number(x.chainId)))];
  const policy = {
    expiresAt: BigInt(Math.floor(expiresAt / 1000)),
    chainIds,
    maxValue: wei(l.maxValuePerTx, "limits.maxValuePerTx"),
    maxGasCost: l.maxNetworkFee !== undefined ? wei(l.maxNetworkFee, "limits.maxNetworkFee") : 10n ** 16n,
    allowedTargets: [], erc20Limits: [], erc20Recipients: [],
    budget: { period: BigInt(Math.round(periodDays * 86_400)), limit: micro(budget.amountUsd ?? "0", "limits.budget.amountUsd") },
    conditions: [],
    selfAddress: BigInt(ctx.self),
    finalAbove: micro(l.finalityAboveUsd, "limits.finalityAboveUsd") ?? 0n,
  };
  return { permissions, policy };
}

/** Readable list of what a compiled role allows (for the console and agents). */
export const describe = (permissions) => permissions.map((p, i) => ({ index: i, source: p.source, label: p.label, chain: p.chainId, kind: p.kind, target: p.target ?? null, selector: p.selector !== undefined ? `0x${Number(p.selector).toString(16).padStart(8, "0")}` : null, anyFunction: Boolean(p.anyFunction) }));

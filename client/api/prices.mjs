// What tokens are worth, for the roles' budgets. Nobody types a price that can be found:
//   1. `feed`: Pragma on Starknet mainnet (ETH, BTC): the oracle the gate also reads live;
//   2. CoinGecko by token address (with an API key: COINGECKO_API_KEY, demo or pro plan);
//   3. public prices by token address (DefiLlama): nearly every token of every chain;
//   4. the chain's own Uniswap pools, for test networks and new tokens;
//   5. nothing found: the owners give a price, or the role cannot spend that token.
// What is found here is only the price of the day the owners approve a role: it goes in the role's
// hidden policy (`reference`), they see it, and the proof uses it unless a live price exists.
import { RpcProvider, shortString } from "starknet";
import { TOKENS } from "../protocols/tokens.mjs";
import { SOLANA_TOKENS } from "../protocols/solana.mjs";

const PRAGMA_MAINNET = "0x2a85bd616f912537c50a49a4076db02c00b29b2cdc8a197ce92ed1837fa875b";
/** DefiLlama's names for chain ids. */
const LLAMA = { solana: "solana", 1: "ethereum", 10: "optimism", 56: "bsc", 100: "xdai", 130: "unichain", 137: "polygon", 146: "sonic", 324: "era", 480: "wc", 999: "hyperliquid", 8453: "base", 42161: "arbitrum", 43114: "avax", 57073: "ink", 59144: "linea", 80094: "berachain", 81457: "blast", 534352: "scroll" };
const NATIVE = "0x0000000000000000000000000000000000000000";
/** CoinGecko's asset platforms (tokens by address) and coins (each chain's own coin). */
const GECKO_PLATFORM = { 1: "ethereum", 10: "optimistic-ethereum", 56: "binance-smart-chain", 100: "xdai", 137: "polygon-pos", 324: "zksync", 8453: "base", 42161: "arbitrum-one", 43114: "avalanche", 59144: "linea", 81457: "blast", 534352: "scroll", solana: "solana" };
const GECKO_COIN = { 1: "ethereum", 10: "ethereum", 324: "ethereum", 8453: "ethereum", 42161: "ethereum", 59144: "ethereum", 81457: "ethereum", 534352: "ethereum", 56: "binancecoin", 100: "xdai", 137: "polygon-ecosystem-token", 43114: "avalanche-2", solana: "solana" };
const DAY = 86_400_000;
/** Test networks: their tokens are worth what the real ones are (same symbol on the real chain). */
const REAL = { 84532: 8453, 421614: 42161, 11155111: 1, "solana-devnet": "solana" };
const catalog = (chain) => (String(chain).startsWith("solana") ? SOLANA_TOKENS[chain] : TOKENS[chain]);

/** A number as a plain decimal string (no exponent), twelve significant digits. */
export function decimal(x) {
  if (!(x > 0) || !Number.isFinite(x)) return null;
  const places = Math.min(18, Math.max(0, 11 - Math.floor(Math.log10(x))));
  const s = x.toFixed(places).replace(/(\.\d*?)0+$/, "$1").replace(/\.$/, "");
  return Number(s) > 0 ? s : null;
}

export class Prices {
  /** `quote({ chainId, address, decimals })` -> USD per token from the chain's pools, or null;
   *  `oracle(feed)` -> { usd, at } or null (default: Pragma on Starknet mainnet). */
  /** `coingecko`: { key, plan: "demo" | "pro" } (no key: CoinGecko is skipped). */
  constructor({ quote = async () => null, oracle, starknetRpc = "https://starknet-rpc.publicnode.com", coingecko = null, fetch: f = globalThis.fetch, ttlMs = 60_000, now = () => Date.now(), log = () => {} } = {}) {
    Object.assign(this, { quote, fetchFn: f, ttlMs, now, log, coingecko: coingecko?.key ? { key: coingecko.key, plan: coingecko.plan === "pro" ? "pro" : "demo" } : null });
    this.cache = new Map();
    const provider = oracle ? null : new RpcProvider({ nodeUrl: starknetRpc });
    this.oracle = oracle ?? (async (feed) => {
      const r = await provider.callContract({ contractAddress: PRAGMA_MAINNET, entrypoint: "get_data_median", calldata: ["0", shortString.encodeShortString(feed)] });
      const [price, decimals, at, sources] = r.map(BigInt);
      if (price === 0n || sources < 3n || this.now() - Number(at) * 1000 > DAY) return null;
      return { usd: decimal(Number(price) / 10 ** Number(decimals)), at: Number(at) * 1000 };
    });
  }

  /** CoinGecko: a token by its address on its platform, or the chain's coin. -> { usd, at } or null */
  async gecko({ chainId, address, symbol }) {
    if (!this.coingecko) return null;
    if (REAL[chainId]) {
      const real = address && catalog(REAL[chainId])?.[symbol];
      return !address || real ? this.gecko({ chainId: REAL[chainId], address: real?.address ?? null, symbol }) : null;
    }
    const pro = this.coingecko.plan === "pro";
    const base = pro ? "https://pro-api.coingecko.com/api/v3" : "https://api.coingecko.com/api/v3";
    const headers = { accept: "application/json", [pro ? "x-cg-pro-api-key" : "x-cg-demo-api-key"]: this.coingecko.key };
    const native = !address || address === NATIVE;
    const id = native ? GECKO_COIN[chainId] : GECKO_PLATFORM[chainId];
    if (!id) return null;
    const url = native ? `${base}/simple/price?ids=${id}&vs_currencies=usd&include_last_updated_at=true` : `${base}/simple/token_price/${id}?contract_addresses=${address}&vs_currencies=usd&include_last_updated_at=true`;
    const res = await this.fetchFn(url, { headers, signal: AbortSignal.timeout(8000) });
    if (!res.ok) throw new Error(`CoinGecko: HTTP ${res.status}`);
    const body = await res.json();
    // Only the token asked for: never another one of the answer.
    const c = native ? body[id] : body[String(address).toLowerCase()];
    if (!c || !(c.usd > 0) || (c.last_updated_at && this.now() - c.last_updated_at * 1000 > DAY)) return null;
    return { usd: decimal(c.usd), at: (c.last_updated_at ?? this.now() / 1000) * 1000 };
  }

  async llama({ chainId, address, symbol }) {
    if (REAL[chainId]) {
      const real = address && catalog(REAL[chainId])?.[symbol];
      return !address || real ? this.llama({ chainId: REAL[chainId], address: real?.address ?? null, symbol }) : null;
    }
    const chain = LLAMA[chainId];
    if (!chain) return null;
    // A chain's own coin: by its CoinGecko id where the chain has no address for it.
    const key = !address && chain === "solana" ? "coingecko:solana" : `${chain}:${address ?? NATIVE}`;
    const res = await this.fetchFn(`https://coins.llama.fi/prices/current/${key}`, { signal: AbortSignal.timeout(8000) });
    if (!res.ok) return null;
    const c = Object.values((await res.json()).coins ?? {})[0];
    if (!c || !(c.price > 0) || (c.confidence ?? 1) < 0.5 || this.now() - c.timestamp * 1000 > DAY) return null;
    return { usd: decimal(c.price), at: c.timestamp * 1000 };
  }

  /** `asset`: { key, symbol, feed?, chainId, address (null: the chain's coin), decimals }. -> { usd, source, at } or null. */
  async of(asset) {
    const hit = this.cache.get(asset.key);
    if (hit && hit.until > this.now()) return hit.price;
    const from = async (source, get) => {
      try {
        const r = await get();
        return r?.usd ? { usd: r.usd, source, at: new Date(r.at ?? this.now()).toISOString() } : null;
      } catch (e) {
        this.log(`price of ${asset.key} from ${source}: ${String(e.message).slice(0, 160)}`);
        return null;
      }
    };
    const price = (asset.feed && (await from("oracle", () => this.oracle(asset.feed)))) || (await from("coingecko", () => this.gecko(asset))) || (await from("market", () => this.llama(asset))) || (asset.address && (await from("pool", async () => { const usd = await this.quote(asset); return usd ? { usd } : null; }))) || null;
    if (price) this.cache.set(asset.key, { price, until: this.now() + this.ttlMs });
    return price;
  }
}

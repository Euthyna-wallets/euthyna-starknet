// What tokens are worth, for the roles' budgets. Nobody types a price that can be found:
//   1. `feed`: Pragma on Starknet mainnet (ETH, BTC): the oracle the gate also reads live;
//   2. public prices by token address (DefiLlama): nearly every token of every chain;
//   3. the chain's own Uniswap pools, for test networks and new tokens;
//   4. nothing found: the owners give a price, or the role cannot spend that token.
// What is found here is only the price of the day the owners approve a role: it goes in the role's
// hidden policy (`reference`), they see it, and the proof uses it unless a live price exists.
import { RpcProvider, shortString } from "starknet";
import { TOKENS } from "../protocols/tokens.mjs";

const PRAGMA_MAINNET = "0x2a85bd616f912537c50a49a4076db02c00b29b2cdc8a197ce92ed1837fa875b";
/** DefiLlama's names for chain ids. */
const LLAMA = { 1: "ethereum", 10: "optimism", 56: "bsc", 100: "xdai", 130: "unichain", 137: "polygon", 146: "sonic", 324: "era", 480: "wc", 999: "hyperliquid", 8453: "base", 42161: "arbitrum", 43114: "avax", 57073: "ink", 59144: "linea", 80094: "berachain", 81457: "blast", 534352: "scroll" };
const NATIVE = "0x0000000000000000000000000000000000000000";
const DAY = 86_400_000;
/** Test networks: their tokens are worth what the real ones are (same symbol on the real chain). */
const REAL = { 84532: 8453, 421614: 42161, 11155111: 1 };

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
  constructor({ quote = async () => null, oracle, starknetRpc = "https://starknet-rpc.publicnode.com", fetch: f = globalThis.fetch, ttlMs = 60_000, now = () => Date.now(), log = () => {} } = {}) {
    Object.assign(this, { quote, fetchFn: f, ttlMs, now, log });
    this.cache = new Map();
    const provider = oracle ? null : new RpcProvider({ nodeUrl: starknetRpc });
    this.oracle = oracle ?? (async (feed) => {
      const r = await provider.callContract({ contractAddress: PRAGMA_MAINNET, entrypoint: "get_data_median", calldata: ["0", shortString.encodeShortString(feed)] });
      const [price, decimals, at, sources] = r.map(BigInt);
      if (price === 0n || sources < 3n || this.now() - Number(at) * 1000 > DAY) return null;
      return { usd: decimal(Number(price) / 10 ** Number(decimals)), at: Number(at) * 1000 };
    });
  }

  async llama({ chainId, address, symbol }) {
    if (REAL[chainId]) {
      const real = address && TOKENS[REAL[chainId]]?.[symbol];
      return !address || real ? this.llama({ chainId: REAL[chainId], address: real?.address ?? null, symbol }) : null;
    }
    const chain = LLAMA[chainId];
    if (!chain) return null;
    const key = `${chain}:${address ?? NATIVE}`;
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
    const price = (asset.feed && (await from("oracle", () => this.oracle(asset.feed)))) || (await from("market", () => this.llama(asset))) || (asset.address && (await from("pool", async () => { const usd = await this.quote(asset); return usd ? { usd } : null; }))) || null;
    if (price) this.cache.set(asset.key, { price, until: this.now() + this.ttlMs });
    return price;
  }
}

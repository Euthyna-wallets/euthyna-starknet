// Chains and tokens the protocol presets know (mainnets; addresses checked by test/protocols_live).
export const CHAINS = { ethereum: 1, base: 8453, arbitrum: 42161 };

/** Tokens per chain: `{ symbol: { address, decimals, stable, feed } }`. Stables count in a role's
 *  budget at 1 USD, the others at a price: `feed` is its live price on Starknet (Pragma's pair),
 *  the few that have one; the price of the day the owners approve the role serves for the rest. */
export const TOKENS = {
  1: {
    USDC: { address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6, stable: true },
    USDT: { address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6, stable: true },
    DAI: { address: "0x6B175474E89094C44Da98b954EedeAC495271d0F", decimals: 18, stable: true },
    USDe: { address: "0x4c9EDD5852cd905f086C759E8383e09bff1E68B3", decimals: 18, stable: true },
    WETH: { address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", decimals: 18, feed: "ETH/USD" },
    wstETH: { address: "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0", decimals: 18 },
    stETH: { address: "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84", decimals: 18 },
    WBTC: { address: "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599", decimals: 8, feed: "BTC/USD" },
  },
  8453: {
    USDC: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6, stable: true },
    EURC: { address: "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42", decimals: 6, euro: true },
    WETH: { address: "0x4200000000000000000000000000000000000006", decimals: 18, feed: "ETH/USD" },
    cbBTC: { address: "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf", decimals: 8, feed: "BTC/USD" },
    wstETH: { address: "0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452", decimals: 18 },
  },
  42161: {
    USDC: { address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6, stable: true },
    USDT: { address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6, stable: true },
    WETH: { address: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1", decimals: 18, feed: "ETH/USD" },
    wstETH: { address: "0x5979D7b546E38E414F7E9822514be443A4800529", decimals: 18 },
  },
};

/** USD with 18 decimals, as the policy's prices: 1503.34 -> 1503340000000000000000n. */
export const usd18 = (usd) => {
  const s = typeof usd === "number" ? usd.toFixed(18) : String(usd);
  const m = s.match(/^(\d+)(?:\.(\d+))?$/);
  if (!m) throw new Error(`not a price: ${usd}`);
  return BigInt(m[1]) * 10n ** 18n + BigInt((m[2] ?? "").slice(0, 18).padEnd(18, "0"));
};

/** A policy's price list, filled as its permissions are built: `index({ pair, usd })` gives the
 *  number they carry (one entry per price), `rules` what goes in the policy. */
export class PriceBook {
  constructor() {
    this.rules = [];
    this.at = new Map();
  }
  index(key, { pair = null, usd }) {
    if (!this.at.has(key)) {
      const reference = usd18(usd);
      if (reference === 0n) throw new Error(`${key}: a price above zero`);
      this.at.set(key, this.rules.length);
      this.rules.push({ pair, reference });
    }
    return this.at.get(key);
  }
}

/** `[{ address, decimals, price? }]` for symbols on a chain; `prices: { WETH: "3000" }` (USD per
 *  whole token) for the non-stable ones, entered in `book`. */
export function tokenList(chainId, symbols, prices = {}, book = new PriceBook()) {
  return symbols.map((s) => {
    const t = TOKENS[chainId]?.[s];
    if (!t) throw new Error(`unknown token ${s} on chain ${chainId}`);
    if (!t.stable && prices[s] === undefined) throw new Error(`${s} is not a stablecoin: give its price (USD per token) for the budget`);
    return { symbol: s, address: t.address, decimals: t.decimals, price: t.stable ? undefined : book.index(t.feed ?? `${chainId}:${s}`, { pair: t.feed ?? null, usd: prices[s] }) };
  });
}

/** An address as bytes32 (Across, CCTP recipients). */
export const bytes32 = (address) => `0x${BigInt(address).toString(16).padStart(64, "0")}`;

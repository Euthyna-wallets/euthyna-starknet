// Phase 3: usage rules that keep an organisation's wallets apart on the destination chains.
//
// - `uniformEvmTx`: every Euthyna transaction uses the same shape (type 2, empty access list, gas
//   limit and fees on fixed ladders), so its parameters do not fingerprint the organisation.
// - `splitAmount`: an amount as a few round denominations, paid separately (no unique amount that
//   matches a funding transfer).
// - `fundingQuote` / `fundingPlan`: a wallet gets its gas and tokens from a NEAR Intents solver
//   (1Click API), never from another wallet of the organisation.
// - `WalletBook`: one wallet per counterparty, and no transfer between the organisation's wallets.

/** Gas limits a transaction is rounded up to. */
export const GAS_LADDER = [21_000n, 65_000n, 100_000n, 150_000n, 250_000n, 500_000n, 1_000_000n, 2_000_000n];
/** Priority fee for every Euthyna transaction (wei), per chain; default 0.001 gwei. */
export const PRIORITY_FEE = { default: 1_000_000n };

/** Smallest ladder value >= x; the ladder of fees is 2^k * 1e6 wei (0.001 gwei, 0.002, 0.004...). */
const ladder = (x, values) => {
  for (const v of values) if (v >= x) return v;
  throw new Error(`${x} above the ladder`);
};
export const feeLadder = (wei) => {
  let v = 1_000_000n;
  while (v < BigInt(wei)) v *= 2n;
  return v;
};

/** `tx` with uniform parameters (the caller re-signs it; `to`, `value`, `data`, `nonce` unchanged).
 *  `gas`: the estimate (rounded up the ladder); `baseFee`: the current base fee. */
export function uniformEvmTx(tx, { baseFee, priority } = {}) {
  const tip = priority ?? PRIORITY_FEE[tx.chainId] ?? PRIORITY_FEE.default;
  const maxFee = feeLadder(BigInt(baseFee ?? tx.maxFeePerGas) * 2n + tip);
  return {
    chainId: tx.chainId, nonce: tx.nonce, to: tx.to, value: BigInt(tx.value ?? 0n), data: tx.data ?? "0x",
    gas: ladder(BigInt(tx.gas), GAS_LADDER), maxFeePerGas: maxFee, maxPriorityFeePerGas: tip,
  };
}

/** Same shape check (what an observer can compare): true when `tx` is uniform. */
export const isUniform = (tx) =>
  GAS_LADDER.includes(BigInt(tx.gas)) && feeLadder(tx.maxFeePerGas) === BigInt(tx.maxFeePerGas) && BigInt(tx.maxPriorityFeePerGas) === (PRIORITY_FEE[tx.chainId] ?? PRIORITY_FEE.default) && !(tx.accessList?.length);

/** `amount` (base units) as round parts {1, 2, 5} x 10^k, at least `unit` each, at most `maxParts`
 *  (the remainder below `unit` goes into the last part). Parts are shuffled. */
export function splitAmount(amount, { unit = 1n, maxParts = 6, rand = (n) => crypto.getRandomValues(new Uint32Array(1))[0] % n } = {}) {
  let rest = BigInt(amount);
  const parts = [];
  while (rest >= unit && parts.length < maxParts - 1) {
    let d = unit;
    for (let p = unit; p <= rest; p *= 10n) for (const m of [1n, 2n, 5n]) if (p * m <= rest) d = p * m;
    parts.push(d);
    rest -= d;
  }
  if (rest > 0n) parts.push(rest);
  for (let i = parts.length - 1; i > 0; i--) {
    const j = rand(i + 1);
    [parts[i], parts[j]] = [parts[j], parts[i]];
  }
  return parts;
}

export const ONE_CLICK = "https://1click.chaindefuser.com/v0";

/** NEAR Intents (1Click) quote that pays `amount` of `destinationAsset` to `recipient` from a
 *  deposit of `originAsset`. `dry: false` returns the deposit address to send to. */
/** `confidentiality`: "public" (default), or "basic" / "advanced" (NEAR Intents' confidential
 *  intents; need a 1Click account, `jwt`). */
export async function fundingQuote({ originAsset, destinationAsset, amount, recipient, refundTo, dry = true, minutes = 30, fetch = globalThis.fetch, jwt, confidentiality = jwt ? "advanced" : "public" }) {
  const body = {
    dry, swapType: "EXACT_OUTPUT", slippageTolerance: 100, originAsset, depositType: "ORIGIN_CHAIN",
    destinationAsset, amount: String(amount), refundTo, refundType: "ORIGIN_CHAIN", recipient,
    recipientType: "DESTINATION_CHAIN", deadline: new Date(Date.now() + minutes * 60_000).toISOString(), confidentiality,
  };
  const res = await fetch(`${ONE_CLICK}/quote`, { method: "POST", headers: { "content-type": "application/json", ...(jwt ? { authorization: `Bearer ${jwt}` } : {}) }, body: JSON.stringify(body) });
  const json = await res.json();
  if (!res.ok) throw new Error(`1click: ${res.status} ${JSON.stringify(json).slice(0, 300)}`);
  return { amountIn: BigInt(json.quote.amountIn), amountOut: BigInt(json.quote.amountOut), depositAddress: json.quote.depositAddress ?? null, timeEstimate: json.quote.timeEstimate, raw: json };
}

/** Which wallets to fund, and how: each from a solver, in split amounts, spread over time. */
export function fundingPlan(needs, { unit, maxParts = 3, spreadMs = 6 * 3600_000, rand } = {}) {
  const r = rand ?? ((n) => crypto.getRandomValues(new Uint32Array(1))[0] % n);
  return needs.flatMap(({ wallet, asset, amount }) =>
    splitAmount(amount, { unit, maxParts, rand: r }).map((part) => ({ wallet, asset, amount: part, atMs: r(spreadMs) })),
  ).sort((a, b) => a.atMs - b.atMs);
}

/** The organisation's wallets: one per counterparty and chain; refuses transfers between them. */
export class WalletBook {
  constructor() {
    this.byCounterparty = new Map(); // `${chain}:${counterparty}` -> wallet index
    this.own = new Set(); // own addresses (lowercase)
    this.next = 0;
  }
  /** The wallet index to use with `counterparty` on `chain` (a new one the first time). */
  walletFor(chain, counterparty) {
    const key = `${chain}:${String(counterparty).toLowerCase()}`;
    if (!this.byCounterparty.has(key)) this.byCounterparty.set(key, this.next++);
    return this.byCounterparty.get(key);
  }
  addOwn(address) {
    this.own.add(String(address).toLowerCase());
  }
  /** Throws when `to` (or an ERC-20 recipient in `data`) is one of the organisation's wallets. */
  checkTransfer({ to, data = "0x" }) {
    const hex = String(data).replace(/^0x/, "");
    const recipients = [to];
    if (hex.startsWith("a9059cbb") && hex.length >= 72) recipients.push(`0x${hex.slice(32, 72)}`);
    for (const r of recipients) if (this.own.has(String(r).toLowerCase())) throw new Error("transfer between the organisation's own wallets: links them");
  }
}

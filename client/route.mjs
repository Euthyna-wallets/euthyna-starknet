// Private cross-chain route: chain A -> Starknet (STRK20 pool) -> chain B, with no public link
// between the source wallet and the destination wallet.
//
// Legs:
//   1. In: NEAR Intents 1Click swaps/bridges from chain A to the treasury's Starknet account.
//   2. Shield: deposit into the STRK20 pool (public: treasury address, token, amount).
//   3. Private: notes move between the company's accounts (nothing public but random data).
//   4. Exit: an exit identity (or the owner) withdraws to a fresh 1Click deposit address
//      (public: deposit address, token, amount; the withdrawer is encrypted for the auditor only).
//   5. Out: 1Click delivers to the destination wallet on chain B.
// Amount correlation is the remaining leak: split, wait and round amounts (`splitAmount`).
const ONECLICK = "https://1click.chaindefuser.com/v0";

export const ASSETS = {
  "base:USDC": "nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near",
  "eth:USDC": "nep141:eth-0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48.omft.near",
  "arb:USDC": "nep141:arb-0xaf88d065e77c8cc2239327c5edb3a432268e5831.omft.near",
  "sol:USDC": "nep141:sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near",
  "starknet:STRK": "nep141:starknet.omft.near",
};

async function oneClick(path, body, jwt) {
  const res = await fetch(`${ONECLICK}${path}`, {
    method: body ? "POST" : "GET",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": "euthyna-client/0.1",
      ...(jwt ? { Authorization: `Bearer ${jwt}` } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json();
  if (!res.ok) throw new Error(`1Click ${path}: ${res.status} ${JSON.stringify(json)}`);
  return json;
}

export const tokens = () => oneClick("/tokens");

/** `dry: true` returns a price without a deposit address; `dry: false` reserves a route. */
export async function quote({ from, to, amount, recipient, refundTo, dry = true, slippageBps = 100, jwt }) {
  const deadline = new Date(Date.now() + 3600_000).toISOString();
  const res = await oneClick(
    "/quote",
    {
      dry,
      swapType: "EXACT_INPUT",
      slippageTolerance: slippageBps,
      originAsset: ASSETS[from] ?? from,
      depositType: "ORIGIN_CHAIN",
      destinationAsset: ASSETS[to] ?? to,
      amount: String(amount),
      refundTo,
      refundType: "ORIGIN_CHAIN",
      recipient,
      recipientType: "DESTINATION_CHAIN",
      deadline,
    },
    jwt,
  );
  return res.quote;
}

/** Splits an amount into `parts` uneven chunks to weaken amount correlation. */
export function splitAmount(amount, parts, random = Math.random) {
  const total = BigInt(amount);
  const weights = Array.from({ length: parts }, () => BigInt(Math.floor(500 + random() * 1000)));
  const sum = weights.reduce((a, b) => a + b, 0n);
  const chunks = weights.map((w) => (total * w) / sum);
  chunks[parts - 1] += total - chunks.reduce((a, b) => a + b, 0n);
  return chunks;
}

/**
 * Plans a private route. `treasury` / `exitIdentity` are Starknet accounts of the company
 * (PrivateRoleAccount), `source` / `destination` wallets on the outer chains (MPC-derived).
 */
export async function planRoute({ from, to, amount, source, treasury, destination, jwt }) {
  const inQuote = await quote({ from, to: "starknet:STRK", amount, recipient: treasury, refundTo: source, jwt });
  const shielded = BigInt(inQuote.amountOut);
  const outQuote = await quote({ from: "starknet:STRK", to, amount: shielded, recipient: destination, refundTo: treasury, jwt });
  return {
    legs: [
      { step: "in", via: "NEAR Intents 1Click", from, to: "starknet:STRK", amountIn: inQuote.amountInFormatted, amountOut: inQuote.amountOutFormatted, etaSeconds: inQuote.timeEstimate, public: ["source wallet", "treasury Starknet address", "amounts"] },
      { step: "shield", via: "STRK20 Deposit", public: ["treasury address", "token", "amount"] },
      { step: "private", via: "STRK20 notes", public: ["random note ids and nullifiers"] },
      { step: "exit", via: "STRK20 Withdraw to a fresh 1Click deposit address", public: ["deposit address", "token", "amount"] },
      { step: "out", via: "NEAR Intents 1Click", from: "starknet:STRK", to, amountOut: outQuote.amountOutFormatted, etaSeconds: outQuote.timeEstimate, public: ["destination wallet", "amount"] },
    ],
    amountOutUsd: outQuote.amountOutUsd,
  };
}

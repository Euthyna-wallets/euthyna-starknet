// Chains the API builds transactions for, and the tokens it knows on each. A chain is usable when
// the service has an RPC for it (EVM_RPC_<chainId>): any EVM chain (its name, coin and explorer
// come from viem's list).
import * as list from "viem/chains";
import { TOKENS } from "../protocols/tokens.mjs";

const KNOWN = new Map(Object.values(list).filter((c) => c?.id && c.nativeCurrency).map((c) => [c.id, c]));

const META = {
  1: { name: "Ethereum", explorer: "https://etherscan.io" },
  8453: { name: "Base", explorer: "https://basescan.org" },
  42161: { name: "Arbitrum", explorer: "https://arbiscan.io" },
  11155111: { name: "Ethereum Sepolia", explorer: "https://sepolia.etherscan.io", testnet: true },
  84532: { name: "Base Sepolia", explorer: "https://sepolia.basescan.org", testnet: true },
  421614: { name: "Arbitrum Sepolia", explorer: "https://sepolia.arbiscan.io", testnet: true },
};

const TESTNET_TOKENS = {
  11155111: { USDC: { address: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238", decimals: 6, stable: true }, WETH: { address: "0xfFf9976782d46CC05630D1f6eBAb18b2324d6B14", decimals: 18 } },
  84532: { EURC: { address: "0x623ef90571256F905B2Fde947dC33098BdD8F4d8", decimals: 6, euro: true }, USDC: { address: "0x036CbD53842c5426634e7929541eC2318f3dCF7e", decimals: 6, stable: true }, WETH: { address: "0x4200000000000000000000000000000000000006", decimals: 18 } },
  421614: { USDC: { address: "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d", decimals: 6, stable: true }, WETH: { address: "0x980B62Da83eFf3D4576C647993b0c1D7faf17c73", decimals: 18 } },
};

/** `{ [chainId]: { id, name, symbol, explorer, testnet, rpc, tokens } }` for the chains with an RPC. */
export function chainsFrom(env) {
  const out = {};
  for (const [k, rpc] of Object.entries(env)) {
    const m = /^EVM_RPC_(\d+)$/.exec(k);
    if (!m || !rpc) continue;
    const id = Number(m[1]);
    const known = KNOWN.get(id);
    const meta = META[id] ?? { name: known?.name ?? `Chain ${id}`, explorer: known?.blockExplorers?.default?.url ?? null, testnet: known?.testnet };
    const tokens = Object.fromEntries(Object.entries({ ...(TOKENS[id] ?? {}), ...(TESTNET_TOKENS[id] ?? {}) }).map(([s, t]) => [s, { symbol: s, ...t }]));
    out[id] = { id, name: meta.name, symbol: known?.nativeCurrency.symbol ?? "ETH", decimals: 18, explorer: meta.explorer, testnet: Boolean(meta.testnet), rpc, tokens };
  }
  return out;
}

export const publicChain = ({ rpc: _rpc, ...c }) => ({ ...c, tokens: Object.values(c.tokens) });

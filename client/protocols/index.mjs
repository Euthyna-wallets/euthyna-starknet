// The protocol catalog the role editor offers. Every entry builds the permissions of one protocol for
// one role; funds can only come back to the vault (recipient, beneficiary, onBehalfOf = the role's
// wallet; bridges only to the vault's wallets on the destination chain), and what leaves is charged
// to the role's rolling budget.
import * as evm from "./evm.mjs";
import * as off from "./offchain.mjs";
import * as sol from "./solana.mjs";
export { TOKENS, CHAINS, PriceBook, tokenList, bytes32, usd18 } from "./tokens.mjs";
export { evm, off as offchain, sol as solana };

export const CATALOG = [
  { id: "uniswap", name: "Uniswap v3", category: "swap", chains: [1, 8453, 42161], build: evm.uniswap },
  { id: "velora", name: "Velora (ParaSwap)", category: "swap", chains: [1, 8453, 42161], build: evm.velora },
  { id: "cow", name: "CoW Swap", category: "swap", chains: [1, 8453, 42161], build: off.cow },
  { id: "curve", name: "Curve", category: "swap", chains: [1, 8453, 42161], build: evm.curve },
  { id: "jupiter", name: "Jupiter", category: "swap", chains: ["solana"], build: sol.jupiter },
  { id: "aave", name: "Aave v3", category: "lending", chains: [1, 8453, 42161], build: evm.aave },
  { id: "morpho", name: "Morpho Blue", category: "lending", chains: [1, 8453], build: evm.morpho },
  { id: "compound", name: "Compound v3", category: "lending", chains: [1, 8453, 42161], build: evm.compound },
  { id: "erc4626", name: "Vaults (ERC-4626: MetaMorpho, Spark, sUSDS...)", category: "yield", chains: [1, 8453, 42161], build: evm.erc4626 },
  { id: "pendle", name: "Pendle", category: "yield", chains: [1, 8453, 42161], build: evm.pendle },
  { id: "lido", name: "Lido", category: "staking", chains: [1], build: evm.lido },
  { id: "ethena", name: "Ethena (sUSDe)", category: "yield", chains: [1], build: evm.ethena },
  { id: "hyperliquid", name: "Hyperliquid", category: "perps", chains: ["hyperliquid"], build: off.hyperliquid },
  { id: "across", name: "Across", category: "bridge", chains: [1, 8453, 42161], build: evm.across },
  { id: "cctp", name: "CCTP (Circle)", category: "bridge", chains: [1, 8453, 42161], build: evm.cctp },
  { id: "erc20-transfer", name: "Token transfers to listed recipients", category: "payments", chains: [1, 8453, 42161], build: evm.erc20Transfer },
];

/** Not offered: no on-chain way to keep the funds in the vault. */
export const NOT_OFFERED = evm.UNSAFE_BRIDGES;

// EVM protocol presets: each returns the permissions (`permissions/builder.mjs`) a role needs to use
// a protocol, with funds that can only come back to the vault: recipients, beneficiaries and
// `onBehalfOf` are the role's own wallet (`self()`), bridges deliver only to one of the vault's
// wallets on the destination chain, and what leaves is charged to the role's rolling budget.
//
// Common arguments: `chainId`, `tokens` (from `tokenList`: allowed tokens, and how each is charged).
import { allowCall, budget, eq, maxLength, oneOf, priced, self, spend, wallets } from "../permissions/builder.mjs";
import { bytes32 } from "./tokens.mjs";

const addrs = (tokens) => tokens.map((t) => t.address);
/** `t.price`: an index in the policy's prices; none: a stablecoin. */
const charge = (t) => (t.price === undefined ? budget(t.decimals) : priced({ price: t.price, decimals: t.decimals }));

// ------------------------------------------------------------------ ERC-20

/** `approve(spender, amount)` for the protocols the role uses (spenders listed by the preset). */
export const erc20Approve = ({ chainId, tokens, spenders }) =>
  tokens.map((t) => allowCall({ chainId, target: t.address, fn: "approve(address spender,uint256 amount)", where: { spender: oneOf(spenders) }, label: `approve ${t.symbol ?? t.address}` }));

/** `transfer(to, amount)` to a fixed list (suppliers, the vault's own wallets...), charged. */
export const erc20Transfer = ({ chainId, tokens, recipients }) =>
  tokens.map((t) => allowCall({ chainId, target: t.address, fn: "transfer(address to,uint256 amount)", where: { to: oneOf(recipients), amount: charge(t) }, label: `transfer ${t.symbol ?? t.address}` }));

// ------------------------------------------------------------------ Uniswap v3 (SwapRouter02)

/** Per chain: SwapRouter02, QuoterV2 and wrapped ETH (same factory behind both, checked on chain). */
export const UNISWAP = {
  1: { router: "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45", quoter: "0x61fFE014bA17989E743c5F6cB21bF9697530B21e", weth: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2" },
  8453: { router: "0x2626664c2603336E57B271c5C0b26F421741e481", quoter: "0x3d4e44Eb1374240CE5F1B871ab261CD16335B76a", weth: "0x4200000000000000000000000000000000000006" },
  42161: { router: "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45", quoter: "0x61fFE014bA17989E743c5F6cB21bF9697530B21e", weth: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1" },
  84532: { router: "0x94cC0AaC535CCDB3C01d6787D6413C739ae12bc4", quoter: "0xC5290058841028F1614F3A6F0F5816cAd0df5E27", weth: "0x4200000000000000000000000000000000000006" },
  421614: { router: "0x101F443B4d1b059569D643917553c771E1b9663E", quoter: "0x2779a0CC1c3e0E44D2542EC3e79e3864Ae93Ef0B", weth: "0x980B62Da83eFf3D4576C647993b0c1D7faf17c73" },
};
export const UNISWAP_ROUTER = Object.fromEntries(Object.entries(UNISWAP).map(([c, u]) => [c, u.router]));

/** `wrap` / `unwrap`: the role may turn ETH into WETH (to sell it) or WETH into ETH (after buying
 *  it). Both stay in the wallet; the ETH wrapped is bounded by the role's `maxValuePerTx`. */
export function uniswap({ chainId, tokensIn, tokensOut, wrap = false, unwrap = false }) {
  const { router: target, weth } = UNISWAP[chainId] ?? {};
  if (!target) throw new Error(`Uniswap is not configured on chain ${chainId}`);
  return [
    allowCall({
      chainId, target, label: "Uniswap exactInputSingle",
      fn: "exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params)",
      where: { params: { ...spend("tokenIn", "amountIn", tokensIn), tokenOut: oneOf(addrs(tokensOut)), recipient: self() } },
    }),
    allowCall({
      chainId, target, label: "Uniswap exactOutputSingle",
      fn: "exactOutputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountOut,uint256 amountInMaximum,uint160 sqrtPriceLimitX96) params)",
      where: { params: { ...spend("tokenIn", "amountInMaximum", tokensIn), tokenOut: oneOf(addrs(tokensOut)), recipient: self() } },
    }),
    ...(wrap ? [allowCall({ chainId, target: weth, label: "Wrap ETH", fn: "deposit()", maxValue: (1n << 128n) - 1n, keepsValue: true, support: true })] : []),
    ...(unwrap ? [allowCall({ chainId, target: weth, label: "Unwrap ETH", fn: "withdraw(uint256 wad)", support: true })] : []),
    ...erc20Approve({ chainId, tokens: tokensIn, spenders: [target] }),
  ];
}

// ------------------------------------------------------------------ Aave v3

export const AAVE_POOL = { 1: "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2", 8453: "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5", 42161: "0x794a61358D6845594F94dc1DB02A252b5b4814aD" };

export function aave({ chainId, tokens, borrow = false }) {
  const target = AAVE_POOL[chainId];
  const list = [
    allowCall({ chainId, target, label: "Aave supply", fn: "supply(address asset,uint256 amount,address onBehalfOf,uint16 referralCode)", where: { ...spend("asset", "amount", tokens), onBehalfOf: self() } }),
    allowCall({ chainId, target, label: "Aave withdraw", fn: "withdraw(address asset,uint256 amount,address to)", where: { asset: oneOf(addrs(tokens)), to: self() } }),
    allowCall({ chainId, target, label: "Aave repay", fn: "repay(address asset,uint256 amount,uint256 interestRateMode,address onBehalfOf)", where: { asset: oneOf(addrs(tokens)), onBehalfOf: self() } }),
    ...erc20Approve({ chainId, tokens, spenders: [target] }),
  ];
  if (borrow) list.push(allowCall({ chainId, target, label: "Aave borrow", fn: "borrow(address asset,uint256 amount,uint256 interestRateMode,uint16 referralCode,address onBehalfOf)", where: { ...spend("asset", "amount", tokens), onBehalfOf: self() } }));
  return list;
}

// ------------------------------------------------------------------ Morpho Blue

export const MORPHO = { 1: "0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb", 8453: "0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb" };
const MARKET = "(address loanToken,address collateralToken,address oracle,address irm,uint256 lltv) marketParams";

/** `markets: [{ loanToken, collateralToken, oracle, irm, lltv }]` (exact market ids), `tokens`: loan
 *  tokens (charged). */
export function morpho({ chainId, tokens, markets }) {
  const target = MORPHO[chainId];
  const market = { loanToken: oneOf(markets.map((m) => m.loanToken)), collateralToken: oneOf(markets.map((m) => m.collateralToken)), oracle: oneOf(markets.map((m) => m.oracle)) };
  return [
    allowCall({ chainId, target, label: "Morpho supply", fn: `supply(${MARKET},uint256 assets,uint256 shares,address onBehalf,bytes data)`, where: { marketParams: market, $or: tokens.map((t) => ({ marketParams: { loanToken: eq(t.address) }, assets: charge(t) })), onBehalf: self(), data: maxLength(0) } }),
    allowCall({ chainId, target, label: "Morpho withdraw", fn: `withdraw(${MARKET},uint256 assets,uint256 shares,address onBehalf,address receiver)`, where: { marketParams: market, onBehalf: self(), receiver: self() } }),
    allowCall({ chainId, target, label: "Morpho supplyCollateral", fn: `supplyCollateral(${MARKET},uint256 assets,address onBehalf,bytes data)`, where: { marketParams: market, onBehalf: self(), data: maxLength(0) } }),
    allowCall({ chainId, target, label: "Morpho withdrawCollateral", fn: `withdrawCollateral(${MARKET},uint256 assets,address onBehalf,address receiver)`, where: { marketParams: market, onBehalf: self(), receiver: self() } }),
    ...erc20Approve({ chainId, tokens, spenders: [target] }),
  ];
}

// ------------------------------------------------------------------ ERC-4626 vaults (MetaMorpho, sUSDe, sUSDS, Spark...)

/** `vaults: [{ address, asset: { address, decimals, price? } }]`. */
export function erc4626({ chainId, vaults }) {
  return vaults.flatMap((v) => [
    allowCall({ chainId, target: v.address, label: "deposit", fn: "deposit(uint256 assets,address receiver)", where: { assets: charge(v.asset), receiver: self() } }),
    allowCall({ chainId, target: v.address, label: "withdraw", fn: "withdraw(uint256 assets,address receiver,address owner)", where: { receiver: self(), owner: self() } }),
    allowCall({ chainId, target: v.address, label: "redeem", fn: "redeem(uint256 shares,address receiver,address owner)", where: { receiver: self(), owner: self() } }),
    ...erc20Approve({ chainId, tokens: [v.asset], spenders: [v.address] }),
  ]);
}

// ------------------------------------------------------------------ Lido, Ethena (Ethereum)

export const LIDO = { stETH: "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84", wstETH: "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0", queue: "0x889edC2eDab5f40e902b864aD4d7AdE8E412F9B1" };

/** Stake ETH (charged to the budget as it leaves), wrap / unwrap, request withdrawals to the wallet. */
export function lido({ maxEth }) {
  return [
    allowCall({ chainId: 1, target: LIDO.stETH, label: "Lido stake", fn: "submit(address _referral)", maxValue: maxEth }),
    allowCall({ chainId: 1, target: LIDO.wstETH, label: "wrap stETH", fn: "wrap(uint256 _stETHAmount)" }),
    allowCall({ chainId: 1, target: LIDO.wstETH, label: "unwrap wstETH", fn: "unwrap(uint256 _wstETHAmount)" }),
    allowCall({ chainId: 1, target: LIDO.stETH, label: "approve stETH", fn: "approve(address spender,uint256 amount)", where: { spender: oneOf([LIDO.wstETH, LIDO.queue]) } }),
    allowCall({ chainId: 1, target: LIDO.queue, label: "Lido withdrawal request", fn: "requestWithdrawals(uint256[] _amounts,address _owner)", where: { _owner: self() } }),
    allowCall({ chainId: 1, target: LIDO.queue, label: "Lido claim", fn: "claimWithdrawal(uint256 _requestId)" }),
  ];
}

export const ETHENA = { USDe: "0x4c9EDD5852cd905f086C759E8383e09bff1E68B3", sUSDe: "0x9D39A5DE30e57443BfF2A8307A4256c8797A3497" };

export function ethena() {
  const asset = { address: ETHENA.USDe, decimals: 18 };
  return [
    ...erc4626({ chainId: 1, vaults: [{ address: ETHENA.sUSDe, asset }] }),
    allowCall({ chainId: 1, target: ETHENA.sUSDe, label: "sUSDe cooldown", fn: "cooldownShares(uint256 shares)" }),
    allowCall({ chainId: 1, target: ETHENA.sUSDe, label: "sUSDe cooldown", fn: "cooldownAssets(uint256 assets)" }),
    allowCall({ chainId: 1, target: ETHENA.sUSDe, label: "sUSDe unstake", fn: "unstake(address receiver)", where: { receiver: self() } }),
  ];
}

// ------------------------------------------------------------------ Compound v3 (Comet USDC)

export const COMET_USDC = { 1: "0xc3d688B66703497DAA19211EEdff47f25384cdc3", 8453: "0xb125E6687d4313864e53df431d5425969c15Eb2F", 42161: "0x9c4ec768c28520B50860ea7a15bd7213a9fF58bf" };

export function compound({ chainId, tokens }) {
  const target = COMET_USDC[chainId];
  return [
    allowCall({ chainId, target, label: "Compound supply", fn: "supply(address asset,uint256 amount)", where: spend("asset", "amount", tokens) }),
    allowCall({ chainId, target, label: "Compound withdraw", fn: "withdraw(address asset,uint256 amount)", where: { asset: oneOf(addrs(tokens)) } }),
    ...erc20Approve({ chainId, tokens, spenders: [target] }),
  ];
}

// ------------------------------------------------------------------ Curve (pools: output to the caller)

/** `pools: [{ address, coins: [{ address, decimals, price? }] }]` (index = position). */
export function curve({ chainId, pools }) {
  return pools.flatMap((pool) => [
    allowCall({
      chainId, target: pool.address, label: "Curve exchange", fn: "exchange(int128 i,int128 j,uint256 dx,uint256 min_dy)",
      where: { $or: pool.coins.map((c, i) => ({ i: eq(i), dx: charge(c) })), j: oneOf(pool.coins.map((_, k) => k)) },
    }),
    ...erc20Approve({ chainId, tokens: pool.coins, spenders: [pool.address] }),
  ]);
}

// ------------------------------------------------------------------ Pendle (Router v4)

export const PENDLE_ROUTER = "0x888888888889758F76e7103c6CbF23ABbF58F946";
const APPROX = "(uint256 guessMin,uint256 guessMax,uint256 guessOffchain,uint256 maxIteration,uint256 eps) guessPtOut";
const SWAPDATA = "(uint8 swapType,address extRouter,bytes extCalldata,bool needScale) swapData";
const TOKEN_IN = `(address tokenIn,uint256 netTokenIn,address tokenMintSy,address pendleSwap,${SWAPDATA}) input`;
const TOKEN_OUT = `(address tokenOut,uint256 minTokenOut,address tokenRedeemSy,address pendleSwap,${SWAPDATA}) output`;
const ORDER = "(uint256 salt,uint256 expiry,uint256 nonce,uint8 orderType,address token,address YT,address maker,address receiver,uint256 makingAmount,uint256 lnImpliedRate,uint256 failSafeRate,bytes permit) order";
const FILL = `(${ORDER},bytes signature,uint256 makingAmount)`;
const LIMIT = `(address limitRouter,uint256 epsSkipMarket,${FILL}[] normalFills,${FILL}[] flashFills,bytes optData) limit`;
// No aggregator (pendleSwap = 0) and no limit order fills: the router itself does the swap, the
// output goes to `receiver`.
const noAggregator = { pendleSwap: eq(0) };
const noFills = { normalFills: maxLength(0), flashFills: maxLength(0) };

/** `markets`: Pendle market addresses; `tokens`: tokens in / out (charged when spent). */
export function pendle({ chainId, markets, tokens }) {
  const target = PENDLE_ROUTER;
  return [
    allowCall({ chainId, target, label: "Pendle buy PT", fn: `swapExactTokenForPt(address receiver,address market,uint256 minPtOut,${APPROX},${TOKEN_IN},${LIMIT})`, where: { receiver: self(), market: oneOf(markets), input: { ...spend("tokenIn", "netTokenIn", tokens), ...noAggregator }, limit: noFills } }),
    allowCall({ chainId, target, label: "Pendle sell PT", fn: `swapExactPtForToken(address receiver,address market,uint256 exactPtIn,${TOKEN_OUT},${LIMIT})`, where: { receiver: self(), market: oneOf(markets), output: { tokenOut: oneOf(addrs(tokens)), ...noAggregator }, limit: noFills } }),
    allowCall({ chainId, target, label: "Pendle add liquidity", fn: `addLiquiditySingleToken(address receiver,address market,uint256 minLpOut,${APPROX},${TOKEN_IN},${LIMIT})`, where: { receiver: self(), market: oneOf(markets), input: { ...spend("tokenIn", "netTokenIn", tokens), ...noAggregator }, limit: noFills } }),
    allowCall({ chainId, target, label: "Pendle remove liquidity", fn: `removeLiquiditySingleToken(address receiver,address market,uint256 netLpToRemove,${TOKEN_OUT},${LIMIT})`, where: { receiver: self(), market: oneOf(markets), output: { tokenOut: oneOf(addrs(tokens)), ...noAggregator }, limit: noFills } }),
    allowCall({ chainId, target, label: "Pendle redeem", fn: `redeemPyToToken(address receiver,address YT,uint256 netPyIn,${TOKEN_OUT})`, where: { receiver: self(), output: { tokenOut: oneOf(addrs(tokens)), ...noAggregator } } }),
    ...erc20Approve({ chainId, tokens, spenders: [target] }),
  ];
}

// ------------------------------------------------------------------ Velora (ParaSwap Augustus v6.2)

export const AUGUSTUS = "0x6a000f20005980200259b80c5102003040001068";
const GENERIC = "(address srcToken,address destToken,uint256 fromAmount,uint256 toAmount,uint256 quotedAmount,bytes32 metadata,address beneficiary) swapData";

/** Swaps whose output goes to the role's wallet (`beneficiary`). The executor runs Velora's route:
 *  what is sold is charged, so a bad route costs at most the budget. */
export function velora({ chainId, tokensIn, tokensOut }) {
  const target = AUGUSTUS;
  return [
    allowCall({ chainId, target, label: "Velora swapExactAmountIn", fn: `swapExactAmountIn(address executor,${GENERIC},uint256 partnerAndFee,bytes permit,bytes executorData)`, where: { swapData: { ...spend("srcToken", "fromAmount", tokensIn), destToken: oneOf(addrs(tokensOut)), beneficiary: self() }, permit: maxLength(0) } }),
    allowCall({ chainId, target, label: "Velora swapExactAmountOut", fn: `swapExactAmountOut(address executor,${GENERIC},uint256 partnerAndFee,bytes permit,bytes executorData)`, where: { swapData: { ...spend("srcToken", "fromAmount", tokensIn), destToken: oneOf(addrs(tokensOut)), beneficiary: self() }, permit: maxLength(0) } }),
    ...erc20Approve({ chainId, tokens: tokensIn, spenders: [target] }),
  ];
}

// ------------------------------------------------------------------ Bridges: Across, CCTP

export const ACROSS_SPOKE = {
  1: "0x5c7BCd6E7De5423a257D81B442095A1a6ced35C5", 8453: "0x09aea4b2242abC8bb4BB78D537A67a245A7bEC64", 42161: "0xe35e9842fceaCA96570B734083f4a58e8F7C5f2A",
  // testnets (testnet.across.to)
  84532: "0x82B564983aE7274c86695917BBf8C99ECb6F0F8F", 421614: "0x7E63A5f1a8F0B4d0934B2f2327DAED3F6bb2ee75",
};

/** Across deposits that arrive only in the vault's wallets: `destinations: [{ chainId, wallet }]`
 *  (the vault's wallet on each destination chain), no message (no call on arrival). */
export function across({ chainId, tokens, destinations }) {
  const target = ACROSS_SPOKE[chainId];
  const chainIds = destinations.map((d) => d.chainId);
  const walletsList = destinations.map((d) => d.wallet);
  return [
    allowCall({ chainId, target, label: "Across deposit (bytes32)", fn: "deposit(bytes32 depositor,bytes32 recipient,bytes32 inputToken,bytes32 outputToken,uint256 inputAmount,uint256 outputAmount,uint256 destinationChainId,bytes32 exclusiveRelayer,uint32 quoteTimestamp,uint32 fillDeadline,uint32 exclusivityParameter,bytes message)", where: { depositor: self(), recipient: wallets(walletsList.map(bytes32)), $or: tokens.map((t) => ({ inputToken: eq(bytes32(t.address)), inputAmount: charge(t) })), destinationChainId: oneOf(chainIds), message: maxLength(0) } }),
    allowCall({ chainId, target, label: "Across depositV3", fn: "depositV3(address depositor,address recipient,address inputToken,address outputToken,uint256 inputAmount,uint256 outputAmount,uint256 destinationChainId,address exclusiveRelayer,uint32 quoteTimestamp,uint32 fillDeadline,uint32 exclusivityParameter,bytes message)", where: { depositor: self(), recipient: wallets(walletsList), ...spend("inputToken", "inputAmount", tokens), destinationChainId: oneOf(chainIds), message: maxLength(0) } }),
    ...erc20Approve({ chainId, tokens, spenders: [target] }),
  ];
}

export const CCTP_V2 = "0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d";
/** CCTP domains: Ethereum 0, Arbitrum 3, Solana 5, Base 6. */
export const CCTP_DOMAIN = { 1: 0, 42161: 3, solana: 5, 8453: 6 };

/** USDC burned here, minted only to the vault's wallets: `destinations: [{ domain, wallet (bytes32
 *  or address) }]`; no hook. */
export function cctp({ chainId, usdc, destinations }) {
  return [
    allowCall({ chainId, target: CCTP_V2, label: "CCTP depositForBurn", fn: "depositForBurn(uint256 amount,uint32 destinationDomain,bytes32 mintRecipient,address burnToken,bytes32 destinationCaller,uint256 maxFee,uint32 minFinalityThreshold)", where: { amount: budget(6), destinationDomain: oneOf(destinations.map((d) => d.domain)), mintRecipient: wallets(destinations.map((d) => (String(d.wallet).length === 66 ? d.wallet : bytes32(d.wallet)))), burnToken: eq(usdc) } }),
    ...erc20Approve({ chainId, tokens: [{ address: usdc, symbol: "USDC" }], spenders: [CCTP_V2] }),
  ];
}

/** Bridges whose recipient is not in the calldata (Relay, Bungee manual routes, deposit-address
 *  intents) cannot be limited to the vault's wallets on chain: not offered. */
export const UNSAFE_BRIDGES = {
  relay: "Relay deposits name the recipient off chain (request id): the calldata cannot prove the funds return to the vault.",
  bungee: "Bungee routes encode the receiver per bridge implementation, outside a fixed ABI field; Bungee Auto orders are not covered yet.",
};

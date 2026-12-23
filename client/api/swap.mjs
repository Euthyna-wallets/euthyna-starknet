// Swaps in one request: "100 USDC -> ETH". The API prices it (Uniswap v3, the best pool) and gives
// the transactions it takes, in order; the caller sends each one under its role (client.mjs
// `member.swap` does it all). Nothing here signs or widens a right: every step is a normal request.
//   wrap     ETH -> WETH, when ETH is sold
//   approve  the router, once per token
//   swap     exactInputSingle, back to the same wallet
//   unwrap   WETH -> ETH, when ETH is bought: the guaranteed minimum (all steps are proved at once,
//            before the swap runs); what came above it stays as WETH and joins the next one
import { erc20Abi, formatUnits, maxUint256, parseAbi, parseEventLogs, parseUnits } from "viem";
import { UNISWAP } from "../protocols/evm.mjs";
import { ApiError, bad } from "./errors.mjs";

const FEES = [100, 500, 3000, 10000];
const QUOTER = parseAbi(["function quoteExactInputSingle((address tokenIn,address tokenOut,uint256 amountIn,uint24 fee,uint160 sqrtPriceLimitX96) params) view returns (uint256 amountOut,uint160 sqrtPriceX96After,uint32 ticksCrossed,uint256 gasEstimate)"]);
export const SWAP_FN = "exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params)";

/** USD per whole token from the chain's own pools (against USDC, or WETH then USDC), or null. */
export async function poolPrice(intents, { chainId, address, decimals }) {
  const chain = intents.chains[chainId];
  const uni = UNISWAP[chainId];
  const usdc = chain?.tokens.USDC;
  if (!uni || !usdc) return null;
  const c = intents.client(chain);
  const best = async (tokenIn, amountIn, tokenOut) => {
    const outs = await Promise.all(FEES.map((fee) => c.readContract({ address: uni.quoter, abi: QUOTER, functionName: "quoteExactInputSingle", args: [{ tokenIn, tokenOut, amountIn, fee, sqrtPriceLimitX96: 0n }] }).then((r) => BigInt(Array.isArray(r) ? r[0] : r)).catch(() => 0n)));
    return outs.reduce((a, b) => (b > a ? b : a), 0n);
  };
  const one = 10n ** BigInt(decimals);
  const usd = (raw) => (raw > 0n ? formatUnits(raw, usdc.decimals) : null);
  if (address.toLowerCase() === usdc.address.toLowerCase()) return "1";
  const direct = await best(address, one, usdc.address);
  if (direct > 0n || address.toLowerCase() === uni.weth.toLowerCase()) return usd(direct);
  const weth = await best(address, one, uni.weth);
  return weth > 0n ? usd(await best(uni.weth, weth, usdc.address)) : null;
}

export async function quoteSwap(intents, from, body = {}) {
  const chain = intents.chain(body.chain);
  const uni = UNISWAP[chain.id];
  if (!uni) throw bad(`swaps are not available on ${chain.name}`);
  const asset = (x, what) => {
    if (typeof x !== "string" || !x) throw bad(`${what}: a token symbol or address`);
    if (["eth", "native"].includes(x.toLowerCase())) return { symbol: "ETH", address: uni.weth, decimals: 18, native: true };
    const t = intents.token(chain, Object.keys(chain.tokens).find((s) => s.toLowerCase() === x.toLowerCase()) ?? x);
    return { symbol: t.symbol, address: t.address, decimals: t.decimals, native: false };
  };
  const sell = asset(body.sell, "sell");
  const buy = asset(body.buy, "buy");
  if (sell.symbol === buy.symbol) throw bad("sell and buy: two different tokens");
  if (!/^\d+(\.\d+)?$/.test(String(body.amount ?? ""))) throw bad('amount: what is sold, a decimal string, e.g. "100"');
  const amountIn = parseUnits(String(body.amount), sell.decimals);
  if (amountIn <= 0n) throw bad("amount must be positive");
  const slippage = Number(body.slippagePercent ?? 0.5);
  if (!(slippage >= 0 && slippage < 100)) throw bad("slippagePercent: 0 to 100");

  const c = intents.client(chain);
  const read = (address, abi, functionName, args) => c.readContract({ address, abi, functionName, args });
  // Gas is given: a step cannot be estimated before the ones it needs have run.
  const call = (to, fn, args, gas, value) => ({ type: "call", chain: chain.id, to, function: fn, args, gas: String(gas), ...(value ? { value } : {}) });
  const wrap = { kind: "wrap", label: `Wrap ${body.amount} ETH`, intent: call(uni.weth, "deposit()", [], 80_000, String(body.amount)) };
  const unwrap = (raw) => ({ kind: "unwrap", label: "Unwrap to ETH", intent: call(uni.weth, "withdraw(uint256 wad)", [raw.toString()], 80_000) });
  const same = sell.address.toLowerCase() === buy.address.toLowerCase(); // ETH <-> WETH: no pool
  const [balance, allowance, held, quotes] = await Promise.all([
    sell.native ? c.getBalance({ address: from }) : read(sell.address, erc20Abi, "balanceOf", [from]),
    same ? 0n : read(sell.address, erc20Abi, "allowance", [from, uni.router]),
    !same && buy.native ? read(uni.weth, erc20Abi, "balanceOf", [from]).catch(() => 0n) : 0n,
    same ? [] : Promise.all(FEES.map((fee) => read(uni.quoter, QUOTER, "quoteExactInputSingle", [{ tokenIn: sell.address, tokenOut: buy.address, amountIn, fee, sqrtPriceLimitX96: 0n }]).then((r) => ({ fee, out: BigInt(Array.isArray(r) ? r[0] : r), gas: BigInt((Array.isArray(r) && r[3]) || 150_000) })).catch(() => null))),
  ]);
  const best = same ? { fee: 0, out: amountIn } : quotes.filter((q) => q && q.out > 0n).sort((a, b) => (b.out > a.out ? 1 : -1))[0];
  if (!best) throw new ApiError(422, "no_pool", `no Uniswap v3 pool gives a price for ${sell.symbol} -> ${buy.symbol} on ${chain.name}`);
  const minimum = same ? amountIn : (best.out * BigInt(Math.round((100 - slippage) * 10_000))) / 1_000_000n;

  // WETH left by earlier swaps (under 2% of this one): unwrapped along.
  const dust = BigInt(held) > 0n && BigInt(held) * 50n <= best.out ? BigInt(held) : 0n;
  const steps = [];
  if (sell.native) steps.push(wrap);
  if (!same) {
    if (BigInt(allowance) < amountIn) steps.push({ kind: "approve", label: `Let Uniswap take ${sell.native ? "WETH" : sell.symbol} (once)`, intent: call(sell.address, "approve(address spender,uint256 amount)", [uni.router, maxUint256.toString()], 90_000) });
    steps.push({
      kind: "swap", label: `Swap ${body.amount} ${sell.symbol} for ${buy.symbol}`,
      intent: call(uni.router, SWAP_FN, [{ tokenIn: sell.address, tokenOut: buy.address, fee: best.fee, recipient: from, amountIn: amountIn.toString(), amountOutMinimum: minimum.toString(), sqrtPriceLimitX96: "0" }], (best.gas * 13n) / 10n + 120_000n),
    });
  }
  if (buy.native) steps.push(unwrap(minimum + dust));
  return {
    chain: chain.id, chainName: chain.name, wallet: from, venue: same ? null : "Uniswap v3", poolFeePercent: best.fee / 10_000, slippagePercent: slippage,
    sell: { ...sell, amount: formatUnits(amountIn, sell.decimals), balance: formatUnits(BigInt(balance), sell.decimals) },
    buy: { ...buy, amount: formatUnits(best.out, buy.decimals), minimum: formatUnits(minimum, buy.decimals) },
    enough: BigInt(balance) >= amountIn, steps,
  };
}

/** What a broadcast transaction did to `wallet`: mined or not, and the tokens in and out. */
export async function receiptOf(intents, { chainId, hash, wallet }) {
  if (!hash) return { status: "not_broadcast", transfers: [] };
  const chain = intents.chain(chainId);
  const rc = await intents.client(chain).getTransactionReceipt({ hash }).catch(() => null);
  if (!rc) return { status: "pending", transactionHash: hash, transfers: [] };
  const me = wallet.toLowerCase();
  const known = Object.fromEntries(Object.values(chain.tokens).map((t) => [t.address.toLowerCase(), t]));
  const transfers = parseEventLogs({ abi: erc20Abi, eventName: "Transfer", logs: rc.logs ?? [] })
    .filter((l) => [l.args.from, l.args.to].some((a) => a.toLowerCase() === me))
    .map((l) => {
      const t = known[l.address.toLowerCase()];
      return { direction: l.args.to.toLowerCase() === me ? "in" : "out", token: l.address, symbol: t?.symbol ?? null, amount: t ? formatUnits(l.args.value, t.decimals) : null, amountRaw: l.args.value.toString() };
    });
  return { status: rc.status === "success" ? "success" : "reverted", transactionHash: hash, blockNumber: Number(rc.blockNumber), transfers };
}

// Roles from JSON: a protocol's functions kept or dropped, conditions added on top of the preset's.
import { test } from "node:test";
import assert from "node:assert/strict";
import { encodeFunctionData, parseAbiItem } from "viem";
import { checkCall } from "../permissions/evaluate.mjs";
import { compilePermission, makeContext, protocolFunctions } from "../api/roles.mjs";
import { TOKENS } from "../protocols/tokens.mjs";

const SELF = "0x00000000000000000000000000000000000000A1";
const ctx = makeContext({ self: SELF, prices: { WETH: "3000" } });
const CTX = { self: SELF, prices: [3000n * 10n ** 18n], coin: 3000n * 10n ** 18n };
const USDC = TOKENS[8453].USDC.address;
const WETH = TOKENS[8453].WETH.address;
const ROUTER = "0x2626664c2603336E57B271c5C0b26F421741e481";
const fn = parseAbiItem("function exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params)");
const swap = (amountIn, fee = 500) => ({ chainId: 8453, to: ROUTER, value: 0n, data: encodeFunctionData({ abi: [fn], args: [{ tokenIn: USDC, tokenOut: WETH, fee, recipient: SELF, amountIn, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }] }) });

test("a protocol's functions: kept, dropped, with conditions added", () => {
  const base = { protocol: "uniswap", chain: 8453, params: { tokensIn: ["USDC"], tokensOut: ["WETH"] } };
  const all = compilePermission(base, ctx, 0);
  assert.equal(all.length, 3); // two swaps, one approval
  const only = compilePermission({ ...base, functions: ["exactInputSingle"] }, ctx, 0);
  assert.deepEqual(only.map((l) => l.label), ["Uniswap exactInputSingle", "approve USDC"]);
  assert.throws(() => compilePermission({ ...base, functions: [] }, ctx, 0), /at least one/);
  const capped = compilePermission({ ...base, functions: ["exactInputSingle"], conditions: { exactInputSingle: { params: { amountIn: { lte: "5000", token: "USDC" }, fee: { oneOf: ["500"] } } } } }, ctx, 0)[0];
  assert.equal(checkCall(capped, swap(4_000_000_000n), CTX).ok, true);
  assert.equal(checkCall(capped, swap(4_000_000_000n), CTX).charged, 4_000_000_000n); // still charged
  assert.equal(checkCall(capped, swap(6_000_000_000n), CTX).ok, false);
  assert.equal(checkCall(capped, swap(4_000_000_000n, 3000), CTX).ok, false);
});

test("what the editor shows of a preset", () => {
  const d = protocolFunctions({ protocol: "aave", chain: 8453, params: { tokens: ["USDC"] }, functions: ["supply"] });
  assert.deepEqual(d.functions.map((f) => [f.name, f.enabled]), [["supply", true], ["withdraw", false], ["repay", false]]);
  assert.ok(d.functions[0].enforced.includes("onBehalfOf = this account"));
  assert.ok(d.functions[0].enforced.includes("amount counts against the budget"));
  assert.equal(d.approvals.length, 1);
});

test("other functions of a protocol's contract, with the owners' own conditions", () => {
  const leaves = compilePermission({ protocol: "uniswap", chain: 8453, params: { tokensIn: ["USDC"], tokensOut: ["WETH"] }, functions: ["exactInputSingle"], extraFunctions: [{ to: ROUTER, function: "multicall(uint256 deadline,bytes[] data)", where: { deadline: { lte: "9999999999" } } }] }, ctx, 0);
  assert.equal(leaves.length, 3);
  assert.equal(leaves[2].label, "uniswap multicall");
  assert.equal(protocolFunctions({ protocol: "uniswap", chain: 8453, params: { tokensIn: ["USDC"], tokensOut: ["WETH"] } }).contracts[0], ROUTER);
});

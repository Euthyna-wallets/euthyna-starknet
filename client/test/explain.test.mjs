import assert from "node:assert/strict";
import test from "node:test";
import { encodeFunctionData, maxUint256, parseAbi, toFunctionSelector } from "viem";
import { chainsFrom } from "../api/chains.mjs";
import { allowedBy, explainTransaction, whyAsked } from "../api/explain.mjs";
import { UNISWAP } from "../protocols/evm.mjs";

const chain = chainsFrom({ EVM_RPC_84532: "http://x" })[84532];
const ME = "0x1111111111111111111111111111111111111111";
const ALEX = "0x2222222222222222222222222222222222222222";
const SHOP = "0x3333333333333333333333333333333333333333";
const SAFE = "0x4444444444444444444444444444444444444444"; // a contract
const USDC = chain.tokens.USDC.address;
const abi = parseAbi(["function transfer(address to,uint256 amount)", "function approve(address spender,uint256 amount)", "function claim(uint256 id)"]);
const call = (functionName, args) => encodeFunctionData({ abi, functionName, args });
const explain = (tx, more = {}) => explainTransaction({
  tx, chain, from: ME, who: (a) => ({ [ALEX]: { name: "Alex", kind: "owner" }, [SHOP]: { name: "Inkwell", kind: "payee" } })[a.toLowerCase()] ?? null,
  isContract: async (a) => a.toLowerCase() === SAFE, ...more,
});

test("transfers: who gets what, wallet or contract", async () => {
  const eth = await explain({ to: ALEX, value: 10n ** 12n, data: "0x" });
  assert.deepEqual([eth.type, eth.headline, eth.about], ["transfer", "Sends 0.000001 ETH to Alex, an owner of this account", "A plain transfer: no contract is called."]);
  const box = await explain({ to: SAFE, value: 10n ** 18n, data: "0x" });
  assert.match(box.about, /the recipient is a contract/);
  assert.equal(box.warnings.length, 1);
  const usdc = await explain({ to: USDC, value: 0n, data: call("transfer", [SHOP, 250_000_000n]) });
  assert.deepEqual([usdc.type, usdc.headline], ["token_transfer", "Sends 250 USDC to Inkwell (payee)"]);
  assert.deepEqual(usdc.warnings, []);
  assert.match((await explain({ to: SAFE, value: 0n, data: call("transfer", [SHOP, 5n]) })).warnings.join(" "), /not one Euthyna knows/);
});

test("approvals say what can be taken, and warn about a wallet", async () => {
  const uni = await explain({ to: USDC, value: 0n, data: call("approve", [UNISWAP[84532].router, maxUint256]) });
  assert.equal(uni.headline, "Lets Uniswap take any amount of USDC from this account");
  assert.deepEqual(uni.warnings, []);
  const thief = await explain({ to: USDC, value: 0n, data: call("approve", ["0x5555555555555555555555555555555555555555", 100_000_000n]) });
  assert.match(thief.headline, /take up to 100 USDC/);
  assert.match(thief.warnings[0], /plain wallet/);
});

test("a function's name comes from verified code; a claimed one is said to be only claimed", async () => {
  const data = call("claim", [7n]);
  const verified = await explain({ to: SAFE, value: 0n, data }, { abiOf: async () => ({ verified: true, name: "Rewards", abi }) });
  assert.deepEqual([verified.type, verified.headline, verified.function.source], ["call", "Calls claim on Rewards", "verified"]);
  assert.deepEqual(verified.function.arguments, [{ name: "id", type: "uint256", value: "7" }]);
  const claimed = await explain({ to: SAFE, value: 5n * 10n ** 17n, data }, { claimed: "claim(uint256 id)" });
  assert.equal(claimed.headline, "Calls claim on the contract 0x4444…4444 and sends it 0.5 ETH");
  assert.match(claimed.warnings[0], /only what the asker says/);
  const unknown = await explain({ to: SAFE, value: 0n, data });
  assert.equal(unknown.type, "unknown_call");
  assert.match(unknown.warnings[0], /Do not approve/);
  // A harmless name whose four bytes are those of approve: known functions win over the claim.
  assert.equal(toFunctionSelector("approve(address,uint256)"), "0x095ea7b3");
  assert.equal((await explain({ to: SAFE, value: 0n, data: call("approve", [ALEX, 1n]) }, { claimed: "claim(uint256 id)" })).type, "approval");
});

test("why the owners are asked, and what the role may do alone", async () => {
  const eth = await explain({ to: ALEX, value: 1n, data: "0x" });
  assert.deepEqual(whyAsked([{ ok: true, label: "Role valid" }, { ok: false, label: "Function allowed", detail: "0x… 0x" }], eth, "Trader"), ["The role “Trader” has no right to send ETH."]);
  assert.deepEqual(whyAsked([{ ok: false, label: "Within the budget", detail: "$90 + $25 ≤ $100" }], eth, "Trader"), ["Over its budget: it would spend $25, and $90 of its $100 is already used."]);
  const spec = { permissions: [{ protocol: "uniswap", chain: 84532, params: { tokensIn: ["USDC", "ETH"], tokensOut: ["ETH", "USDC"] } }, { type: "transfer", chain: 84532, tokens: ["USDC"], recipients: ["pay_1"] }] };
  assert.deepEqual(allowedBy(spec, { chains: { 84532: chain }, payeeName: () => "Inkwell" }), ["Swap USDC and ETH on Uniswap v3 (Base Sepolia)", "Send USDC to Inkwell (Base Sepolia)"]);
});

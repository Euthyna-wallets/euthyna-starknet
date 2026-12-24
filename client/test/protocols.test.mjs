// Protocol presets (client/protocols): real calls pass, calls that would move funds out of the vault
// fail, what is spent is charged. Calls are encoded by viem from the protocols' ABIs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { encodeAbiParameters, encodeFunctionData, keccak256, parseAbiItem, toHex, zeroAddress } from "viem";
import * as P from "../protocols/index.mjs";
import { checkCall, checkSolana, checkTyped } from "../permissions/evaluate.mjs";
import * as g from "../gate.mjs";
import { bytesToHex } from "../bytes.mjs";

const ME = "0x1111111111111111111111111111111111111111";
const THIEF = "0x6666666666666666666666666666666666666666";
const BASE = 8453;
const book = new P.PriceBook();
const T = P.tokenList(BASE, ["USDC", "WETH"], { WETH: "3000" }, book);
const prices = book.rules.map((r) => r.reference);
const CTX = { self: ME, prices, coin: P.usd18("3000") };
const [USDC, WETH] = T;
const call = (permissionList, label, fn, args, value = 0n) => {
  const p = permissionList.find((x) => x.label === label);
  assert.ok(p, `no permission ${label}`);
  const data = encodeFunctionData({ abi: [parseAbiItem(`function ${fn}`)], args });
  return checkCall(p, { chainId: p.chainId, to: p.target, value, data }, CTX);
};

test("every preset builds leaves and a tree", () => {
  const all = [
    ...P.evm.uniswap({ chainId: BASE, tokensIn: T, tokensOut: T }),
    ...P.evm.aave({ chainId: BASE, tokens: T, borrow: true }),
    ...P.evm.velora({ chainId: BASE, tokensIn: T, tokensOut: T }),
    ...P.evm.pendle({ chainId: BASE, markets: ["0x2222222222222222222222222222222222222222"], tokens: T }),
    ...P.evm.across({ chainId: BASE, tokens: [USDC], destinations: [{ chainId: 1, wallet: ME }] }),
    ...P.evm.cctp({ chainId: BASE, usdc: USDC.address, destinations: [{ domain: 0, wallet: ME }] }),
    ...P.offchain.cow({ chainId: BASE, tokensIn: T, tokensOut: T }),
    ...P.offchain.hyperliquid({ agents: [ME], selfAddress: ME }),
    ...P.evm.lido({ maxEth: 10n ** 19n }),
    ...P.evm.ethena(),
    ...P.evm.compound({ chainId: BASE, tokens: [USDC] }),
    ...P.evm.morpho({ chainId: BASE, tokens: [USDC], markets: [{ loanToken: USDC.address, collateralToken: WETH.address, oracle: THIEF, irm: THIEF, lltv: 86n * 10n ** 16n }] }),
    ...P.evm.erc4626({ chainId: BASE, vaults: [{ address: THIEF, asset: USDC }] }),
    ...P.evm.curve({ chainId: 1, pools: [{ address: THIEF, coins: P.tokenList(1, ["USDC", "USDT"]) }] }),
    ...P.solana.jupiter({ self: "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM", tokensIn: [{ mint: P.solana.MINTS.USDC, decimals: 6 }], tokensOut: [{ mint: P.solana.MINTS.SOL, decimals: 9 }] }),
  ];
  for (const p of all) assert.ok(p.conditions.length <= 64, p.label);
  const tree = g.permissionTree(all);
  assert.ok(tree.root > 0n);
  assert.equal(P.CATALOG.length, 16);
});

const SWAP_SINGLE = "exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params)";
test("Uniswap: swap to the wallet, charged by token; to someone else, refused", () => {
  const ps = P.evm.uniswap({ chainId: BASE, tokensIn: T, tokensOut: T });
  const usdcIn = call(ps, "Uniswap exactInputSingle", SWAP_SINGLE, [{ tokenIn: USDC.address, tokenOut: WETH.address, fee: 500, recipient: ME, amountIn: 7_000_000n, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }]);
  assert.deepEqual([usdcIn.ok, usdcIn.charged], [true, 7_000_000n]);
  const wethIn = call(ps, "Uniswap exactInputSingle", SWAP_SINGLE, [{ tokenIn: WETH.address, tokenOut: USDC.address, fee: 500, recipient: ME, amountIn: 10n ** 16n, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }]);
  assert.deepEqual([wethIn.ok, wethIn.charged], [true, 30_000_000n]); // 0.01 WETH at 3000 USD
  assert.equal(call(ps, "Uniswap exactInputSingle", SWAP_SINGLE, [{ tokenIn: USDC.address, tokenOut: WETH.address, fee: 500, recipient: THIEF, amountIn: 1n, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }]).ok, false);
  assert.equal(call(ps, "Uniswap exactInputSingle", SWAP_SINGLE, [{ tokenIn: THIEF, tokenOut: WETH.address, fee: 500, recipient: ME, amountIn: 1n, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }]).ok, false);
  assert.equal(call(ps, "approve USDC", "approve(address spender,uint256 amount)", [P.evm.UNISWAP_ROUTER[BASE], 10n ** 30n]).ok, true);
  assert.equal(call(ps, "approve USDC", "approve(address spender,uint256 amount)", [THIEF, 1n]).ok, false);
});

test("Aave: supply / withdraw only for the wallet", () => {
  const ps = P.evm.aave({ chainId: BASE, tokens: T });
  assert.deepEqual(Object.values(call(ps, "Aave supply", "supply(address asset,uint256 amount,address onBehalfOf,uint16 referralCode)", [USDC.address, 5_000_000n, ME, 0])).slice(0, 2), [true, 5_000_000n]);
  assert.equal(call(ps, "Aave supply", "supply(address asset,uint256 amount,address onBehalfOf,uint16 referralCode)", [USDC.address, 5_000_000n, THIEF, 0]).ok, false);
  assert.equal(call(ps, "Aave withdraw", "withdraw(address asset,uint256 amount,address to)", [USDC.address, 5n, ME]).ok, true);
  assert.equal(call(ps, "Aave withdraw", "withdraw(address asset,uint256 amount,address to)", [USDC.address, 5n, THIEF]).ok, false);
});

const GENERIC = "(address srcToken,address destToken,uint256 fromAmount,uint256 toAmount,uint256 quotedAmount,bytes32 metadata,address beneficiary) swapData";
test("Velora: beneficiary is the wallet, no permit, sold amount charged", () => {
  const ps = P.evm.velora({ chainId: BASE, tokensIn: T, tokensOut: T });
  const fn = `swapExactAmountIn(address executor,${GENERIC},uint256 partnerAndFee,bytes permit,bytes executorData)`;
  const sd = (beneficiary) => ({ srcToken: USDC.address, destToken: WETH.address, fromAmount: 9_000_000n, toAmount: 1n, quotedAmount: 1n, metadata: `0x${"00".repeat(32)}`, beneficiary });
  const ok = call(ps, "Velora swapExactAmountIn", fn, [THIEF, sd(ME), 0n, "0x", "0xdeadbeef"]);
  assert.deepEqual([ok.ok, ok.charged], [true, 9_000_000n]);
  assert.equal(call(ps, "Velora swapExactAmountIn", fn, [THIEF, sd(THIEF), 0n, "0x", "0x"]).ok, false);
  assert.equal(call(ps, "Velora swapExactAmountIn", fn, [THIEF, sd(ME), 0n, "0x1234", "0x"]).ok, false);
});

test("Pendle: receiver is the wallet, no aggregator, no limit-order fills (dynamic structs)", () => {
  const MARKET = "0x2222222222222222222222222222222222222222";
  const ps = P.evm.pendle({ chainId: BASE, markets: [MARKET], tokens: T });
  const p = ps.find((x) => x.label === "Pendle buy PT");
  const abi = [{
    type: "function", name: "swapExactTokenForPt", stateMutability: "payable", outputs: [],
    inputs: [
      { name: "receiver", type: "address" }, { name: "market", type: "address" }, { name: "minPtOut", type: "uint256" },
      { name: "guessPtOut", type: "tuple", components: ["guessMin", "guessMax", "guessOffchain", "maxIteration", "eps"].map((n) => ({ name: n, type: "uint256" })) },
      { name: "input", type: "tuple", components: [{ name: "tokenIn", type: "address" }, { name: "netTokenIn", type: "uint256" }, { name: "tokenMintSy", type: "address" }, { name: "pendleSwap", type: "address" }, { name: "swapData", type: "tuple", components: [{ name: "swapType", type: "uint8" }, { name: "extRouter", type: "address" }, { name: "extCalldata", type: "bytes" }, { name: "needScale", type: "bool" }] }] },
      { name: "limit", type: "tuple", components: [{ name: "limitRouter", type: "address" }, { name: "epsSkipMarket", type: "uint256" }, { name: "normalFills", type: "tuple[]", components: [{ name: "order", type: "tuple", components: [{ name: "salt", type: "uint256" }, { name: "permit", type: "bytes" }] }, { name: "signature", type: "bytes" }, { name: "makingAmount", type: "uint256" }] }, { name: "flashFills", type: "tuple[]", components: [{ name: "order", type: "tuple", components: [{ name: "salt", type: "uint256" }, { name: "permit", type: "bytes" }] }, { name: "signature", type: "bytes" }, { name: "makingAmount", type: "uint256" }] }, { name: "optData", type: "bytes" }] },
    ],
  }];
  const args = (receiver, pendleSwap, fills = []) => [receiver, MARKET, 1n, { guessMin: 0n, guessMax: 2n ** 255n, guessOffchain: 0n, maxIteration: 256n, eps: 10n ** 14n }, { tokenIn: USDC.address, netTokenIn: 4_000_000n, tokenMintSy: USDC.address, pendleSwap, swapData: { swapType: 0, extRouter: zeroAddress, extCalldata: "0x", needScale: false } }, { limitRouter: zeroAddress, epsSkipMarket: 0n, normalFills: fills, flashFills: [], optData: "0x" }];
  // The selector of the simplified Order (test ABI) differs: compare against the preset's own.
  const check = (a) => {
    const data = encodeFunctionData({ abi, functionName: "swapExactTokenForPt", args: a });
    return checkCall({ ...p, selector: Number(BigInt(data.slice(0, 10))) }, { chainId: BASE, to: p.target, value: 0n, data }, CTX);
  };
  const ok = check(args(ME, zeroAddress));
  assert.deepEqual([ok.ok, ok.charged], [true, 4_000_000n]);
  assert.equal(check(args(THIEF, zeroAddress)).ok, false);
  assert.equal(check(args(ME, THIEF)).ok, false);
  assert.equal(check(args(ME, zeroAddress, [{ order: { salt: 1n, permit: "0x" }, signature: "0x", makingAmount: 1n }])).ok, false);
});

test("Across and CCTP: only to the vault's wallets on the destination chain", () => {
  const ps = P.evm.across({ chainId: BASE, tokens: [USDC], destinations: [{ chainId: 42161, wallet: ME }] });
  const fn = "depositV3(address depositor,address recipient,address inputToken,address outputToken,uint256 inputAmount,uint256 outputAmount,uint256 destinationChainId,address exclusiveRelayer,uint32 quoteTimestamp,uint32 fillDeadline,uint32 exclusivityParameter,bytes message)";
  const a = (recipient, chain = 42161n, message = "0x") => [ME, recipient, USDC.address, P.TOKENS[42161].USDC.address, 8_000_000n, 7_990_000n, chain, zeroAddress, 1, 2, 0, message];
  assert.deepEqual(Object.values(call(ps, "Across depositV3", fn, a(ME))).slice(0, 2), [true, 8_000_000n]);
  assert.equal(call(ps, "Across depositV3", fn, a(THIEF)).ok, false);
  assert.equal(call(ps, "Across depositV3", fn, a(ME, 10n)).ok, false);
  assert.equal(call(ps, "Across depositV3", fn, a(ME, 42161n, "0x1234")).ok, false);
  const fnb = "deposit(bytes32 depositor,bytes32 recipient,bytes32 inputToken,bytes32 outputToken,uint256 inputAmount,uint256 outputAmount,uint256 destinationChainId,bytes32 exclusiveRelayer,uint32 quoteTimestamp,uint32 fillDeadline,uint32 exclusivityParameter,bytes message)";
  const b = (recipient) => [P.bytes32(ME), P.bytes32(recipient), P.bytes32(USDC.address), P.bytes32(P.TOKENS[42161].USDC.address), 8_000_000n, 7_990_000n, 42161n, P.bytes32(zeroAddress), 1, 2, 0, "0x"];
  assert.equal(call(ps, "Across deposit (bytes32)", fnb, b(ME)).ok, true);
  assert.equal(call(ps, "Across deposit (bytes32)", fnb, b(THIEF)).ok, false);
  const cc = P.evm.cctp({ chainId: BASE, usdc: USDC.address, destinations: [{ domain: 0, wallet: ME }] });
  const fnc = "depositForBurn(uint256 amount,uint32 destinationDomain,bytes32 mintRecipient,address burnToken,bytes32 destinationCaller,uint256 maxFee,uint32 minFinalityThreshold)";
  assert.deepEqual(Object.values(call(cc, "CCTP depositForBurn", fnc, [3_000_000n, 0, P.bytes32(ME), USDC.address, P.bytes32(zeroAddress), 0n, 2000])).slice(0, 2), [true, 3_000_000n]);
  assert.equal(call(cc, "CCTP depositForBurn", fnc, [3_000_000n, 0, P.bytes32(THIEF), USDC.address, P.bytes32(zeroAddress), 0n, 2000]).ok, false);
  assert.equal(call(cc, "CCTP depositForBurn", fnc, [3_000_000n, 5, P.bytes32(ME), USDC.address, P.bytes32(zeroAddress), 0n, 2000]).ok, false);
});

test("Lido: staking charges the ETH sent", () => {
  const ps = P.evm.lido({ maxEth: 10n ** 19n });
  const r = call(ps, "Lido stake", "submit(address _referral)", [zeroAddress], 2n * 10n ** 18n);
  assert.deepEqual([r.ok, r.charged], [true, 6_000_000_000n]);
  assert.equal(call(ps, "Lido stake", "submit(address _referral)", [zeroAddress], 11n * 10n ** 18n).ok, false);
});

const encodeOrder = (o) => encodeAbiParameters(
  ["bytes32", "address", "address", "address", "uint256", "uint256", "uint32", "bytes32", "uint256", "bytes32", "bool", "bytes32", "bytes32"].map((type) => ({ type })),
  [keccak256(toHex("Order(address sellToken,address buyToken,address receiver,uint256 sellAmount,uint256 buyAmount,uint32 validTo,bytes32 appData,uint256 feeAmount,string kind,bool partiallyFillable,string sellTokenBalance,string buyTokenBalance)")), o.sellToken, o.buyToken, o.receiver, o.sellAmount, 1n, 2000000000, `0x${"00".repeat(32)}`, 0n, keccak256(toHex(o.kind ?? "sell")), false, keccak256(toHex("erc20")), keccak256(toHex("erc20"))],
);
test("CoW: sell orders paid to the wallet (receiver 0 or itself), sold amount charged", () => {
  const [order] = P.offchain.cow({ chainId: BASE, tokensIn: T, tokensOut: T });
  const ds = P.offchain.cowDomainSeparator(BASE);
  const r = checkTyped(order, { domainSeparator: ds, encoded: encodeOrder({ sellToken: USDC.address, buyToken: WETH.address, receiver: zeroAddress, sellAmount: 2_000_000n }) }, CTX);
  assert.deepEqual([r.ok, r.charged], [true, 2_000_000n]);
  assert.equal(checkTyped(order, { domainSeparator: ds, encoded: encodeOrder({ sellToken: USDC.address, buyToken: WETH.address, receiver: ME, sellAmount: 1n }) }, CTX).ok, true);
  assert.equal(checkTyped(order, { domainSeparator: ds, encoded: encodeOrder({ sellToken: USDC.address, buyToken: WETH.address, receiver: THIEF, sellAmount: 1n }) }, CTX).ok, false);
  assert.equal(checkTyped(order, { domainSeparator: ds, encoded: encodeOrder({ sellToken: USDC.address, buyToken: WETH.address, receiver: ME, sellAmount: 1n, kind: "buy" }) }, CTX).ok, false);
  // The type hash is CoW's (GPv2Order.TYPE_HASH).
  assert.equal(order.typeHash, 0xd5a25ba2e97094ad7d83dc28a6572da797d6b3e7fc6663bd93efb789fc17e489n);
});

test("Hyperliquid: withdrawals only to the wallet; agents listed", () => {
  const ps = P.offchain.hyperliquid({ agents: [ME], selfAddress: ME });
  const w = ps.find((p) => p.label === "Hyperliquid withdraw to the wallet");
  const enc = (dest) => encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint64" }], [toHex(w.typeHash, { size: 32 }), keccak256(toHex("Mainnet")), keccak256(toHex(dest)), keccak256(toHex("100")), 1n]);
  assert.equal(checkTyped(w, { domainSeparator: w.domainSeparator, encoded: enc(ME.toLowerCase()) }, CTX).ok, true);
  assert.equal(checkTyped(w, { domainSeparator: w.domainSeparator, encoded: enc(THIEF) }, CTX).ok, false);
});

test("Jupiter: output to the wallet's own token account, input charged by mint (where the program reads it)", async () => {
  const me = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
  const [route] = P.solana.jupiter({ self: me, tokensIn: [{ mint: P.solana.MINTS.USDC, decimals: 6 }], tokensOut: [{ mint: P.solana.MINTS.SOL, decimals: 9 }] });
  const w = (b) => BigInt(`0x${bytesToHex(b)}`);
  const { base58Decode } = await import("../mpc.mjs");
  const k = (b58) => w(base58Decode(b58));
  const inAta = w(P.solana.ata(me, P.solana.MINTS.USDC));
  const outAta = w(P.solana.ata(me, P.solana.MINTS.SOL));
  const tail = (amount) => { const b = new Uint8Array(19); new DataView(b.buffer).setBigUint64(0, amount, true); return bytesToHex(b); };
  // One step on Raydium CLMM (tag 26), percent 100, from token 0 to token 1.
  const data = (amount) => `${P.solana.anchorDiscriminator("route")}010000001a640001${tail(amount)}`;
  const accounts = (auth, dest) => [k(P.solana.PROGRAMS.token), auth, inAta, dest, k(P.solana.PROGRAMS.jupiter), k(P.solana.MINTS.SOL), k(P.solana.PROGRAMS.jupiter), 1n, k(P.solana.PROGRAMS.jupiter)];
  const ok = checkSolana(route, { program: k(P.solana.PROGRAMS.jupiter), accounts: accounts(k(me), outAta), data: data(5_000_000n) });
  assert.deepEqual([ok.ok, ok.charged], [true, 5_000_000n]);
  assert.equal(checkSolana(route, { program: k(P.solana.PROGRAMS.jupiter), accounts: accounts(k(me), 123n), data: data(1n) }).ok, false);
  assert.equal(checkSolana(route, { program: k(P.solana.PROGRAMS.jupiter), accounts: accounts(456n, outAta), data: data(1n) }).ok, false);
});

test("builder refuses what it cannot enforce", async () => {
  const b = await import("../permissions/builder.mjs");
  assert.throws(() => b.allowCall({ chainId: 1, target: ME, fn: "transfer(address to,uint256 amount)", where: { too: b.self() } }), /unknown parameter too/);
  assert.throws(() => b.allowCall({ chainId: 1, target: ME, fn: "f(int256 x)", where: { x: b.gt(1) } }), /unsigned/);
  assert.throws(() => b.allowCall({ chainId: 1, target: ME, fn: "f((address a,bytes b)[] xs)", where: { xs: b.every(b.self()) } }), /maxLength/);
  assert.throws(() => P.tokenList(1, ["WETH"]), /price/);
  assert.throws(() => b.allowCall({ chainId: 1, target: ME, fn: "f(address to)", where: { to: b.eq((1n << 160n) + 5n) } }), /not an address/);
  assert.throws(() => b.allowCall({ chainId: 1, target: ME, fn: "f(bytes4 x)", where: { x: b.none(b.eq("0x12345678")) } }), /none/);
});

test("\"none of\" cannot be met by another way of writing the value", async () => {
  const b = await import("../permissions/builder.mjs");
  const fn = "f(address to,uint8 kind,uint256 n)";
  const data = (to, kind) => `${encodeFunctionData({ abi: [parseAbiItem(`function ${fn}`)], args: [ME, 0, 0n] }).slice(0, 10)}${[to, kind, 7n].map((x) => BigInt(x).toString(16).padStart(64, "0")).join("")}`;
  const p = b.allowCall({ chainId: 1, target: ME, fn, where: { to: b.none(b.eq(THIEF)), kind: b.none(b.eq(5)), n: b.none(b.eq(8)) } });
  const ok = (to, kind) => checkCall(p, { chainId: 1, to: ME, value: 0n, data: data(to, kind) }, CTX).ok;
  assert.equal(ok(ME, 4n), true);
  assert.equal(ok(THIEF, 4n), false);
  assert.equal(ok(ME, 5n), false);
  // Old contracts drop the unused bits: the same address, the same small number.
  assert.equal(ok(BigInt(THIEF) + (1n << 160n), 4n), false);
  assert.equal(ok(ME, 5n + 256n), false);
});

test("the native value is charged as it leaves, not when it stays", async () => {
  const b = await import("../permissions/builder.mjs");
  const half = 5n * 10n ** 17n;
  const run = (p, value, data) => checkCall(p, { chainId: 1, to: ME, value, data }, CTX);
  assert.equal(run(b.allowTransfer({ chainId: 1, target: ME }), half, "0x").charged, 1_500_000_000n);
  assert.equal(run(b.allowTransfer({ chainId: 1, target: ME }), half, "0x12345678").ok, false);
  assert.equal(run(b.allowAnyCall({ chainId: 1, target: ME, maxValue: half }), half, "0x12").charged, 1_500_000_000n);
  const wrap = P.evm.uniswap({ chainId: BASE, tokensIn: T, tokensOut: T, wrap: true }).find((x) => x.label === "Wrap ETH");
  assert.deepEqual(Object.values(checkCall(wrap, { chainId: BASE, to: wrap.target, value: half, data: "0xd0e30db0" }, CTX)), [true, 0n]);
  // Without a price nothing is free.
  assert.equal(checkCall(b.allowTransfer({ chainId: 1, target: ME }), { chainId: 1, to: ME, value: 1n, data: "0x" }, { self: ME, prices: [] }).reason, "NO_PRICE");
  // A token worth almost nothing still has a price: 2.5 million at 0.00000385 USD.
  const few = b.allowCall({ chainId: 1, target: ME, fn: "transfer(address to,uint256 amount)", where: { amount: b.priced({ price: 1, decimals: 18 }) } });
  const data = encodeFunctionData({ abi: [parseAbiItem("function transfer(address to,uint256 amount)")], args: [ME, 2_500_000n * 10n ** 18n] });
  assert.equal(checkCall(few, { chainId: 1, to: ME, value: 0n, data }, { ...CTX, prices: [1n, P.usd18("0.00000385")] }).charged, 9_625_000n);
});

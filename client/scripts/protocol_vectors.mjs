// Generates cairo/tests/test_protocol_vectors.cairo: the protocol presets evaluated by Cairo give
// the same answer (and charge) as client/permissions/evaluate.mjs.
import fs from "node:fs";
import { encodeAbiParameters, encodeFunctionData, keccak256, parseAbiItem, toHex, zeroAddress } from "viem";
import * as P from "../protocols/index.mjs";
import * as g from "../gate.mjs";
import * as rp from "../role_payloads.mjs";
import { checkCall, checkTyped, checkSolana, feeCharge, priceIn } from "../permissions/evaluate.mjs";
import { base58Decode } from "../mpc.mjs";
import { bytesToHex } from "../bytes.mjs";

const ME = "0x1111111111111111111111111111111111111111";
const THIEF = "0x6666666666666666666666666666666666666666";
const BASE = 8453;
const book = new P.PriceBook();
const T = P.tokenList(BASE, ["USDC", "WETH"], { WETH: "3000" }, book); // price 0: ETH
book.index("SOL", { usd: "150" }); // price 1
const prices = book.rules.map((r) => r.reference);
const context = { self: ME, prices, coin: prices[0] };
const [USDC, WETH] = T;
const cases = [];
const evmCase = (name, perm, fn, args, value = 0n) => {
  const data = encodeFunctionData({ abi: [parseAbiItem(`function ${fn}`)], args });
  const tx = { chainId: perm.chainId, nonce: 0, to: perm.target, value, data, gas: 100000n, maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 1n };
  const r = checkCall(perm, tx, context);
  cases.push({ name, perm, payload: { evm: tx }, ok: r.ok, charged: (r.charged ?? 0n) + feeCharge(tx, prices[0]) });
};
const uni = P.evm.uniswap({ chainId: BASE, tokensIn: T, tokensOut: T })[0];
const SWAP = "exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params)";
evmCase("uniswap_weth_in", uni, SWAP, [{ tokenIn: WETH.address, tokenOut: USDC.address, fee: 500, recipient: ME, amountIn: 10n ** 16n, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }]);
evmCase("uniswap_thief", uni, SWAP, [{ tokenIn: WETH.address, tokenOut: USDC.address, fee: 500, recipient: THIEF, amountIn: 1n, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }]);
const vel = P.evm.velora({ chainId: BASE, tokensIn: T, tokensOut: T })[0];
const VFN = "swapExactAmountIn(address executor,(address srcToken,address destToken,uint256 fromAmount,uint256 toAmount,uint256 quotedAmount,bytes32 metadata,address beneficiary) swapData,uint256 partnerAndFee,bytes permit,bytes executorData)";
const sd = (b) => ({ srcToken: USDC.address, destToken: WETH.address, fromAmount: 9_000_000n, toAmount: 1n, quotedAmount: 1n, metadata: `0x${"00".repeat(32)}`, beneficiary: b });
evmCase("velora_ok", vel, VFN, [THIEF, sd(ME), 0n, "0x", "0xdeadbeef"]);
evmCase("velora_permit", vel, VFN, [THIEF, sd(ME), 0n, "0x12", "0x"]);
const acr = P.evm.across({ chainId: BASE, tokens: [USDC], destinations: [{ chainId: 42161, wallet: ME }] })[1];
const AFN = "depositV3(address depositor,address recipient,address inputToken,address outputToken,uint256 inputAmount,uint256 outputAmount,uint256 destinationChainId,address exclusiveRelayer,uint32 quoteTimestamp,uint32 fillDeadline,uint32 exclusivityParameter,bytes message)";
evmCase("across_ok", acr, AFN, [ME, ME, USDC.address, USDC.address, 8_000_000n, 1n, 42161n, zeroAddress, 1, 2, 0, "0x"]);
evmCase("across_thief", acr, AFN, [ME, THIEF, USDC.address, USDC.address, 8_000_000n, 1n, 42161n, zeroAddress, 1, 2, 0, "0x"]);
const lido = P.evm.lido({ maxEth: 10n ** 19n })[0];
evmCase("lido_stake", lido, "submit(address _referral)", [zeroAddress], 2n * 10n ** 18n);
// Pendle with the real ABI (dynamic structs: MATCHES).
const pen = P.evm.pendle({ chainId: BASE, markets: [THIEF], tokens: T })[0];
const PFN = "swapExactTokenForPt(address receiver,address market,uint256 minPtOut,(uint256 guessMin,uint256 guessMax,uint256 guessOffchain,uint256 maxIteration,uint256 eps) guessPtOut,(address tokenIn,uint256 netTokenIn,address tokenMintSy,address pendleSwap,(uint8 swapType,address extRouter,bytes extCalldata,bool needScale) swapData) input,(address limitRouter,uint256 epsSkipMarket,((uint256 salt,uint256 expiry,uint256 nonce,uint8 orderType,address token,address YT,address maker,address receiver,uint256 makingAmount,uint256 lnImpliedRate,uint256 failSafeRate,bytes permit) order,bytes signature,uint256 makingAmount)[] normalFills,((uint256 salt,uint256 expiry,uint256 nonce,uint8 orderType,address token,address YT,address maker,address receiver,uint256 makingAmount,uint256 lnImpliedRate,uint256 failSafeRate,bytes permit) order,bytes signature,uint256 makingAmount)[] flashFills,bytes optData) limit)";
const pargs = (recv, swap) => [recv, THIEF, 1n, { guessMin: 0n, guessMax: 2n ** 255n, guessOffchain: 0n, maxIteration: 256n, eps: 10n ** 14n }, { tokenIn: WETH.address, netTokenIn: 10n ** 17n, tokenMintSy: WETH.address, pendleSwap: swap, swapData: { swapType: 0, extRouter: zeroAddress, extCalldata: "0xabcdef", needScale: false } }, { limitRouter: zeroAddress, epsSkipMarket: 0n, normalFills: [], flashFills: [], optData: "0x" }];
evmCase("pendle_ok", pen, PFN, pargs(ME, zeroAddress));
evmCase("pendle_aggregator", pen, PFN, pargs(ME, THIEF));
// CoW order (typed).
const cow = P.offchain.cow({ chainId: BASE, tokensIn: T, tokensOut: T })[0];
const order = (receiver) => encodeAbiParameters(["bytes32", "address", "address", "address", "uint256", "uint256", "uint32", "bytes32", "uint256", "bytes32", "bool", "bytes32", "bytes32"].map((type) => ({ type })), [toHex(cow.typeHash, { size: 32 }), WETH.address, USDC.address, receiver, 2n * 10n ** 16n, 1n, 2000000000, `0x${"00".repeat(32)}`, 0n, keccak256(toHex("sell")), false, keccak256(toHex("erc20")), keccak256(toHex("erc20"))]);
for (const [name, recv] of [["cow_ok", zeroAddress], ["cow_thief", THIEF]]) {
  const r = checkTyped(cow, { domainSeparator: cow.domainSeparator, encoded: order(recv) }, context);
  cases.push({ name, perm: cow, payload: { typed: { chainId: BASE, domainSeparator: cow.domainSeparator, encoded: order(recv) } }, ok: r.ok, charged: r.charged ?? 0n });
}
// Jupiter route (Solana, in_amount from the end).
const me = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
const jup = P.solana.jupiter({ cluster: "solana", self: me, tokensIn: [{ mint: P.solana.MINTS.USDC, decimals: 6 }], tokensOut: [{ mint: P.solana.MINTS.SOL, decimals: 9 }] })[0];
const hx = (b) => bytesToHex(b);
const tail = (a) => { const b = new Uint8Array(19); new DataView(b.buffer).setBigUint64(0, a, true); return hx(b); };
for (const [name, dest] of [["jupiter_ok", hx(P.solana.ata(me, P.solana.MINTS.SOL))], ["jupiter_thief", "77".repeat(32)]]) {
  const keys = [hx(base58Decode(me)), hx(P.solana.ata(me, P.solana.MINTS.USDC)), dest, hx(base58Decode(P.solana.PROGRAMS.token)), hx(base58Decode(P.solana.PROGRAMS.jupiter)), hx(base58Decode(P.solana.MINTS.SOL)), "55".repeat(32)];
  const ixData = `${P.solana.anchorDiscriminator("route")}02000000aabbccdd${tail(5_000_000n)}`;
  const message = rp.solanaMessage({ keys, header: [1, 0, 4], instructions: [{ program: 4, accounts: [3, 0, 1, 2, 4, 5, 4, 6, 4], data: ixData }] });
  const accounts = [3, 0, 1, 2, 4, 5, 4, 6, 4].map((i) => BigInt(`0x${keys[i]}`));
  const r = checkSolana(jup, { program: BigInt(`0x${keys[4]}`), accounts, data: ixData }, context);
  // One signature: 5,000 lamports.
  cases.push({ name, perm: jup, payload: { solana: { cluster: "solana", message } }, ok: r.ok, charged: (r.charged ?? 0n) + priceIn(5000n, prices[1], 9) });
}

const felts = (xs) => xs.map((x) => `0x${BigInt(x).toString(16)}`).join(", ");
let out = `// Generated by client/scripts/protocol_vectors.mjs: the protocol presets (client/protocols) give the
// same answer and charge in Cairo as in client/permissions/evaluate.mjs.
use euthyna_starknet::conditions::{AnyPermission, PermissionWitness, permission_leaf};
use euthyna_starknet::gate_policy::{
    BudgetRule, ChainRule, GatePolicy, PriceRule, reference_prices,
};
use euthyna_starknet::payloads::{RolePayload, check_payload};

fn run(permission: Span<felt252>, payload: Span<felt252>) -> u256 {
    let mut p = permission;
    let permission = Serde::<AnyPermission>::deserialize(ref p).unwrap();
    let mut q = payload;
    let payload = Serde::<RolePayload>::deserialize(ref q).unwrap();
    let policy = GatePolicy {
        expires_at: 3_000_000_000,
        chains: array![
            ChainRule { id: 1, native: 0 }, ChainRule { id: 8453, native: 0 },
            ChainRule { id: 'solana', native: 1 },
        ]
            .span(),
        max_value: 10_000_000_000_000_000_000,
        max_gas_cost: 10_000_000_000_000_000_000,
        allowed_targets: array![].span(),
        erc20_limits: array![].span(),
        erc20_recipients: array![].span(),
        budget: BudgetRule { period: 0, limit: 0 },
        prices: array![
            PriceRule { pair: 0, reference: ${prices[0]} }, PriceRule { pair: 0, reference: ${prices[1]} },
        ]
            .span(),
        conditions: array![].span(),
        permissions_root: permission_leaf(@permission),
        permissions_depth: 0,
        self_address: 0x1111111111111111111111111111111111111111_felt252.try_into().unwrap(),
        final_above: 0,
        salt: 1,
    };
    let (_, _, charged) = check_payload(
        @policy, @payload, array![PermissionWitness { permission, index: 0, siblings: array![].span() }].span(), 1_000_000, reference_prices(@policy),
    );
    charged
}
`;
for (const c of cases) {
  const perm = g.encodePermission(c.perm);
  const pay = rp.encodePayload(c.payload);
  out += `
#[test]${c.ok ? "" : "\n#[should_panic]"}
fn test_${c.name}() {
    let charged = run(array![${felts(perm)}].span(), array![${felts(pay)}].span());
    assert_eq!(charged, ${c.charged});
}
`;
}
fs.writeFileSync(new URL("../../cairo/tests/test_protocol_vectors.cairo", import.meta.url), out);
console.log(cases.map((c) => `${c.name}: ${c.ok} ${c.charged}`).join("\n"));

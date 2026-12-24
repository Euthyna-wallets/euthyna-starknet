// What a role's protocol presets let leave the wallet: every parameter that receives funds is the
// role's own wallet (or the vault's, for a bridge), every approval names the protocol itself. Read
// from what each permission was built from, the way the proof checks it (calldata, parameter by
// parameter): a preset that forgets one fails here.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as evm from "../protocols/evm.mjs";
import * as solana from "../protocols/solana.mjs";

const T = (symbol, address, decimals = 18, price) => ({ symbol, address, decimals, ...(price === undefined ? {} : { price }) });
const USDC = T("USDC", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 6);
const WETH = T("WETH", "0x4200000000000000000000000000000000000006", 18, 0);
const OTHER = "0x1111111111111111111111111111111111111111";
const presets = {
  uniswap: evm.uniswap({ chainId: 8453, tokensIn: [USDC, WETH], tokensOut: [USDC, WETH], wrap: true, unwrap: true }),
  aave: evm.aave({ chainId: 8453, tokens: [USDC], borrow: true }),
  morpho: evm.morpho({ chainId: 8453, tokens: [USDC], markets: [{ loanToken: USDC.address, collateralToken: WETH.address, oracle: OTHER, irm: OTHER, lltv: 860000000000000000n }] }),
  erc4626: evm.erc4626({ chainId: 8453, vaults: [{ address: OTHER, asset: USDC }] }),
  lido: evm.lido({ maxEth: 10n ** 18n }),
  ethena: evm.ethena(),
  compound: evm.compound({ chainId: 8453, tokens: [USDC] }),
  curve: evm.curve({ chainId: 8453, pools: [{ address: OTHER, coins: [USDC, WETH] }] }),
  pendle: evm.pendle({ chainId: 8453, markets: [OTHER], tokens: [USDC] }),
  velora: evm.velora({ chainId: 8453, tokensIn: [USDC], tokensOut: [WETH] }),
  across: evm.across({ chainId: 8453, tokens: [USDC], destinations: [{ chainId: 42161, wallet: "0x53ed1767aaf43eba83700e7db31f4f8a285804fe" }] }),
  cctp: evm.cctp({ chainId: 8453, usdc: USDC.address, destinations: [{ domain: 3, wallet: "0x53ed1767aaf43eba83700e7db31f4f8a285804fe" }] }),
};
// Parameters that name who gets funds, or on whose behalf a position is held.
const RECEIVES = /^(recipient|receiver|to|onBehalfOf|onBehalf|beneficiary|owner|_owner|depositor|mintRecipient|_receiver|refundAddress)$/;
const BOUND = new Set(["self", "eq", "oneOf"]);

/** The condition on `path` in `where`: one per `$or` branch (every branch must bind it). */
function conditionsAt(where, path) {
  if (!where) return [undefined];
  const [head, ...rest] = path;
  const direct = where[head];
  const here = direct === undefined ? [] : rest.length ? conditionsAt(direct, rest) : [direct];
  if (where.$or && direct === undefined) return where.$or.flatMap((branch) => conditionsAt({ ...branch }, path));
  return here.length ? here : [undefined];
}

/** Every receiving parameter of an ABI item that can be reached: [path]. An array the conditions
 *  keep empty (`maxLength(0)`, e.g. Pendle's limit-order fills) reaches nothing. */
function receivers(inputs, where, path = []) {
  return inputs.flatMap((p) => {
    const at = [...path, p.name];
    if (p.type.endsWith("[]") && conditionsAt(where, at).every((c) => c?.kind === "maxLength" && Number(c.n) === 0)) return [];
    if (p.type === "tuple" || p.type.startsWith("tuple")) return receivers(p.components ?? [], where, at);
    return (p.type === "address" || p.type === "bytes32") && RECEIVES.test(p.name) ? [at] : [];
  });
}

test("every preset: who receives is bound, every approval names the protocol", () => {
  let checked = 0;
  for (const [name, list] of Object.entries(presets)) {
    for (const p of list) {
      const o = p.origin;
      assert.ok(o, `${name}: ${p.label} has no origin`);
      for (const path of receivers(o.inputs, o.where)) {
        for (const c of conditionsAt(o.where, path)) {
          assert.ok(c && BOUND.has(c.kind), `${name} · ${p.label}: ${path.join(".")} is not bound (${c?.kind ?? "no condition"})`);
          checked++;
        }
      }
      if (o.name === "approve") assert.equal(conditionsAt(o.where, ["spender"])[0]?.kind, "oneOf", `${name}: ${p.label} approves anyone`);
      // A call that sends the chain's coin keeps it (wrap) or names a bound amount (Lido stake).
      if (BigInt(p.maxValue) > 0n) assert.ok(p.keepsValue || o.name === "submit", `${name}: ${p.label} sends ETH`);
    }
  }
  assert.ok(checked >= 30, `only ${checked} receiving parameters checked`);
});

test("Jupiter: the output lands in the role's own token accounts, the route signs as the role", () => {
  const me = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
  const list = solana.jupiter({ self: me, tokensIn: [{ mint: solana.MINTS.USDC, decimals: 6 }], tokensOut: [{ mint: solana.MINTS.SOL, decimals: 9, price: 0 }] });
  for (const p of list) assert.ok(p.conditions.length > 0, `${p.label}: no condition`);
  // Accounts read: the user (signer) and the destination token account, in every route kind.
  const accountParams = (p) => p.conditions.filter((c) => c.param >= 0x10000).map((c) => c.param - 0x10000);
  assert.deepEqual(accountParams(list[0]).filter((i) => [1, 3].includes(i)).sort(), [1, 3]);
  assert.deepEqual(accountParams(list[1]).filter((i) => [2, 6].includes(i)).sort(), [2, 6]);
});

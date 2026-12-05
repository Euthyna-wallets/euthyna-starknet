// Live, read-only tests against public endpoints (no account, no funds). Run with LIVE=1.
import { test } from "node:test";
import assert from "node:assert/strict";
import { JsonRpcProvider } from "near-api-js";
import { planRoute, quote } from "../route.mjs";
import { vaultWallets } from "../vault.mjs";
import { SATELLITE, storageSlot, blockTimestamp } from "../satellite.mjs";
import { buildSignPayload, starknetRpc } from "../payload.mjs";

const live = process.env.LIVE === "1";
const STARKNET_SEPOLIA = "https://starknet-sepolia-rpc.publicnode.com";
const TREASURY = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd";

test("1Click routes chain A -> Starknet -> chain B (dry quotes)", { skip: !live }, async () => {
  const plan = await planRoute({
    from: "base:USDC",
    to: "sol:USDC",
    amount: 100_000_000n,
    source: "0x2222222222222222222222222222222222222222",
    treasury: TREASURY,
    destination: "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
  });
  console.log(JSON.stringify(plan.legs.filter((l) => l.via.includes("1Click")).map(({ step, amountIn, amountOut, etaSeconds }) => ({ step, amountIn, amountOut, etaSeconds }))), "out USD", plan.amountOutUsd);
  assert.equal(plan.legs.length, 5);
  assert.ok(Number(plan.amountOutUsd) > 80, "round trip keeps most of the value");
  const exitToArb = await quote({ from: "starknet:STRK", to: "arb:USDC", amount: 10n ** 21n, recipient: "0x3333333333333333333333333333333333333333", refundTo: TREASURY });
  assert.ok(Number(exitToArb.amountOut) > 0);
});

test("MPC derives distinct EVM and Solana wallets per vault and path", { skip: !live }, async () => {
  const provider = new JsonRpcProvider({ url: "https://rpc.testnet.near.org" });
  const args = { provider, mpc: "v1.signer-prod.testnet", signer: process.env.EUTHYNA_SIGNER ?? "euthyna-sn-relay-470256.testnet" };
  const a = await vaultWallets({ ...args, vault: 0xa11cen, pathId: 1n });
  const b = await vaultWallets({ ...args, vault: 0xb0bn, pathId: 1n });
  const a2 = await vaultWallets({ ...args, vault: 0xa11cen, pathId: 2n });
  console.log({ a, b, a2 });
  assert.match(a.evm, /^0x[0-9a-f]{40}$/);
  assert.match(a.solana, /^[1-9A-HJ-NP-Za-km-z]{32,44}$/);
  assert.equal(new Set([a.evm, b.evm, a2.evm]).size, 3);
  assert.equal(new Set([a.solana, b.solana, a2.solana]).size, 3);
  assert.deepEqual(await vaultWallets({ ...args, vault: 0xa11cen, pathId: 1n }), a);
});

test("Herodotus Satellite on Starknet Sepolia answers the gate's interface", { skip: !live }, async () => {
  const args = { rpcUrl: STARKNET_SEPOLIA, satellite: SATELLITE.SN_SEPOLIA, chainId: 11155111, block: 9_000_000 };
  // Nothing proven for this slot: the call works and returns None (the gate then refuses).
  assert.equal(await storageSlot({ ...args, account: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238", slot: 0 }), null);
  assert.equal(await blockTimestamp(args), null);
});

test("MPC payload builds from a live Starknet Sepolia receipt", { skip: !live }, async () => {
  const block = await starknetRpc(STARKNET_SEPOLIA, "starknet_getBlockWithTxHashes", [{ block_number: 19150000 }]);
  const { payload, logIndex } = await buildSignPayload({ rpcUrl: STARKNET_SEPOLIA, txHash: block.transactions[0], match: () => true });
  assert.equal(logIndex, 0);
  assert.equal(payload.V1.request.Starknet.extractors[0].Log.log_index, 0);
  assert.match(payload.V1.values[0].StarknetExtractedValue.Log.from_address, /^[0-9a-f]{64}$/);
});

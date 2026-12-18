// Phase 3 usage rules (client/privacy.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import * as pv from "../privacy.mjs";

const tx = { chainId: 8453, nonce: 4, to: "0x2222222222222222222222222222222222222222", value: 5n, data: "0x", gas: 23_456n, maxFeePerGas: 7_777_777n, maxPriorityFeePerGas: 123n };

test("uniform transactions: gas and fees on fixed ladders", () => {
  const u = pv.uniformEvmTx(tx, { baseFee: 3_000_000n });
  assert.equal(u.gas, 65_000n);
  assert.equal(u.maxPriorityFeePerGas, 1_000_000n);
  assert.equal(u.maxFeePerGas, 8_000_000n); // 2 * 3e6 + 1e6 = 7e6 -> 8e6
  assert.ok(pv.isUniform(u));
  assert.ok(!pv.isUniform(tx));
  // Two organisations with different estimates and fee settings end up identical.
  const other = pv.uniformEvmTx({ ...tx, gas: 50_000n, maxPriorityFeePerGas: 9n }, { baseFee: 3_400_000n });
  assert.deepEqual([other.gas, other.maxFeePerGas, other.maxPriorityFeePerGas], [u.gas, u.maxFeePerGas, u.maxPriorityFeePerGas]);
  assert.throws(() => pv.uniformEvmTx({ ...tx, gas: 3_000_000n }, { baseFee: 1n }), /ladder/);
});

test("split amounts: round parts, sum kept, bounded count", () => {
  for (const amount of [1n, 7n, 1234_567_890n, 999_999n, 10n ** 18n + 3n]) {
    const parts = pv.splitAmount(amount, { unit: 1n, maxParts: 5 });
    assert.equal(parts.reduce((a, b) => a + b, 0n), amount);
    assert.ok(parts.length <= 5);
  }
  const parts = pv.splitAmount(73_000_000n, { unit: 1_000_000n, maxParts: 6 });
  assert.deepEqual([...parts].sort((a, b) => (a < b ? -1 : 1)), [1_000_000n, 2_000_000n, 20_000_000n, 50_000_000n]);
});

test("funding plan: split parts spread over time, sorted", () => {
  let k = 0;
  const plan = pv.fundingPlan([{ wallet: "0xa", asset: "eth", amount: 7n * 10n ** 15n }, { wallet: "0xb", asset: "eth", amount: 10n ** 15n }], { unit: 10n ** 15n, spreadMs: 1000, rand: (n) => (k += 37) % n });
  assert.equal(plan.filter((p) => p.wallet === "0xa").reduce((a, p) => a + p.amount, 0n), 7n * 10n ** 15n);
  assert.ok(plan.every((p, i) => i === 0 || plan[i - 1].atMs <= p.atMs));
});

test("one wallet per counterparty; no transfer between own wallets", () => {
  const book = new pv.WalletBook();
  assert.equal(book.walletFor(8453, "0xAA"), 0);
  assert.equal(book.walletFor(8453, "0xaa"), 0);
  assert.equal(book.walletFor(8453, "0xbb"), 1);
  assert.equal(book.walletFor(42161, "0xaa"), 2);
  book.addOwn("0x1111111111111111111111111111111111111111");
  assert.throws(() => book.checkTransfer({ to: "0x1111111111111111111111111111111111111111" }), /own wallets/);
  const erc20 = `0xa9059cbb${"1".repeat(40).padStart(64, "0")}${"0".repeat(63)}1`;
  assert.throws(() => book.checkTransfer({ to: "0xusdc", data: erc20 }), /own wallets/);
  book.checkTransfer({ to: "0x2222222222222222222222222222222222222222" });
});

test("funding quote: request shape (mocked 1Click)", async () => {
  let sent;
  const fetch = async (url, init) => {
    sent = { url, body: JSON.parse(init.body) };
    return { ok: true, json: async () => ({ quote: { amountIn: "3008627", amountOut: "2000000000000000", timeEstimate: 29 } }) };
  };
  const q = await pv.fundingQuote({ originAsset: "nep141:arb-usdc", destinationAsset: "nep141:base.omft.near", amount: 2n * 10n ** 15n, recipient: "0x33", refundTo: "0x22", fetch });
  assert.equal(sent.url, `${pv.ONE_CLICK}/quote`);
  assert.equal(sent.body.swapType, "EXACT_OUTPUT");
  assert.equal(sent.body.recipientType, "DESTINATION_CHAIN");
  assert.equal(sent.body.confidentiality, "public");
  assert.equal(q.amountOut, 2n * 10n ** 15n);
  await pv.fundingQuote({ originAsset: "a", destinationAsset: "b", amount: 1n, recipient: "0x33", refundTo: "0x22", fetch, jwt: "token" });
  assert.equal(sent.body.confidentiality, "advanced");
});

test("funding quote: live dry quote from NEAR Intents", { skip: !process.env.LIVE }, async () => {
  const q = await pv.fundingQuote({
    originAsset: "nep141:arb-0xaf88d065e77c8cc2239327c5edb3a432268e5831.omft.near", destinationAsset: "nep141:base.omft.near",
    amount: 2n * 10n ** 15n, recipient: "0x3333333333333333333333333333333333333333", refundTo: "0x2222222222222222222222222222222222222222",
  });
  assert.equal(q.amountOut, 2n * 10n ** 15n);
  assert.ok(q.amountIn > 0n);
  // Confidential intents exist and need an account.
  await assert.rejects(pv.fundingQuote({ originAsset: "nep141:arb-0xaf88d065e77c8cc2239327c5edb3a432268e5831.omft.near", destinationAsset: "nep141:base.omft.near", amount: 2n * 10n ** 15n, recipient: "0x3333333333333333333333333333333333333333", refundTo: "0x2222222222222222222222222222222222222222", confidentiality: "advanced" }), /401/);
});

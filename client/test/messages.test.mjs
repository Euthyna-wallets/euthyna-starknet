// Messages a dApp asks the account to sign: read in words (or refused) before the owners approve,
// signed by the account's wallet once they do, and checked on the owner's device.
import { test } from "node:test";
import assert from "node:assert/strict";
import { hashMessage, hashTypedData } from "viem";
import { EuthynaClient } from "../api/client.mjs";
import { messageHash, personalMessage, readMessage, typedDataHash, PERMIT2, COW_SETTLEMENT } from "../messages.mjs";
import { checkApproval } from "../verify.mjs";
import { randomBoxKey } from "../state_box.mjs";
import { idle, owners, setup } from "./helpers/api.mjs";

const ME = "0x53ed1767aaf43eba83700e7db31f4f8a285804fe";
const SPENDER = "0x1111111254eeb25477b68fb85ed929f73a960582";
const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const tokens = { [USDC.toLowerCase()]: { symbol: "USDC", decimals: 6 } };
const ctx = { account: ME, chainId: 84532, tokenAt: (a) => tokens[String(a).toLowerCase()] ?? null, amountOf: (raw, t) => (t ? `${Number(raw) / 10 ** t.decimals} ${t.symbol}` : `${raw} units`) };
const permit = (over = {}) => ({
  domain: { name: "USD Coin", version: "2", chainId: 84532, verifyingContract: USDC },
  types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "chainId", type: "uint256" }, { name: "verifyingContract", type: "address" }], Permit: [{ name: "owner", type: "address" }, { name: "spender", type: "address" }, { name: "value", type: "uint256" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }] },
  primaryType: "Permit",
  message: { owner: ME, spender: SPENDER, value: "2500000", nonce: "0", deadline: "1900000000", ...over },
});

test("a message hashes as the wallet would sign it", () => {
  assert.equal(messageHash({ personal: personalMessage("Hello").hex }), hashMessage("Hello"));
  assert.equal(messageHash({ personal: "0x48656c6c6f" }), hashMessage("Hello"));
  const p = permit();
  const { EIP712Domain: _d, ...types } = p.types;
  assert.equal(typedDataHash(p), hashTypedData({ domain: p.domain, types, primaryType: "Permit", message: p.message }));
  assert.equal(typedDataHash(JSON.stringify(p)), typedDataHash(p));
});

test("what it does, in words, and what is refused", () => {
  const siwe = readMessage({ personal: personalMessage(`app.uniswap.org wants you to sign in with your Ethereum account:\n${ME}\n\nURI: https://app.uniswap.org\nVersion: 1\nChain ID: 84532\nNonce: 32891756`).hex }, ctx);
  assert.equal(siwe.headline, "Signs in to app.uniswap.org");
  assert.equal(readMessage({ personal: "0x00ff10" }, ctx).headline, "Signs bytes that are not a text");
  const p = readMessage({ typed: permit() }, ctx);
  assert.equal(p.kind, "permit");
  assert.match(p.headline, /^Lets 0x1111…0582 take 2.5 USDC from this account$/);
  assert.match(readMessage({ typed: permit({ value: (2n ** 256n - 1n).toString() }) }, ctx).headline, /any amount of USDC/);
  assert.throws(() => readMessage({ typed: permit({ owner: SPENDER }) }, ctx), /another account/);
  assert.throws(() => readMessage({ typed: { ...permit(), domain: { ...permit().domain, chainId: 1 } } }, ctx), /network 1, not 84532/);
  const p2 = { domain: { name: "Permit2", chainId: 84532, verifyingContract: PERMIT2 }, types: { PermitDetails: [{ name: "token", type: "address" }, { name: "amount", type: "uint160" }, { name: "expiration", type: "uint48" }, { name: "nonce", type: "uint48" }], PermitSingle: [{ name: "details", type: "PermitDetails" }, { name: "spender", type: "address" }, { name: "sigDeadline", type: "uint256" }] }, primaryType: "PermitSingle", message: { details: { token: USDC, amount: (2n ** 160n - 1n).toString(), expiration: "1900000000", nonce: "0" }, spender: SPENDER, sigDeadline: "1900000000" } };
  assert.match(readMessage({ typed: p2 }, ctx).headline, /take any amount of USDC/);
  const order = (receiver) => ({ domain: { name: "Gnosis Protocol", version: "v2", chainId: 84532, verifyingContract: COW_SETTLEMENT }, types: { Order: [{ name: "sellToken", type: "address" }, { name: "buyToken", type: "address" }, { name: "receiver", type: "address" }, { name: "sellAmount", type: "uint256" }] }, primaryType: "Order", message: { sellToken: USDC, buyToken: SPENDER, receiver, sellAmount: "1000000", buyAmount: "1" } });
  assert.throws(() => readMessage({ typed: order(SPENDER) }, ctx), /pays another address/);
  assert.match(readMessage({ typed: order("0x0000000000000000000000000000000000000000") }, ctx).headline, /^Sells 1 USDC/);
});

test("the owners approve a message; the account's wallet signs it; the device checks what it is", async () => {
  const t = await setup();
  try {
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl: t.baseUrl, account: a });
    const box = await randomBoxKey();
    const vault = await A.vaults.create({ name: "dApps", owners: [{ address: a.address, name: "Alex" }], threshold: 1, boxKey: Buffer.from(box.publicKey).toString("hex") });
    await assert.rejects(A.proposals(vault.id).create({ type: "typed_data", chain: 84532, typedData: { ...permit(), message: { ...permit().message, owner: SPENDER } } }), (e) => e.status === 400 && /another account/.test(e.message));
    const p = await A.proposals(vault.id).create({ type: "message", chain: 84532, message: "Hello from a dApp", app: { name: "Example", url: "https://example.org" } });
    assert.equal(p.kind, "message");
    assert.equal(p.title, "Signs a message · Example");
    assert.equal(p.details.digest, hashMessage("Hello from a dApp"));
    const said = await A.proposals(vault.id).explain(p.id);
    assert.equal(said.headline, "Signs a message");
    assert.match(said.about, /Asked by Example \(https:\/\/example.org\)/);
    // On the device: the message shown is what the account signs, another one is caught.
    const signing = await A.proposals(vault.id).signing(p.id);
    const pinned = { vault: vault.id, chainId: 0x534e5f5345504f4c4941n, contract: 0x5e1e1dn };
    assert.equal(checkApproval({ signing, ...pinned, shown: { digest: p.digest, message: p.details.message } }).ok, true);
    assert.deepEqual(checkApproval({ signing, ...pinned, shown: { digest: p.digest, message: { personal: personalMessage("Hello from a dApp!").hex } } }).problems, ["The message shown is not the one the account would sign."]);
    assert.deepEqual(checkApproval({ signing, ...pinned, shown: { digest: p.digest } }).problems, ["The message shown is not the one the account would sign."]);
    await A.proposals(vault.id).approve(p.id, a, { chainId: 0x534e5f5345504f4c4941n, contract: 0x5e1e1dn });
    await idle(t.api);
    const asked = t.relayer.expected.at(-1);
    assert.equal(asked.kind, "signature");
    assert.equal(asked.hash, BigInt(hashMessage("Hello from a dApp")));
    assert.equal((await A.proposals(vault.id).get(p.id)).result.status, "signing");
    t.relayer.done.set(`k${t.relayer.expected.length}`, { wallet: vault.wallets?.evm ?? "0x", signature: `0x${"ab".repeat(65)}` });
    const done = await A.proposals(vault.id).get(p.id);
    assert.deepEqual(done.result, { status: "signed", signature: `0x${"ab".repeat(65)}` });
    assert.equal(done.progress.step, "done");
  } finally {
    t.server.close();
  }
});

test("a dApp's transaction that only sends the chain's coin is named as a payment, with the dApp", async () => {
  const t = await setup();
  try {
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl: t.baseUrl, account: a });
    const box = await randomBoxKey();
    const vault = await A.vaults.create({ name: "dApps", owners: [{ address: a.address, name: "Alex" }], threshold: 1, boxKey: Buffer.from(box.publicKey).toString("hex") });
    const p = await A.proposals(vault.id).create({ type: "transaction", chain: 84532, transaction: { to: a.address, value: "100000000000", data: "0x" }, app: { name: "Example", url: "https://example.org" } });
    assert.equal(p.title, "Send 0.0000001 ETH to Alex · Example");
    assert.equal(p.kind, "payment");
    assert.deepEqual(p.details.app, { name: "Example", url: "https://example.org" });
    // In what moved: a payment of ETH to Alex, from the dApp.
    const [line] = (await A.get(`/v1/vaults/${vault.id}/transactions`)).data;
    assert.equal(line.kind, "payment");
    assert.equal(line.title, "0.0000001 ETH to Alex");
    assert.deepEqual([line.amount, line.asset, line.to.name], ["0.0000001", "ETH", "Alex"]);
    assert.equal(line.app.name, "Example");
    assert.equal(line.steps[0].label, "0.0000001 ETH");
  } finally {
    t.server.close();
  }
});


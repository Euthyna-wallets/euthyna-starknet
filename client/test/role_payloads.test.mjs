// Payloads beyond EVM transactions (client/role_payloads.mjs): vectors shared with
// cairo/tests/test_payloads.cairo, Bitcoin wallets and signed transactions.
import { test } from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { privateKeyToAccount, sign } from "viem/accounts";
import * as rp from "../role_payloads.mjs";
import * as g from "../gate.mjs";

const bip143 = {
  network: "bitcoin", version: 1, locktime: 17, pubkeyHash: "1d0f172a0ecb48aee1be1f2687d2963ae33f71a1",
  inputs: [
    { txid: "fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f", vout: 0, amount: 625000000, sequence: 0xffffffee },
    { txid: "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a", vout: 1, amount: 600000000, sequence: 0xffffffff },
  ],
  outputs: [
    { amount: 112340000, script: "76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac" },
    { amount: 223450000, script: "76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac" },
  ],
};

test("BIP143 vector and targets (as in test_payloads.cairo)", () => {
  const { targets, digest } = rp.payloadTargets({ bitcoin: bip143 });
  assert.equal(targets.length, 2);
  assert.equal(targets[1].hash, 0xc37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670n);
  assert.equal(digest, 0xc94659727f9c6395117d61dd69db66d1ea9edb80d6d8f0397469200f1d5d27b1n);
  assert.equal(targets[0].chain, 0x626974636f696en); // 'bitcoin'
});

/** A transaction (without witnesses) that pays `amounts` to the wallet of the BIP143 example. */
const paying = (amounts) => {
  const le = (v, n) => [...Array(n)].map((_, i) => Number((BigInt(v) >> BigInt(8 * i)) & 255n).toString(16).padStart(2, "0")).join("");
  return `02000000` + "01" + "11".repeat(32) + "00000000" + "00" + "ffffffff" + le(amounts.length, 1) + amounts.map((a) => `${le(a, 8)}160014${bip143.pubkeyHash}`).join("") + "00000000";
};

test("Bitcoin amounts are read in the previous transactions, never claimed", () => {
  const previous = paying([1000n, 600_000_000n]);
  const parsed = rp.parseBitcoinTx(previous);
  assert.deepEqual(parsed.outputs.map((o) => o.amount), [1000n, 600_000_000n]);
  const [spent] = rp.spentOutputs([{ previous, vout: 1, amount: 5 }]);
  assert.equal(spent.amount, 600_000_000n);
  assert.throws(() => rp.spentOutputs([{ previous, vout: 2 }]), /no output 2/);
  assert.throws(() => rp.parseBitcoinTx(`${previous}00`), /malformed/);
  // As nodes give it, with witnesses: they are dropped, the id is the same.
  const signed = `${previous.slice(0, 8)}0001${previous.slice(8, -8)}0102abcd${previous.slice(-8)}`;
  assert.equal(rp.withoutWitness(signed), previous);
  assert.throws(() => rp.spentOutputs([{ previous: signed, vout: 0 }]), /without its witnesses/);
});

test("Solana and typed data targets", () => {
  const message = rp.solanaMessage({ keys: ["aa".repeat(32), "bb".repeat(32), "00".repeat(32)], instructions: [{ program: 2, accounts: [0, 1], data: "020000000065cd1d00000000" }] });
  const { targets } = rp.payloadTargets({ solana: { cluster: "solana", message } });
  assert.equal(targets[0].domain, 1n);
  assert.equal(targets[0].hash, 0x2bd2a2e7348824f71baf53f7046ae8635725bcd795b1263f7119fef203455d85n);
  const personal = rp.payloadTargets({ personal: { chainId: 1, message: "0x5369676e20696e20746f2045757468796e613a203432" } });
  assert.equal(personal.digest, 0x1179ee322f818dd9747d8cefb12da25a12debddd5ec1306d7f14033dc4e616a8n);
});

test("a Bitcoin wallet signs its own transaction: P2WPKH address, DER low-S, witnesses", async () => {
  const key = `0x${"5a".repeat(32)}`;
  const account = privateKeyToAccount(key);
  const wallet = rp.p2wpkh(account.publicKey, "bitcoin-testnet");
  assert.match(wallet.address, /^tb1q[0-9a-z]{38}$/);
  const tx = {
    network: "bitcoin-testnet", version: 2, locktime: 0, pubkeyHash: wallet.pubkeyHash,
    inputs: [{ txid: "11".repeat(32), vout: 0, amount: 50_000, sequence: 0xfffffffd }, { txid: "22".repeat(32), vout: 3, amount: 20_000, sequence: 0xfffffffd }],
    outputs: [{ amount: 60_000, script: "0014" + "33".repeat(20) }, { amount: 9_000, script: wallet.script }],
  };
  const hashes = rp.bip143Sighashes(tx, wallet.pubkeyHash);
  const sigs = await Promise.all(hashes.map(async (h) => {
    const s = await sign({ hash: `0x${h.toString(16).padStart(64, "0")}`, privateKey: key });
    return { r: BigInt(s.r), s: BigInt(s.s) };
  }));
  const raw = rp.assembleBitcoinTx(tx, sigs, account.publicKey);
  // Each witness signature verifies against its input's BIP143 hash, with low S.
  const buf = Buffer.from(raw, "hex");
  assert.equal(buf.subarray(4, 6).toString("hex"), "0001");
  let at = raw.length / 2 - 4;
  const witnesses = [];
  // Parse witnesses backwards is awkward: rebuild them and look for each in the raw tx.
  for (const [k, sig] of sigs.entries()) {
    const der = rp.derSignature(sig);
    assert.ok(buf.includes(der));
    // DER: 30 len 02 lr r 02 ls s 01
    const lr = der[3];
    const r = BigInt(`0x${Buffer.from(der.subarray(4, 4 + lr)).toString("hex")}`);
    const s = BigInt(`0x${Buffer.from(der.subarray(6 + lr, der.length - 1)).toString("hex")}`);
    assert.ok(s <= 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n / 2n);
    const compact = Buffer.from(r.toString(16).padStart(64, "0") + s.toString(16).padStart(64, "0"), "hex");
    assert.ok(secp256k1.verify(compact, Buffer.from(hashes[k].toString(16).padStart(64, "0"), "hex"), rp.compressPubkey(account.publicKey), { prehash: false }));
    witnesses.push(der);
  }
  void at;
  assert.equal(rp.bitcoinTxid(tx).length, 64);
});

test("gate: role requests carry the payload's targets and encode their permissions", () => {
  const role = g.newRole({ gate: 0x6a7en, vault: 0xa11cen, roleKey: "0x1234", policy: { expiresAt: 2e9, chains: [{ id: "bitcoin", native: 0 }], prices: [{ pair: "BTC/USD", reference: 46_700n * 10n ** 18n }], maxValue: 0, maxGasCost: 0, allowedTargets: [], erc20Limits: [], erc20Recipients: [], salt: 1n }, walletSecret: 5n, roleSecret: 7n });
  const tree = new g.RoleTree();
  tree.set(0, role.leaf);
  const btcPermission = { kind: "bitcoin", network: "bitcoin", selfPubkeyHash: `0x${bip143.pubkeyHash}`, recipients: [], maxAmount: 1n, maxFee: 1n };
  const spend = { ...bip143, inputs: [{ previous: paying([625_000_000n]), vout: 0, sequence: 0xffffffee }, { previous: paying([1n, 600_000_000n]), vout: 1, sequence: 0xffffffff }] };
  const q = g.roleRequest({ chainId: 1n, gate: 0x6a7en, role, index: 0, tree, payload: { bitcoin: spend }, note: { windowStart: 0n, spent: 0n, salt: 1n }, newSalt: 2n, permission: g.permissionTree([btcPermission]).witness(0) });
  assert.equal(q.targets.length, 2);
  assert.equal(q.digest, rp.payloadTargets({ bitcoin: spend }).digest);
  const calldata = g.authorizeBatchExecuteCalldata(0x6a7en, [q]);
  assert.ok(calldata.length > 40);
});

test("trading sessions: EIP-7702 authorization and Hyperliquid approveAgent (as in test_payloads.cairo)", async () => {
  const { hashTypedData } = await import("viem");
  const auth = rp.payloadTargets({ delegation: { chainId: 8453, address: "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b", nonce: 3 } });
  assert.equal(auth.digest, 0x2a4c91582b3b464d7916371a7106b5cb8c25741c21a38698564567f92eede524n);
  const hl = rp.hyperliquidApproveAgent({ agentAddress: "0x1111111111111111111111111111111111111111", agentName: "session-1", nonce: 1766000000000n, testnet: true });
  const viem = BigInt(hashTypedData({ domain: { name: "HyperliquidSignTransaction", version: "1", chainId: 421614, verifyingContract: "0x0000000000000000000000000000000000000000" }, types: { "HyperliquidTransaction:ApproveAgent": [{ name: "hyperliquidChain", type: "string" }, { name: "agentAddress", type: "address" }, { name: "agentName", type: "string" }, { name: "nonce", type: "uint64" }] }, primaryType: "HyperliquidTransaction:ApproveAgent", message: { hyperliquidChain: "Testnet", agentAddress: "0x1111111111111111111111111111111111111111", agentName: "session-1", nonce: 1766000000000n } }));
  assert.equal(rp.payloadTargets(hl.payload).digest, viem);
  const tree = g.permissionTree([hl.permission, { kind: "delegation", chainId: 8453, address: "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b" }]);
  assert.equal(tree.depth, 1);
});

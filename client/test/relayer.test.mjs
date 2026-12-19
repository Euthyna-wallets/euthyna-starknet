// Relayer logic with mocked Starknet / NEAR / EVM adapters. The "MPC" signs with a local key, so
// signature assembly and the vault-wallet check run for real.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { hash, shortString } from "starknet";
import { privateKeyToAccount, sign as viemSign } from "viem/accounts";
import { Relayer, evmTxHash, parseAction, randomDelay } from "../relayer/core.mjs";
import * as g from "../gate.mjs";
import * as rp from "../role_payloads.mjs";
import { createServer } from "../relayer/server.mjs";
import * as v from "../vault.mjs";

const HUB = 0x4a5bn;
const VAULT = 0x7a017n;
const SECRET = v.walletSecret({ seed: 0x5eedn, chain: 84532 });
const PATH = v.walletPath({ vault: VAULT, walletSecret: SECRET, domain: 0n, chain: 84532 });
const PROPOSED = hash.getSelectorFromName("Proposed");
const SIGN_REQUESTED = hash.getSelectorFromName("SignRequested");
const MPC_KEY = `0x${"42".repeat(32)}`;
const mpcWallet = privateKeyToAccount(MPC_KEY).address;
const tx = { chainId: 84532, nonce: 3, to: "0x2222222222222222222222222222222222222222", value: 1000n, data: "0x", gas: 21000n, maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n };
const split = (x) => [BigInt(x) & ((1n << 128n) - 1n), BigInt(x) >> 128n];

function mocks() {
  const calls = [];
  const broadcasts = [];
  const signRequests = [];
  let events = [];
  const starknet = {
    rpcUrl: "mock",
    async invoke(c) {
      calls.push(...c);
      const evts = [];
      for (const call of c) {
        if (call.entrypoint.startsWith("propose")) evts.push({ from_address: `0x${VAULT.toString(16)}`, keys: [PROPOSED, "0x7"], data: [] });
      }
      return { transactionHash: `0x${calls.length}`, receipt: { events: evts } };
    },
    async events() {
      const out = events;
      events = [];
      return { events: out, lastBlock: 10 };
    },
  };
  const near = {
    async sign(payload, message) {
      signRequests.push({ payload, message });
      const s = await viemSign({ hash: v.hex32(payload.hash), privateKey: MPC_KEY });
      return { big_r: { affine_point: `02${s.r.slice(2)}` }, s: { scalar: s.s.slice(2) }, recovery_id: Number(s.yParity) };
    },
    async wallet(path, domain) {
      return { address: BigInt(domain) === 0n ? mpcWallet : "So1ana" };
    },
  };
  const evm = { async broadcast(chainId, raw) { broadcasts.push({ chainId, raw }); return "0xbroadcast"; } };
  // The payload builder is mocked: it hands the requested hash to the fake MPC.
  const buildPayload = async ({ match }) => {
    const event = lastEvent;
    assert.ok(match(event), "event must match the request");
    return { payload: { hash: (BigInt(event.data[2]) << 128n) | BigInt(event.data[1]) } };
  };
  let lastEvent;
  const emit = (request) => {
    lastEvent = { from_address: `0x${HUB.toString(16)}`, keys: [SIGN_REQUESTED, `0x${request.path.toString(16)}`], data: [request.domain, ...split(request.payloadHash)].map((x) => `0x${BigInt(x).toString(16)}`), transaction_hash: "0xabc" };
    events.push(lastEvent);
    return lastEvent;
  };
  const relayer = new Relayer({ starknet, near, evm, hub: HUB, buildPayload });
  return { relayer, calls, broadcasts, signRequests, emit, starknet, near, evm };
}

test("gasless proposal: the relayer submits the owner's signature", async () => {
  const { relayer, calls } = mocks();
  const action = { SignForeign: { walletSecret: SECRET, domain: 0n, chain: 84532, payload: v.hex32(evmTxHash(tx)).slice(2) } };
  const signer = v.owner(v.OWNER_ETHEREUM, "0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A");
  const out = await relayer.propose({ vault: VAULT, action, signer, signature: [1n, 2n, 3n, 4n, 0n] });
  assert.equal(out.id, 7n);
  assert.equal(calls[0].entrypoint, "propose_with_signature");
  assert.deepEqual(calls[0].calldata, [v.actionHash(action), 1n, BigInt(signer.id), 5n, 1n, 2n, 3n, 4n, 0n]);
});

test("execute SignForeign: checks the tx, signs through NEAR, assembles and broadcasts", async () => {
  const { relayer, calls, broadcasts, emit } = mocks();
  const payloadHash = evmTxHash(tx);
  const action = { SignForeign: { walletSecret: SECRET, domain: 0n, chain: 84532, payload: v.hex32(payloadHash).slice(2) } };
  emit({ path: PATH, domain: 0n, payloadHash });
  const out = await relayer.execute({ vault: VAULT, id: 7n, action, foreign: { evmTx: tx } });
  assert.equal(calls[0].entrypoint, "execute");
  assert.equal(out.wallet, mpcWallet);
  assert.equal(out.broadcast, "0xbroadcast");
  assert.equal(broadcasts[0].chainId, 84532);
});

test("execute refuses a transaction other than the one the owners approved", async () => {
  const { relayer, calls } = mocks();
  const action = { SignForeign: { walletSecret: SECRET, domain: 0n, chain: 84532, payload: v.hex32(evmTxHash(tx)).slice(2) } };
  await assert.rejects(relayer.execute({ vault: VAULT, id: 7n, action, foreign: { evmTx: { ...tx, value: 999_999n } } }), /does not match/);
  assert.equal(calls.length, 0, "nothing sent to Starknet");
});

test("agent request: fulfilled by the watcher when the hub emits it, once", async () => {
  const { relayer, emit, signRequests } = mocks();
  const { key, payloadHash } = relayer.expect({ path: PATH, foreign: { evmTx: tx } });
  await relayer.poll(); // nothing yet
  assert.equal(signRequests.length, 0);
  emit({ path: PATH, domain: 0n, payloadHash });
  await relayer.poll();
  assert.equal(relayer.done.get(key).wallet, mpcWallet);
  emit({ path: PATH, domain: 0n, payloadHash });
  await relayer.poll();
  assert.equal(signRequests.length, 1, "no second signature");
});

test("watcher ignores requests of other wallets and unknown requests", async () => {
  const { relayer, emit, signRequests } = mocks();
  const { payloadHash } = relayer.expect({ path: PATH, foreign: { evmTx: tx } });
  emit({ path: v.walletPath({ vault: 0x999n, walletSecret: SECRET, domain: 0n, chain: 84532 }), domain: 0n, payloadHash });
  emit({ path: PATH, domain: 0n, payloadHash: 123n });
  await relayer.poll();
  assert.equal(signRequests.length, 0);
});

test("HTTP API: propose, execute and request status", async () => {
  const { relayer, emit } = mocks();
  const server = createServer({ relayer, adapters: {} }).listen(0);
  const port = server.address().port;
  const post = (p, body) =>
    new Promise((resolve) => {
      const req = http.request({ port, path: p, method: "POST", headers: { "Content-Type": "application/json" } }, (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => resolve({ code: res.statusCode, body: JSON.parse(d) }));
      });
      req.end(JSON.stringify(body));
    });
  const jsonTx = { ...tx, value: tx.value.toString(), gas: "21000", maxFeePerGas: "2000000000", maxPriorityFeePerGas: "1000000000" };
  const payloadHash = evmTxHash(tx);
  const action = { SignForeign: { walletSecret: `0x${SECRET.toString(16)}`, domain: "0", chain: "84532", payload: v.hex32(payloadHash) } };
  const proposed = await post("/v1/propose", { vault: `0x${VAULT.toString(16)}`, action });
  assert.equal(proposed.code, 200);
  assert.equal(BigInt(proposed.body.id), 7n);
  emit({ path: PATH, domain: 0n, payloadHash });
  const executed = await post("/v1/execute", { vault: `0x${VAULT.toString(16)}`, id: "7", action, foreign: { evmTx: jsonTx } });
  assert.equal(executed.code, 200, JSON.stringify(executed.body));
  assert.equal(executed.body.wallet, mpcWallet);
  const bad = await post("/v1/execute", { vault: "0x1", id: "7", action, foreign: { evmTx: { ...jsonTx, value: "1" } } });
  assert.equal(bad.code, 400);
  server.close();
  assert.deepEqual(parseAction({ SetThreshold: "2" }), { SetThreshold: 2n });
});

test("parseAction reads the chain of a SignForeign, and requires it", () => {
  const action = parseAction({ SignForeign: { walletSecret: "0x1", domain: "1", chain: "solana", payload: "0xab" } });
  assert.equal(action.SignForeign.chain, BigInt(shortString.encodeShortString("solana")));
  assert.throws(() => parseAction({ SignForeign: { walletSecret: "0x1", domain: "0", payload: "0xab" } }), /names its chain/);
});

test("phase 3: dummies are signed on NEAR, never broadcast; broadcasts wait a random delay", async () => {
  const m = mocks();
  const dummy = g.dummyEntry({ seed: 0x99n, root: 1n, chainId: 84532 });
  m.relayer.expectDummy(dummy);
  m.emit({ path: dummy.path, domain: 0n, payloadHash: dummy.payloadHash });
  await m.relayer.poll();
  assert.equal(m.signRequests.length, 1);
  assert.equal(m.broadcasts.length, 0);
  assert.equal(m.relayer.pending.size, 0);

  const slept = [];
  const relayer = new Relayer({ ...m, hub: HUB, buildPayload: m.relayer.buildPayload, broadcastDelayMs: () => 1234, sleep: async (ms) => slept.push(ms) });
  relayer.expect({ path: PATH, foreign: { evmTx: tx } });
  m.emit({ path: PATH, domain: 0n, payloadHash: evmTxHash(tx) });
  await relayer.poll();
  assert.deepEqual(slept, [1234]);
  assert.equal(m.broadcasts.length, 1);
  const d = randomDelay(10, 20);
  for (let i = 0; i < 100; i++) assert.ok(d() >= 10 && d() <= 20);
});

test("phase 5: typed signatures and Bitcoin transactions through the relayer", async () => {
  const m = mocks();
  const pub = privateKeyToAccount(MPC_KEY).publicKey;
  m.near.wallet = async () => ({ address: mpcWallet, publicKey: pub });
  const broadcasts = [];
  const relayer = new Relayer({ ...m, hub: HUB, buildPayload: m.relayer.buildPayload, bitcoin: { broadcast: async (network, raw) => (broadcasts.push({ network, raw }), "btc-ok") } });
  // Typed data: the 65-byte signature comes back.
  const digest = 0x1179ee322f818dd9747d8cefb12da25a12debddd5ec1306d7f14033dc4e616a8n;
  const { key } = relayer.expectSignature({ path: PATH, hash: digest });
  m.emit({ path: PATH, domain: 0n, payloadHash: digest });
  await relayer.poll();
  assert.match(relayer.done.get(key).signature, /^0x[0-9a-f]{130}$/);
  // Bitcoin: two inputs, two NEAR signatures, one transaction.
  const wallet = rp.p2wpkh(pub, "bitcoin-testnet");
  const payload = {
    network: "bitcoin-testnet", version: 2, locktime: 0, pubkeyHash: wallet.pubkeyHash,
    inputs: [{ txid: "11".repeat(32), vout: 0, amount: 50_000 }, { txid: "22".repeat(32), vout: 1, amount: 20_000 }],
    outputs: [{ amount: 60_000, script: `0014${"33".repeat(20)}` }],
  };
  const { keys, txid } = relayer.expectBitcoin({ path: PATH, payload });
  for (const h of rp.bip143Sighashes(payload, wallet.pubkeyHash)) {
    m.emit({ path: PATH, domain: 0n, payloadHash: h });
    await relayer.poll();
  }
  const last = relayer.done.get(keys[1]);
  assert.equal(last.txid, txid);
  assert.equal(last.broadcast, "btc-ok");
  assert.equal(broadcasts.length, 1);
  assert.equal(broadcasts[0].network, "bitcoin-testnet");
});

test("phase 7: a SignRequestedFinal waits for L1 acceptance, then is signed at L1 finality", async () => {
  const m = mocks();
  let status = "ACCEPTED_ON_L2";
  const finalities = [];
  m.starknet.finality = async () => status;
  const relayer = new Relayer({ ...m, hub: HUB, buildPayload: async (args) => (finalities.push(args.finality), m.relayer.buildPayload(args)) });
  relayer.expect({ path: PATH, foreign: { evmTx: tx } });
  const event = m.emit({ path: PATH, domain: 0n, payloadHash: evmTxHash(tx) });
  event.keys[0] = hash.getSelectorFromName("SignRequestedFinal");
  await relayer.poll();
  assert.equal(m.signRequests.length, 0);
  assert.equal(relayer.awaitingL1.size, 1);
  status = "ACCEPTED_ON_L1";
  await relayer.poll();
  assert.equal(m.signRequests.length, 1);
  assert.deepEqual(finalities, ["AcceptedOnL1"]);
  assert.equal(relayer.awaitingL1.size, 0);
});

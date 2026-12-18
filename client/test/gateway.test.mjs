// Phase 6: the prover gateway (client/prover/gateway.mjs) with a mocked prover.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createGateway, gatewayProver, sealRequest } from "../prover/gateway.mjs";
import { randomBoxKey } from "../state_box.mjs";

const GATE = 0x6a7en;
const SECRET = 0x5ec2e7n;
const virtualTx = (sender = GATE) => ({ type: "INVOKE", version: "0x3", sender_address: `0x${sender.toString(16)}`, calldata: ["0x1", `0x${SECRET.toString(16)}`], signature: [], nonce: "0x0" });

async function setup(prove = async (body) => ({ jsonrpc: "2.0", id: body.id, result: { proof: "PROOF", proof_facts: ["0x1"], l2_to_l1_messages: [{ payload: ["0x2"] }] } })) {
  const key = await randomBoxKey();
  const logs = [];
  const seen = [];
  const gw = createGateway({ key, allowedSenders: [GATE], forward: async (body) => (seen.push(body), prove(body)), log: (l) => logs.push(l) });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${gw.server.address().port}`;
  return { key, logs, seen, url, close: () => (gw.server.closeAllConnections(), gw.server.close()) };
}

test("sealed round trip: the bundler's prover adapter gets the proof; logs hold no content", async () => {
  const s = await setup();
  try {
    const prover = gatewayProver({ url: s.url, gatewayPub: s.key.publicKey });
    const out = await prover.prove({ block: 100, virtualTx: virtualTx() });
    assert.equal(out.proof, "PROOF");
    assert.equal(s.seen.length, 1);
    assert.equal(s.seen[0].params.block_id.block_number, 100);
    const logged = JSON.stringify(s.logs);
    assert.ok(!logged.includes(SECRET.toString(16)) && !logged.includes("PROOF"));
    assert.deepEqual(Object.keys(s.logs[0]).sort(), ["bytes", "id", "ms", "status"]);
  } finally {
    s.close();
  }
});

test("plaintext, other methods and other senders are refused", async () => {
  const s = await setup();
  try {
    const post = (body) => fetch(s.url, { method: "POST", body: JSON.stringify(body) }).then((r) => r.status);
    assert.equal(await post({ jsonrpc: "2.0", method: "starknet_proveTransaction", params: { transaction: virtualTx() } }), 400);
    const other = await sealRequest(s.key.publicKey, { jsonrpc: "2.0", id: 1, method: "starknet_call", params: {} });
    assert.equal(await post(other.envelope), 403);
    const stranger = await sealRequest(s.key.publicKey, { jsonrpc: "2.0", id: 1, method: "starknet_proveTransaction", params: { transaction: virtualTx(0x999n) } });
    assert.equal(await post(stranger.envelope), 403);
    // A sealed request to another key cannot be opened.
    const wrong = await sealRequest((await randomBoxKey()).publicKey, { method: "starknet_proveTransaction" });
    assert.equal(await post(wrong.envelope), 400);
    assert.equal(s.seen.length, 0);
  } finally {
    s.close();
  }
});

test("one proof at a time, prover errors come back sealed", async () => {
  let running = 0;
  let max = 0;
  const s = await setup(async (body) => {
    running++;
    max = Math.max(max, running);
    await new Promise((r) => setTimeout(r, 30));
    running--;
    return body.params.block_id.block_number === 2 ? { jsonrpc: "2.0", id: 1, error: { message: "BUDGET_EXCEEDED" } } : { jsonrpc: "2.0", id: 1, result: { proof: "P", proof_facts: [], l2_to_l1_messages: [] } };
  });
  try {
    const prover = gatewayProver({ url: s.url, gatewayPub: s.key.publicKey });
    const results = await Promise.allSettled([1, 2, 3].map((block) => prover.prove({ block, virtualTx: virtualTx() })));
    assert.equal(max, 1);
    assert.equal(results[0].status, "fulfilled");
    assert.match(String(results[1].reason), /BUDGET_EXCEEDED/);
  } finally {
    s.close();
  }
});

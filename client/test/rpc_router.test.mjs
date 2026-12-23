import assert from "node:assert/strict";
import test from "node:test";
import { rpcRouter, serveRpc } from "../relayer/rpc_router.mjs";

const node = (name, answer, log) => (call) => { log.push(`${name}:${call.method}`); return answer(call); };
const fetchOf = (nodes) => async (url, init) => ({ json: async () => nodes[url](JSON.parse(init.body)) });

test("reads go to the fast node; writes, storage proofs and what it cannot answer to the full one", async () => {
  const log = [];
  const nodes = {
    fast: node("fast", (c) => (c.method === "starknet_getStorageAt" && c.params[2] === "new" ? { error: { code: 24, message: "Block not found" } } : { result: "0xfa" }), log),
    full: node("full", () => ({ result: "0xf0" }), log),
  };
  const r = rpcRouter({ fast: "fast", full: "full", fetch: fetchOf(nodes) });
  assert.deepEqual(await r.handle({ id: 7, method: "starknet_getStorageAt", params: ["0x1", "0x2", "old"] }), { result: "0xfa", id: 7 });
  assert.equal((await r.handle({ id: 1, method: "starknet_getStorageAt", params: ["0x1", "0x2", "new"] })).result, "0xf0");
  assert.equal((await r.handle({ id: 1, method: "starknet_addInvokeTransaction", params: {} })).result, "0xf0");
  assert.equal((await r.handle({ id: 1, method: "starknet_getStorageProof", params: [] })).result, "0xf0");
  assert.deepEqual(log, ["fast:starknet_getStorageAt", "fast:starknet_getStorageAt", "full:starknet_getStorageAt", "full:starknet_addInvokeTransaction", "full:starknet_getStorageProof"]);
  // Classes never change: asked once. Batches keep their ids.
  log.length = 0;
  for (const block of ["a", "b"]) await r.handle({ id: 1, method: "starknet_getClass", params: { block_id: block, class_hash: "0xc" } });
  await r.handle({ id: 1, method: "starknet_getClass", params: ["a", "0xd"] });
  assert.equal(log.length, 2);
  assert.deepEqual((await r.handle([{ id: 1, method: "starknet_call", params: [] }, { id: 2, method: "starknet_call", params: [] }])).map((x) => x.id), [1, 2]);
});

test("a fast node that is down is skipped", async () => {
  const f = async (url) => { if (url === "fast") throw new Error("down"); return { json: async () => ({ result: 5 }) }; };
  const { server, port } = await serveRpc({ fast: "fast", full: "full", fetch: f }, 0);
  try {
    const res = await fetch(`http://127.0.0.1:${port}`, { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "starknet_getNonce", params: [] }) });
    assert.deepEqual(await res.json(), { result: 5, id: 3 });
  } finally {
    server.close();
  }
});

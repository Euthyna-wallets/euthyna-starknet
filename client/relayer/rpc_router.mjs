// One Starknet endpoint made of two: reads go to a fast node, what it cannot answer (old storage
// proofs, a block it has not seen yet) and every write to a full one. The API uses it, and the
// prover (RPC_URL), whose virtual run reads the state call by call: at 170 ms a read, it spent more
// time waiting than running. Nothing here is trusted: the proof checks what it read against the
// block's state commitment.
import http from "node:http";

const FULL_ONLY = /^starknet_(add|getStorageProof|estimateFee|simulateTransactions|trace|blockNumber$|blockHashAndNumber$)/;
const IMMUTABLE = new Set(["starknet_getClass", "starknet_getCompiledCasm", "starknet_chainId", "starknet_specVersion"]);

export function rpcRouter({ fast, full, fetch: f = globalThis.fetch, timeoutMs = 4000, cacheSize = 64 }) {
  const cache = new Map();
  const stats = { fast: 0, full: 0, cached: 0, fallback: 0 };
  const ask = async (url, call, ms) => (await f(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(call), signal: AbortSignal.timeout(ms) })).json();
  async function one(call) {
    const key = IMMUTABLE.has(call.method) && !JSON.stringify(call.params ?? "").includes("pre_confirmed") ? JSON.stringify([call.method, call.params?.class_hash ?? (Array.isArray(call.params) && call.method !== "starknet_chainId" ? call.params.at(-1) : null)]) : null;
    if (key && cache.has(key)) {
      stats.cached++;
      return { jsonrpc: "2.0", id: call.id, result: cache.get(key) };
    }
    let out = null;
    if (!FULL_ONLY.test(call.method)) {
      out = await ask(fast, call, timeoutMs).catch(() => null);
      if (out && !out.error) stats.fast++;
      else stats.fallback++;
    }
    if (!out || out.error) {
      out = await ask(full, call, 60_000);
      stats.full++;
    }
    if (key && out.result !== undefined) {
      cache.set(key, out.result);
      if (cache.size > cacheSize) cache.delete(cache.keys().next().value);
    }
    return { ...out, id: call.id };
  }
  const handle = (body) => (Array.isArray(body) ? Promise.all(body.map(one)) : one(body));
  return { handle, stats };
}

/** Serves it over HTTP (private network). */
export function serveRpc(options, port) {
  const router = rpcRouter(options);
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", async () => {
      let id = null;
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString());
        id = body?.id ?? null;
        const out = await router.handle(body);
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(out));
      } catch (e) {
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32603, message: `rpc router: ${e.message}` } }));
      }
    });
  });
  return new Promise((resolve) => server.listen(port, () => resolve({ server, stats: router.stats, port: server.address().port })));
}

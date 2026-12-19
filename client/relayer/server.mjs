// Euthyna relayer service: HTTP API + watcher of the hub's `SignRequested` events.
//
//   STARKNET_RPC=...  STARKNET_KEY_FILE=~/.starknet-credentials/sepolia-deployer.json
//   NEAR_ACCOUNT=<relayer>.testnet  NEAR_SIGNER=<signer arm>  HUB=0x...
//   EVM_RPC_<chainId>=https://...  (optional, enables broadcast on that chain)
//   PORT=8787 node relayer/server.mjs
//
// API (JSON, numbers as decimal or 0x strings):
//   POST /v1/propose  { vault, action, signer?, signature? }      -> { transactionHash, id, actionHash }
//   POST /v1/approve  { vault, id, signer, signature }            -> { transactionHash }
//   POST /v1/execute  { vault, id, action, foreign? }              -> { transactionHash, signedTransaction?, broadcast? }
//   POST /v1/expect   { path, domain?, foreign }                  -> { key, payloadHash }   (role requests)
//   GET  /v1/requests/<key>                                        -> result once signed
//   GET  /v1/wallets/<path>[/<domain>]                             -> { address, publicKey, path, domain }
//   GET  /v1/digest/<vault>/propose/<actionHash> | /approve/<id>   -> digest the owner signs
// Shielded vaults (the default: owners, threshold and approvals stay in the proof):
//   POST /v1/shielded/vaults     { state, recipients }                 -> create (sealed first state)
//   POST /v1/shielded/proposals  { state, action, recipients, foreign? } -> { id, digest, threshold }
//   POST /v1/shielded/proposals/<id>/approvals { signer, signature }  -> executes at the threshold
//   POST /v1/shielded/proposals/<id>/retry                              -> runs a failed proposal again
//   GET  /v1/shielded/proposals/<id>[/result]                           -> status / signed transaction
// `foreign`: { evmTx: {chainId, nonce, to, value, data, gas, maxFeePerGas, maxPriorityFeePerGas} }
//            or { solanaMessage: "<hex>" }.
import fs from "node:fs";
import http from "node:http";
import { Relayer, parseAction, parseEvmTx } from "./core.mjs";
import { makeAdapters } from "./adapters.mjs";
import { ShieldedService } from "./shielded_service.mjs";
import * as v from "../vault.mjs";

const big = (x) => (x === undefined || x === null ? x : BigInt(x));
const json = (res, code, body) => {
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body, (_, val) => (typeof val === "bigint" ? `0x${val.toString(16)}` : val)));
};
const readBody = (req) =>
  new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (c) => {
      data += c;
      if (data.length > 1_000_000) reject(new Error("body too large"));
    });
    req.on("end", () => resolve(data ? JSON.parse(data) : {}));
  });

const parseForeign = (f) => (!f ? undefined : f.evmTx ? { evmTx: parseEvmTx(f.evmTx) } : { solanaMessage: Buffer.from(String(f.solanaMessage).replace(/^0x/, ""), "hex") });
const parseSigner = (s) => (s ? v.owner(s.kind, s.id) : undefined);

const parseState = (s) => JSON.parse(JSON.stringify(s), (_, x) => (typeof x === "string" && /^(0x[0-9a-f]+|[0-9]+)$/i.test(x) && x.length > 0 ? BigInt(x) : x));
const parseShieldedAction = (a) => {
  const out = parseState(a);
  if (out.SignForeign) out.SignForeign.payload = String(a.SignForeign.payload).replace(/^0x/, "");
  return out;
};

const LEGACY = /^\/v1\/(propose|approve|execute|expect|requests\/[^/]+$|wallets|digest|shielded)/;

/** `api`: the Euthyna API handler (api/app.mjs); the routes above stay for the relayer's own
 *  clients (`shielded`: only when given). */
export function createServer({ relayer, adapters, shielded, api }) {
  return http.createServer(async (req, res) => {
    if (api && !LEGACY.test(new URL(req.url, "http://relayer").pathname)) return api(req, res);
    // The console calls the service from the browser.
    res.setHeader("Access-Control-Allow-Origin", process.env.CORS_ORIGIN ?? "*");
    res.setHeader("Access-Control-Allow-Headers", "content-type");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    if (req.method === "OPTIONS") return res.writeHead(204).end();
    try {
      const url = new URL(req.url, "http://relayer");
      const parts = url.pathname.split("/").filter(Boolean);
      if (req.method === "POST") {
        const body = await readBody(req);
        const vault = body.vault === undefined ? undefined : big(body.vault);
        if (url.pathname === "/v1/propose") {
          return json(res, 200, await relayer.propose({ vault, action: parseAction(body.action), signer: parseSigner(body.signer), signature: body.signature?.map(big) }));
        }
        if (url.pathname === "/v1/approve") {
          return json(res, 200, await relayer.approve({ vault, id: big(body.id), signer: parseSigner(body.signer), signature: body.signature.map(big) }));
        }
        if (url.pathname === "/v1/execute") {
          return json(res, 200, await relayer.execute({ vault, id: big(body.id), action: parseAction(body.action), foreign: parseForeign(body.foreign) }));
        }
        // Shielded vaults (hidden by default).
        if (url.pathname === "/v1/shielded/vaults" && shielded) {
          return json(res, 200, await shielded.create({ state: parseState(body.state), recipients: body.recipients.map((r) => Buffer.from(r.replace(/^0x/, ""), "hex")) }));
        }
        if (url.pathname === "/v1/shielded/proposals" && shielded) {
          return json(res, 200, await shielded.propose({ state: parseState(body.state), action: parseShieldedAction(body.action), recipients: body.recipients.map((r) => Buffer.from(r.replace(/^0x/, ""), "hex")), foreign: parseForeign(body.foreign) }));
        }
        if (parts[1] === "shielded" && parts[2] === "proposals" && parts[4] === "retry" && shielded) {
          return json(res, 200, await shielded.retry(parts[3]));
        }
        if (parts[1] === "shielded" && parts[2] === "proposals" && parts[4] === "approvals" && shielded) {
          return json(res, 200, await shielded.approve(parts[3], { signer: body.signer, signature: body.signature }));
        }
        if (url.pathname === "/v1/expect") {
          return json(res, 200, relayer.expect({ path: big(body.path), domain: big(body.domain ?? 0), foreign: parseForeign(body.foreign) }));
        }
      }
      if (req.method === "GET" && parts[1] === "requests") {
        const result = relayer.done.get(parts[2]);
        return json(res, result ? 200 : 404, result ?? { status: relayer.pending.has(parts[2]) ? "pending" : "unknown" });
      }
      if (req.method === "GET" && url.pathname === "/v1/shielded/proposals" && shielded) {
        const vault = url.searchParams.get("vault");
        return json(res, 200, { data: vault ? shielded.listVault(vault) : shielded.list(url.searchParams.get("commitment") ?? undefined) });
      }
      if (req.method === "GET" && parts[1] === "shielded" && parts[2] === "proposals" && shielded) {
        return json(res, 200, parts[4] === "result" ? shielded.result(parts[3]) : shielded.get(parts[3]));
      }
      if (req.method === "GET" && parts[1] === "wallets") return json(res, 200, await adapters.near.wallet(big(parts[2]), big(parts[3] ?? 0)));
      if (req.method === "GET" && parts[1] === "digest") {
        const [vault, kind, arg] = parts.slice(2);
        const entrypoint = kind === "propose" ? "propose_digest" : "approval_digest";
        return json(res, 200, { digest: await adapters.starknet.call(vault, entrypoint, [arg]) });
      }
      json(res, 404, { error: "not found" });
    } catch (e) {
      json(res, 400, { error: String(e.message ?? e).slice(0, 500) });
    }
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const adapters = await makeAdapters(process.env);
  const relayer = new Relayer({ ...adapters, hub: process.env.HUB, log: (m) => console.log(new Date().toISOString(), m) });
  const port = Number(process.env.PORT ?? 8787);
  // SHIELDED_VAULTS=0x...: serve the shielded-vault API too (prover on PROVER_URL).
  // SHIELDED_STORE=path: the proposals survive a restart (they hold vault states: mode 0600).
  const file = process.env.SHIELDED_STORE;
  const store = file && { load: () => (fs.existsSync(file) ? fs.readFileSync(file, "utf8") : null), save: (text) => fs.writeFileSync(file, text, { mode: 0o600 }) };
  const shielded = process.env.SHIELDED_VAULTS ? new ShieldedService({ starknet: adapters.shielded, prover: adapters.prover, relayer, contract: process.env.SHIELDED_VAULTS, store, log: (m) => console.log(new Date().toISOString(), m) }) : undefined;
  createServer({ relayer, adapters, shielded }).listen(port, () => console.log(`relayer on :${port}`));
  const every = Number(process.env.POLL_MS ?? 5000);
  const loop = async () => {
    try {
      await relayer.poll();
      shielded?.collect();
    } catch (e) {
      console.log("poll:", e.message);
    }
    setTimeout(loop, every);
  };
  loop();
}

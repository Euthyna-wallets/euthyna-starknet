// Phase 6: the gateway in front of Euthyna's prover. The prover sees a request's witness (owners'
// signatures, policies, secrets) while proving (D3); the gateway makes sure nothing else does and
// nothing stays:
// - requests are sealed to the gateway's X25519 key (`sealRequest`), so TLS terminators, proxies
//   and access logs see ciphertext; answers are sealed back to the request's ephemeral key;
// - only `starknet_proveTransaction` of a virtual transaction whose sender is one of the allowed
//   contracts (the shared gate, the shielded vaults) is forwarded;
// - nothing is written: no body is logged (the log gets a request id, a size, a duration and a
//   status), plaintext buffers are zeroed after use, no request is kept after its answer;
// - one proof at a time per prover (a queue), with a size cap and a timeout.
// Self-hosting: the same gateway and prover run anywhere (docs/SELF_HOSTING.md); the contracts do
// not care who proves.
import http from "node:http";
import { randomBoxKey } from "../state_box.mjs";

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (u8) => Buffer.from(u8).toString("base64");
const unb64 = (s) => new Uint8Array(Buffer.from(String(s), "base64"));

async function aesKey(privateKey, ownPub, peerPub, info) {
  const pub = await subtle.importKey("raw", peerPub, { name: "X25519" }, false, []);
  const shared = await subtle.deriveBits({ name: "X25519", public: pub }, privateKey, 256);
  const material = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const [a, b] = [Buffer.from(ownPub), Buffer.from(peerPub)].sort(Buffer.compare);
  return subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: Buffer.concat([a, b]), info: enc.encode(info) }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

/** Client side: seals a JSON-RPC body to the gateway. Returns `{ envelope, open(answer) }`. */
export async function sealRequest(gatewayPub, body) {
  const eph = await randomBoxKey();
  const key = await aesKey(eph.privateKey, eph.publicKey, gatewayPub, "euthyna-prover-request-v1");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(body))));
  return {
    envelope: { v: 1, epk: b64(eph.publicKey), iv: b64(iv), ct: b64(ct) },
    async open(answer) {
      const k = await aesKey(eph.privateKey, eph.publicKey, gatewayPub, "euthyna-prover-answer-v1");
      return JSON.parse(dec.decode(await subtle.decrypt({ name: "AES-GCM", iv: unb64(answer.iv) }, k, unb64(answer.ct))));
    },
  };
}

/** Prover adapter for the bundler (`Bundler({ prover })`) that goes through a gateway. */
export function gatewayProver({ url, gatewayPub, fetch = globalThis.fetch }) {
  return {
    async prove({ block, virtualTx }) {
      const body = { jsonrpc: "2.0", id: 1, method: "starknet_proveTransaction", params: { block_id: { block_number: block }, transaction: virtualTx } };
      const sealed = await sealRequest(gatewayPub, body);
      const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(sealed.envelope) });
      const answer = await res.json();
      if (answer.error && !answer.ct) throw new Error(`gateway: ${answer.error}`);
      const out = await sealed.open(answer);
      if (out.error) throw new Error(`prover: ${JSON.stringify(out.error).slice(0, 600)}`);
      return { proof: out.result.proof, proofFacts: out.result.proof_facts, messages: out.result.l2_to_l1_messages };
    },
  };
}

/**
 * The gateway. `key`: its X25519 box key; `forward(body) -> answer` reaches the prover (on
 * localhost); `allowedSenders`: contract addresses whose virtual transactions it proves.
 */
export function createGateway({ key, forward, allowedSenders, maxBytes = 4 << 20, timeoutMs = 900_000, log = () => {} }) {
  const allowed = new Set(allowedSenders.map((a) => BigInt(a)));
  let queue = Promise.resolve();
  let counter = 0;

  async function handle(envelope) {
    if (envelope?.v !== 1 || !envelope.epk || !envelope.iv || !envelope.ct) return { status: 400, body: { error: "sealed request expected" } };
    const epk = unb64(envelope.epk);
    let plain;
    try {
      const k = await aesKey(key.privateKey, key.publicKey, epk, "euthyna-prover-request-v1");
      plain = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: unb64(envelope.iv) }, k, unb64(envelope.ct)));
    } catch {
      return { status: 400, body: { error: "cannot open" } };
    }
    let request;
    try {
      request = JSON.parse(dec.decode(plain));
    } finally {
      plain.fill(0);
    }
    const tx = request?.params?.transaction;
    if (request?.method !== "starknet_proveTransaction" || !tx) return { status: 403, body: { error: "method not allowed" } };
    if (!allowed.has(BigInt(tx.sender_address ?? 0)) || (tx.signature?.length ?? 0) !== 0 || BigInt(tx.nonce ?? 1) !== 0n) return { status: 403, body: { error: "sender not allowed" } };
    // One proof at a time; the request object is dropped once answered.
    const run = queue.then(() => {
      let timer;
      const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("timeout")), timeoutMs);
      });
      return Promise.race([forward(request), timeout]).finally(() => clearTimeout(timer));
    });
    queue = run.catch(() => {});
    let answer;
    try {
      answer = await run;
    } catch (e) {
      answer = { jsonrpc: "2.0", id: request.id, error: { message: String(e.message).slice(0, 200) } };
    }
    request = null;
    const k = await aesKey(key.privateKey, key.publicKey, epk, "euthyna-prover-answer-v1");
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, k, enc.encode(JSON.stringify(answer))));
    return { status: 200, body: { iv: b64(iv), ct: b64(ct) } };
  }

  const server = http.createServer((req, res) => {
    const id = ++counter;
    const t0 = Date.now();
    if (req.method === "GET" && req.url === "/key") {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ key: b64(key.publicKey) }));
      return;
    }
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > maxBytes) req.destroy();
      else chunks.push(c);
    });
    req.on("end", async () => {
      let out;
      try {
        out = await handle(JSON.parse(Buffer.concat(chunks).toString()));
      } catch {
        out = { status: 400, body: { error: "bad request" } };
      }
      for (const c of chunks) c.fill(0);
      log({ id, bytes: size, ms: Date.now() - t0, status: out.status });
      res.writeHead(out.status, { "content-type": "application/json", "cache-control": "no-store" }).end(JSON.stringify(out.body));
    });
  });
  return { server, handle };
}

/** Forwards to a prover's JSON-RPC endpoint (`http://127.0.0.1:3000`). */
export const proverForward = (url) => async (body) => {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(900_000) });
  return res.json();
};

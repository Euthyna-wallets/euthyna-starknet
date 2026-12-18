// What a role can ask to sign (`cairo/src/payloads.cairo`): an EVM transaction, EIP-712 typed data,
// a personal message, a Solana message or a Bitcoin transaction. Encoders (Cairo Serde), the
// hashes the NEAR MPC signs (`targets`) and the digest the role's key signs.
//
//   { evm: tx }
//   { typed: { chainId, domainSeparator, encoded (hex encodeData) } }
//   { personal: { chainId, message (hex) } }
//   { solana: { cluster, message (hex serialized message) } }
//   { delegation: { chainId, address, nonce } }   (EIP-7702 authorization: a trading session)
//   { bitcoin: { network, version, inputs: [{ txid (hex, serialized order), vout, amount, sequence }],
//                outputs: [{ amount, script (hex) }], locktime, pubkeyHash (hex, 20 bytes) } }
import { createHash } from "node:crypto";
import { bech32 } from "@scure/base";
import { shortString } from "starknet";
import { concat, encodeAbiParameters, hashDomain, hashMessage, keccak256, toHex } from "viem";
import { hashAuthorization } from "viem/utils";
import { byteArray, encodeTx, ethSigningHash, u256 } from "./gate.mjs";

const tag = (s) => BigInt(shortString.encodeShortString(s));
const chainFelt = (c) => (typeof c === "string" && !/^(0x[0-9a-f]+|[0-9]+)$/i.test(c) ? tag(c) : BigInt(c));
const hex = (x) => (String(x).startsWith("0x") ? String(x) : `0x${x}`);
const span = (items, enc) => [BigInt(items.length), ...items.flatMap(enc)];
export const DOMAIN = { secp256k1: 0n, ed25519: 1n };

export function encodePayload(p) {
  if (p.evm) return [0n, ...encodeTx(p.evm)];
  if (p.typed) return [1n, BigInt(p.typed.chainId), ...u256(p.typed.domainSeparator), ...byteArray(p.typed.encoded)];
  if (p.personal) return [2n, BigInt(p.personal.chainId), ...byteArray(p.personal.message)];
  if (p.solana) return [3n, chainFelt(p.solana.cluster), ...byteArray(p.solana.message)];
  if (p.delegation) return [5n, BigInt(p.delegation.chainId), BigInt(p.delegation.address), BigInt(p.delegation.nonce)];
  if (p.bitcoin) {
    const b = p.bitcoin;
    return [
      4n, chainFelt(b.network), BigInt(b.version ?? 2),
      ...span(b.inputs, (i) => [...u256(BigInt(hex(i.txid))), BigInt(i.vout), BigInt(i.amount), BigInt(i.sequence ?? 0xfffffffd)]),
      ...span(b.outputs, (o) => [BigInt(o.amount), ...byteArray(o.script)]),
      BigInt(b.locktime ?? 0),
    ];
  }
  throw new Error("unknown payload");
}

export const typedDigest = (domainSeparator, encoded) =>
  BigInt(keccak256(concat(["0x1901", `0x${BigInt(domainSeparator).toString(16).padStart(64, "0")}`, keccak256(hex(encoded))])));

const sha256 = (buf) => createHash("sha256").update(buf).digest();
const sha256d = (buf) => sha256(sha256(buf));
const le = (v, n) => {
  const b = Buffer.alloc(n);
  let x = BigInt(v);
  for (let i = 0; i < n; i++) {
    b[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return b;
};
const varint = (n) => (n < 0xfd ? Buffer.from([n]) : Buffer.concat([Buffer.from([0xfd]), le(n, 2)]));
const bytes = (h) => Buffer.from(String(h).replace(/^0x/, ""), "hex");

/** BIP143 signature hashes (SIGHASH_ALL) of every input, all spending P2WPKH `pubkeyHash`. */
export function bip143Sighashes({ version = 2, inputs, outputs, locktime = 0 }, pubkeyHash) {
  const prevouts = sha256d(Buffer.concat(inputs.flatMap((i) => [bytes(i.txid), le(i.vout, 4)])));
  const sequences = sha256d(Buffer.concat(inputs.map((i) => le(i.sequence ?? 0xfffffffd, 4))));
  const outs = sha256d(Buffer.concat(outputs.flatMap((o) => [le(o.amount, 8), varint(bytes(o.script).length), bytes(o.script)])));
  const scriptCode = Buffer.concat([Buffer.from("1976a914", "hex"), bytes(pubkeyHash), Buffer.from("88ac", "hex")]);
  return inputs.map((i) =>
    BigInt(`0x${sha256d(Buffer.concat([le(version, 4), prevouts, sequences, bytes(i.txid), le(i.vout, 4), scriptCode, le(i.amount, 8), le(i.sequence ?? 0xfffffffd, 4), outs, le(locktime, 4), le(1, 4)])).toString("hex")}`),
  );
}

export const digestOf = (hashes) => BigInt(keccak256(concat(hashes.map((h) => `0x${BigInt(h).toString(16).padStart(64, "0")}`))));

/** `{ targets: [{ domain, chain, hash }], digest }`: what NEAR signs, and what the role's key signs. */
export function payloadTargets(p) {
  if (p.evm) {
    const hash = ethSigningHash(p.evm);
    return { targets: [{ domain: 0n, chain: BigInt(p.evm.chainId), hash }], digest: hash };
  }
  if (p.typed) {
    const hash = typedDigest(p.typed.domainSeparator, p.typed.encoded);
    return { targets: [{ domain: 0n, chain: BigInt(p.typed.chainId), hash }], digest: hash };
  }
  if (p.personal) {
    const hash = BigInt(hashMessage({ raw: hex(p.personal.message) }));
    return { targets: [{ domain: 0n, chain: BigInt(p.personal.chainId), hash }], digest: hash };
  }
  if (p.solana) {
    const hash = BigInt(keccak256(hex(p.solana.message)));
    return { targets: [{ domain: 1n, chain: chainFelt(p.solana.cluster), hash }], digest: hash };
  }
  if (p.delegation) {
    const { chainId, address, nonce } = p.delegation;
    const hash = BigInt(hashAuthorization({ chainId: Number(chainId), contractAddress: address, nonce: Number(nonce) }));
    return { targets: [{ domain: 0n, chain: BigInt(chainId), hash }], digest: hash };
  }
  if (p.bitcoin) {
    const hashes = bip143Sighashes(p.bitcoin, p.bitcoin.pubkeyHash);
    return { targets: hashes.map((hash) => ({ domain: 0n, chain: chainFelt(p.bitcoin.network), hash })), digest: digestOf(hashes) };
  }
  throw new Error("unknown payload");
}

// ------------------------------------------------------------------ Solana messages (tests, tools)

const compactU16 = (n) => {
  const out = [];
  let v = n;
  for (;;) {
    let b = v & 0x7f;
    v >>= 7;
    if (v) b |= 0x80;
    out.push(b);
    if (!v) return Buffer.from(out);
  }
};

/** A legacy Solana message: `keys` (hex 32 bytes), `header` [signers, readonly signed, readonly
 *  unsigned], `instructions: [{ program: key index, accounts: [key index], data: hex }]`. */
export const solanaMessage = ({ header = [1, 0, 1], keys, blockhash = "11".repeat(32), instructions, v0 = false }) =>
  `0x${Buffer.concat([
    v0 ? Buffer.from([0x80]) : Buffer.alloc(0),
    Buffer.from(header),
    compactU16(keys.length), ...keys.map(bytes),
    bytes(blockhash),
    compactU16(instructions.length),
    ...instructions.flatMap((ix) => [Buffer.from([ix.program]), compactU16(ix.accounts.length), Buffer.from(ix.accounts), compactU16(bytes(ix.data).length), bytes(ix.data)]),
    v0 ? Buffer.from([0]) : Buffer.alloc(0),
  ]).toString("hex")}`;

// ------------------------------------------------------------------ Bitcoin wallets and witnesses


const hash160 = (buf) => createHash("ripemd160").update(sha256(buf)).digest();

/** `0x04...` (65 bytes) or `0x02/03...` (33 bytes) -> 33-byte compressed key. */
export function compressPubkey(publicKey) {
  const raw = bytes(publicKey);
  if (raw.length === 33) return raw;
  if (raw.length !== 65 || raw[0] !== 4) throw new Error("bad public key");
  return Buffer.concat([Buffer.from([raw[64] % 2 ? 3 : 2]), raw.subarray(1, 33)]);
}

/** P2WPKH wallet of a public key: `{ pubkeyHash, script, address }` (bc1 / tb1). */
export function p2wpkh(publicKey, network = "bitcoin") {
  const pubkeyHash = hash160(compressPubkey(publicKey));
  const hrp = network === "bitcoin" ? "bc" : "tb";
  return {
    pubkeyHash: pubkeyHash.toString("hex"),
    script: `0014${pubkeyHash.toString("hex")}`,
    address: bech32.encode(hrp, [0, ...bech32.toWords(pubkeyHash)]),
  };
}

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const derInt = (x) => {
  let b = Buffer.from(x.toString(16).padStart(64, "0"), "hex");
  while (b.length > 1 && b[0] === 0 && b[1] < 0x80) b = b.subarray(1);
  if (b[0] >= 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return Buffer.concat([Buffer.from([2, b.length]), b]);
};

/** DER signature (low S, as Bitcoin requires) + SIGHASH_ALL. */
export function derSignature({ r, s }) {
  let S = BigInt(s);
  if (S > N / 2n) S = N - S;
  const body = Buffer.concat([derInt(BigInt(r)), derInt(S)]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body, Buffer.from([1])]);
}

/** The signed segwit transaction (hex): every input spends `publicKey`'s P2WPKH, `signatures[i]`
 *  `{ r, s }` signs input i's BIP143 hash. */
export function assembleBitcoinTx({ version = 2, inputs, outputs, locktime = 0 }, signatures, publicKey) {
  const pub = compressPubkey(publicKey);
  const parts = [le(version, 4), Buffer.from([0, 1]), varint(inputs.length)];
  for (const i of inputs) parts.push(bytes(i.txid), le(i.vout, 4), Buffer.from([0]), le(i.sequence ?? 0xfffffffd, 4));
  parts.push(varint(outputs.length));
  for (const o of outputs) parts.push(le(o.amount, 8), varint(bytes(o.script).length), bytes(o.script));
  inputs.forEach((_, k) => {
    const sig = derSignature(signatures[k]);
    parts.push(Buffer.from([2]), varint(sig.length), sig, varint(pub.length), pub);
  });
  parts.push(le(locktime, 4));
  return Buffer.concat(parts).toString("hex");
}

/** Transaction id (hex, as explorers show it) of an unsigned or signed segwit transaction. */
export function bitcoinTxid({ version = 2, inputs, outputs, locktime = 0 }) {
  const parts = [le(version, 4), varint(inputs.length)];
  for (const i of inputs) parts.push(bytes(i.txid), le(i.vout, 4), Buffer.from([0]), le(i.sequence ?? 0xfffffffd, 4));
  parts.push(varint(outputs.length));
  for (const o of outputs) parts.push(le(o.amount, 8), varint(bytes(o.script).length), bytes(o.script));
  parts.push(le(locktime, 4));
  return Buffer.from(sha256d(Buffer.concat(parts))).reverse().toString("hex");
}

// ------------------------------------------------------------------ Hyperliquid (trading sessions)

const HL_APPROVE_AGENT = "HyperliquidTransaction:ApproveAgent(string hyperliquidChain,address agentAddress,string agentName,uint64 nonce)";

/** Hyperliquid `approveAgent` as a typed payload (the role's wallet lets a session key trade, never
 *  withdraw) and the typed permission that allows exactly that agent. `signatureChainId`: 42161
 *  (mainnet) or 421614 (testnet). */
export function hyperliquidApproveAgent({ agentAddress, agentName = "", nonce, testnet = false, signatureChainId = testnet ? 421614 : 42161 }) {
  const hyperliquidChain = testnet ? "Testnet" : "Mainnet";
  const domainSeparator = BigInt(hashDomain({
    domain: { name: "HyperliquidSignTransaction", version: "1", chainId: signatureChainId, verifyingContract: "0x0000000000000000000000000000000000000000" },
    types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "chainId", type: "uint256" }, { name: "verifyingContract", type: "address" }] },
  }));
  const typeHash = BigInt(keccak256(toHex(HL_APPROVE_AGENT)));
  const encoded = encodeAbiParameters(
    [{ type: "bytes32" }, { type: "bytes32" }, { type: "address" }, { type: "bytes32" }, { type: "uint64" }],
    [toHex(typeHash, { size: 32 }), keccak256(toHex(hyperliquidChain)), agentAddress, keccak256(toHex(agentName)), BigInt(nonce)],
  );
  return {
    payload: { typed: { chainId: signatureChainId, domainSeparator, encoded } },
    permission: {
      kind: "typed", chainId: signatureChainId, domainSeparator, typeHash,
      // AND(chain is the expected one, agent is this session key)
      conditions: [
        { parent: 0, op: 1 },
        { parent: 0, op: 10, param: 0, value: BigInt(keccak256(toHex(hyperliquidChain))) },
        { parent: 0, op: 10, param: 1, value: BigInt(agentAddress) },
      ],
    },
  };
}

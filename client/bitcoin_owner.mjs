// Bitcoin owners (`cairo/src/bitcoin.cairo`): a Bitcoin wallet approves by signing the digest as a
// Bitcoin message (BIP-137, what `signmessage`, Unisat, Xverse, Leather, Sparrow produce for a
// legacy or native-SegWit address). The owner id is the compressed public key, hashed.
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ripemd160 } from "@noble/hashes/legacy.js";
import { bech32 } from "@scure/base";
import { hash, shortString } from "starknet";

export const OWNER_BITCOIN = 4n;
export const BTC_OWNER_TAG = BigInt(shortString.encodeShortString("EUTHYNA_BTC_OWNER_V1"));
const MASK = (1n << 128n) - 1n;
const hex = (b) => Buffer.from(b).toString("hex");
const poseidon = (xs) => BigInt(hash.computePoseidonHashOnElements(xs.map(BigInt)));

/** The message a Bitcoin owner signs for `digest`: "0x" + 64 hex digits. */
export const bitcoinMessage = (digest) => `0x${BigInt(digest).toString(16).padStart(64, "0")}`;

/** sha256d of the BIP-137 framed message. */
export function bitcoinMessageHash(message) {
  const m = Buffer.from(message, "utf8");
  if (m.length >= 0xfd) throw new Error("message too long");
  const framed = Buffer.concat([Buffer.from("\x18Bitcoin Signed Message:\n", "latin1"), Buffer.from([m.length]), m]);
  return sha256(sha256(framed));
}

/** Owner id of a compressed public key (33 bytes hex). */
export function bitcoinOwnerId(pubkeyHex) {
  const p = Buffer.from(String(pubkeyHex).replace(/^0x/, ""), "hex");
  if (p.length !== 33 || (p[0] !== 2 && p[0] !== 3)) throw new Error("a compressed public key (33 bytes)");
  const x = BigInt(`0x${hex(p.subarray(1))}`);
  return poseidon([BTC_OWNER_TAG, x & MASK, x >> 128n, p[0] === 3 ? 1n : 0n]);
}

/** A BIP-137 signature (base64, 65 bytes) of `message`: the signer's compressed key, recovery id, r, s. */
export function recoverBitcoinSigner(message, signatureB64) {
  const raw = Buffer.from(signatureB64, "base64");
  if (raw.length !== 65) throw new Error("a BIP-137 signature: 65 bytes, base64");
  const header = raw[0];
  if (header < 27 || header > 42) throw new Error("unsupported signature header");
  const recovery = (header - 27) & 3;
  const r = BigInt(`0x${hex(raw.subarray(1, 33))}`);
  const s = BigInt(`0x${hex(raw.subarray(33, 65))}`);
  const sig = new secp256k1.Signature(r, s).addRecoveryBit(recovery);
  const point = sig.recoverPublicKey(bitcoinMessageHash(message));
  return { publicKey: point.toHex(true), recovery, r, s };
}

/** The felts the vault checks: `[r_low, r_high, s_low, s_high, recovery]`. */
export function bitcoinSignatureFelts(message, signatureB64) {
  const { r, s, recovery } = recoverBitcoinSigner(message, signatureB64);
  if (recovery > 1) throw new Error("unsupported recovery id");
  return [r & MASK, r >> 128n, s & MASK, s >> 128n, BigInt(recovery)];
}

/** Addresses of a compressed key: native SegWit (bc1q / tb1q) and legacy (1… / m…). */
export function bitcoinAddresses(pubkeyHex, { testnet = false } = {}) {
  const h160 = ripemd160(sha256(Buffer.from(String(pubkeyHex).replace(/^0x/, ""), "hex")));
  const segwit = bech32.encode(testnet ? "tb" : "bc", [0, ...bech32.toWords(h160)]);
  const payload = Buffer.concat([Buffer.from([testnet ? 0x6f : 0x00]), Buffer.from(h160)]);
  const check = sha256(sha256(payload)).subarray(0, 4);
  const legacy = base58(Buffer.concat([payload, Buffer.from(check)]));
  return { segwit, legacy };
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58(buf) {
  let x = BigInt(`0x${hex(buf) || "0"}`);
  let out = "";
  while (x > 0n) {
    out = B58[Number(x % 58n)] + out;
    x /= 58n;
  }
  for (const b of buf) {
    if (b !== 0) break;
    out = `1${out}`;
  }
  return out;
}

/** Signs as a Bitcoin wallet would (tests, scripts): base64 BIP-137, compressed key. */
export function signBitcoinMessage(privateKeyHex, message) {
  const sig = secp256k1.sign(bitcoinMessageHash(message), Buffer.from(privateKeyHex.replace(/^0x/, ""), "hex"), { prehash: false, format: "recovered" });
  const bytes = Buffer.from(sig);
  // noble "recovered" format: [recovery, r(32), s(32)]
  return Buffer.concat([Buffer.from([27 + 4 + bytes[0]]), bytes.subarray(1)]).toString("base64");
}

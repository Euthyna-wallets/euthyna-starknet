// NEAR MPC helpers: derived Ethereum address of (predecessor, path).
import { keccak256 } from "viem";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, hexToBytes } from "./bytes.mjs";

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function base58Decode(text) {
  let value = 0n;
  for (const char of text) {
    const digit = ALPHABET.indexOf(char);
    if (digit < 0) throw new Error("invalid base58");
    value = value * 58n + BigInt(digit);
  }
  let hex = value.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  const leadingZeros = [...text].findIndex((c) => c !== "1");
  return concatBytes(new Uint8Array(Math.max(leadingZeros, 0)), hexToBytes(hex));
}

/** `secp256k1:<base58 of the 64-byte uncompressed point without prefix>` -> Ethereum address. */
export function ethAddressFromNearSecp256k1(publicKey) {
  const raw = base58Decode(publicKey.replace("secp256k1:", ""));
  if (raw.length !== 64) throw new Error(`unexpected key length ${raw.length}`);
  return `0x${keccak256(`0x${bytesToHex(raw)}`).slice(-40)}`;
}

export async function derivedEthAddress({ provider, mpc, predecessor, path, domainId = 0 }) {
  const publicKey = await provider.callFunction({
    contractId: mpc,
    method: "derived_public_key",
    args: { path, predecessor, domain_id: domainId },
  });
  return ethAddressFromNearSecp256k1(publicKey);
}

// ------------------------------------------------------------------ derivation, without asking

/** The MPC network's own secp256k1 keys (`public_key` of its contract): every wallet derives from
 *  them, so an address can be checked without trusting whoever shows it. */
export const MPC_ROOT_KEYS = {
  "v1.signer-prod.testnet": "secp256k1:4NfTiv3UsGahebgTaHyD9vF8KYKMBnfd6kh94mK6xv8fGBiJB8TBtFMP5WWXz6B89Ac1fbpzPwAvoyQebemHFwx3",
  "v1.signer": "secp256k1:3tFRbMqmoa6AAALMrEFAYCEoHcqKxeW38YptwowBVBtXK1vo36HDbUWuR6EZmoK4JcH6HDkNMGGqP1ouV7VZUWya",
};
const DERIVATION = "near-mpc-recovery v0.1.0 epsilon derivation:";

/** The Ethereum address of `(signer, path)`, computed here: root + H(prefix signer,path)·G. */
export function deriveEthAddress({ mpc, signer, path }) {
  const root = base58Decode(MPC_ROOT_KEYS[mpc]?.replace("secp256k1:", "") ?? "");
  if (root.length !== 64) throw new Error(`unknown MPC contract ${mpc}`);
  const tweak = BigInt(`0x${bytesToHex(sha3_256(new TextEncoder().encode(`${DERIVATION}${signer},${path}`)))}`) % secp256k1.Point.Fn.ORDER;
  const point = secp256k1.Point.fromBytes(concatBytes(Uint8Array.of(4), root)).add(secp256k1.Point.BASE.multiply(tweak));
  return `0x${keccak256(`0x${bytesToHex(point.toBytes(false).subarray(1))}`).slice(-40)}`;
}

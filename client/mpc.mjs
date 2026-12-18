// NEAR MPC helpers: derived Ethereum address of (predecessor, path).
import { keccak256 } from "viem";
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

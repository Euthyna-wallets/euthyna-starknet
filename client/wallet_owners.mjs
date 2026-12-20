// Starknet and Solana wallets as owners or guardians (cairo/src/wallets.cairo).
// - Starknet: the wallet signs the typed data Approval { digest } (SNIP-12 rev 1, domain Euthyna/1);
//   the account checks its own signature. Owner id = the account address.
// - Solana: the wallet signs the message "0x<digest>" (64 hex) with ed25519. Owner id =
//   Poseidon('EUTHYNA_SOL_OWNER_V1', key low, key high).
import { ed25519 } from "@noble/curves/ed25519.js";
import { hash, shortString, typedData as td, RpcProvider } from "starknet";

const toHex = (b) => Buffer.from(b).toString("hex");
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function base58Decode(s) {
  let n = 0n;
  for (const c of s) { const i = B58.indexOf(c); if (i < 0) throw new Error("bad base58"); n = n * 58n + BigInt(i); }
  let hex = n.toString(16); if (hex.length % 2) hex = "0" + hex;
  const lead = s.match(/^1*/)[0].length;
  return Buffer.concat([Buffer.alloc(lead), Buffer.from(n ? hex : "", "hex")]);
}
export function base58Encode(bytes) {
  let n = BigInt("0x" + (toHex(bytes) || "0")); let out = "";
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b) break; out = "1" + out; }
  return out;
}
const felt = (x) => "0x" + BigInt(x).toString(16);
const split = (buf) => { const n = BigInt("0x" + toHex(buf)); return [felt(n & ((1n << 128n) - 1n)), felt(n >> 128n)]; };

// ── Starknet wallets ──
export const STARKNET_CHAINS = { SN_SEPOLIA: shortString.encodeShortString("SN_SEPOLIA"), SN_MAIN: shortString.encodeShortString("SN_MAIN") };
export function starknetApprovalTypedData(digest, chainId = "SN_SEPOLIA") {
  return {
    types: {
      StarknetDomain: [{ name: "name", type: "shortstring" }, { name: "version", type: "shortstring" }, { name: "chainId", type: "shortstring" }, { name: "revision", type: "shortstring" }],
      Approval: [{ name: "digest", type: "felt" }],
    },
    primaryType: "Approval",
    domain: { name: "Euthyna", version: "1", chainId, revision: "1" },
    message: { digest: felt(digest) },
  };
}
export const starknetApprovalHash = (account, digest, chainId = "SN_SEPOLIA") => td.getMessageHash(starknetApprovalTypedData(digest, chainId), account);
/** A text message as a digest (sign-in challenges, "Euthyna owner: <address>"). */
export const textDigest = (text) => felt(hash.starknetKeccak(text));
export const starknetSignatureFelts = (signature) => (Array.isArray(signature) ? signature : [signature.r, signature.s]).map((x) => felt(x));
/** Asks the account (deployed) whether it signed: SNIP-6 is_valid_signature. */
export async function verifyStarknetWallet({ rpcUrl, account, digest, signature, chainId = "SN_SEPOLIA" }) {
  const provider = new RpcProvider({ nodeUrl: rpcUrl });
  const h = starknetApprovalHash(account, digest, chainId);
  const sig = starknetSignatureFelts(signature);
  try {
    const out = await provider.callContract({ contractAddress: account, entrypoint: "is_valid_signature", calldata: [h, String(sig.length), ...sig] });
    const v = BigInt(out[0] ?? 0);
    return v === BigInt(shortString.encodeShortString("VALID")) || v === 1n;
  } catch { return false; }
}
export const starknetOwnerId = (account) => felt(account);

// ── Solana wallets ──
export const solanaMessage = (digest) => "0x" + BigInt(digest).toString(16).padStart(64, "0");
export function solanaOwnerId(address) {
  const key = base58Decode(address);
  if (key.length !== 32) throw new Error("a Solana address is 32 bytes");
  const [lo, hi] = split(key);
  return felt(hash.computePoseidonHashOnElements([shortString.encodeShortString("EUTHYNA_SOL_OWNER_V1"), lo, hi]));
}
const sigBytes = (signature) => (signature instanceof Uint8Array ? Buffer.from(signature) : /^[0-9a-fA-F]{128}$/.test(signature) ? Buffer.from(signature, "hex") : /^[A-Za-z0-9+/=]{86,88}$/.test(signature) && signature.includes("=") ? Buffer.from(signature, "base64") : base58Decode(signature));
export function verifySolanaMessage(address, message, signature) {
  try { return ed25519.verify(sigBytes(signature), Buffer.from(message), base58Decode(address)); } catch { return false; }
}
export function solanaSignatureFelts(address, signature) {
  const s = sigBytes(signature);
  if (s.length !== 64) throw new Error("an ed25519 signature is 64 bytes");
  return [...split(base58Decode(address)), ...split(s.subarray(0, 32)), ...split(s.subarray(32))];
}
export function signSolanaMessage(secret, message) {
  return Buffer.from(ed25519.sign(Buffer.from(message), Buffer.from(secret, "hex"))).toString("hex");
}
export const solanaAddress = (secret) => base58Encode(ed25519.getPublicKey(Buffer.from(secret, "hex")));

/** The message whose (deterministic) ed25519 signature gives a Solana wallet its approval key. */
export const solanaKeyMessage = (address) => `Euthyna approval key for the Solana wallet ${address}.\n\nSign this only on app.euthyna.io: this signature approves for your wallet in Euthyna.`;
export const solanaBindingMessage = (address, key) => `Euthyna owner: ${address} key ${key.toLowerCase()}`;
/** The approval key (secp256k1, hex) from the signature of solanaKeyMessage. */
export async function solanaApprovalKey(signatureBytes) {
  const { keccak256 } = await import("viem");
  return keccak256(Uint8Array.from(signatureBytes));
}

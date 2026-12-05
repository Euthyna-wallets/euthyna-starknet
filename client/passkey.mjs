// Passkey owners and guardians (WebAuthn, secp256r1), same checks as cairo/src/webauthn.cairo.
// In a browser: navigator.credentials.get({ publicKey: { challenge: bytes32(digest), ... } })
// returns authenticatorData, clientDataJSON and a DER signature; `fromBrowserAssertion` encodes it.
import crypto from "node:crypto";
import { hash, shortString } from "starknet";
import { encodeByteArray } from "./vault.mjs";

const PASSKEY_TAG = BigInt(shortString.encodeShortString("EUTHYNA_PASSKEY_V1"));
const MASK = (1n << 128n) - 1n;
const hex32 = (v) => BigInt(v).toString(16).padStart(64, "0");
const split = (v) => [BigInt(v) & MASK, BigInt(v) >> 128n];

export const passkeyId = (x, y) =>
  BigInt(hash.computePoseidonHashOnElements([PASSKEY_TAG, ...split(x), ...split(y)]));

export const challengeBytes = (digest) => Buffer.from(hex32(digest), "hex");

/** Calldata of a `WebauthnSignature` (Serde): x, y, r, s (u256 low/high), authenticatorData, clientDataJSON. */
export const encodeWebauthnSignature = ({ x, y, r, s, authenticatorData, clientDataJSON }) => [
  ...split(x), ...split(y), ...split(r), ...split(s),
  ...encodeByteArray(authenticatorData),
  ...encodeByteArray(Buffer.from(clientDataJSON)),
];

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/** Assertion built like an authenticator (tests, server-side passkeys). `sign(data)` -> 64-byte r||s. */
export function webauthnAssertion({ challenge, rpId, origin, x, y, sign, counter = 0 }) {
  const clientDataJSON = Buffer.from(
    JSON.stringify({ type: "webauthn.get", challenge: challengeBytes(challenge).toString("base64url"), origin, crossOrigin: false }),
  );
  const authenticatorData = Buffer.concat([
    crypto.createHash("sha256").update(rpId).digest(),
    Buffer.from([0x05]), // user present + user verified
    Buffer.from(counter.toString(16).padStart(8, "0"), "hex"),
  ]);
  const signed = Buffer.concat([authenticatorData, crypto.createHash("sha256").update(clientDataJSON).digest()]);
  const raw = sign(signed);
  const r = BigInt(`0x${raw.subarray(0, 32).toString("hex")}`);
  let s = BigInt(`0x${raw.subarray(32).toString("hex")}`);
  if (s > N / 2n) s = N - s; // low-s, like most authenticators
  return { x, y, r, s, authenticatorData, clientDataJSON };
}

/** Browser assertion (`AuthenticatorAssertionResponse`) + public key -> signature fields. */
export function fromBrowserAssertion({ authenticatorData, clientDataJSON, signatureDer, x, y }) {
  // DER: 30 len 02 lr r 02 ls s
  const der = Buffer.from(signatureDer);
  const rLen = der[3];
  const r = BigInt(`0x${der.subarray(4, 4 + rLen).toString("hex")}`);
  const sLen = der[5 + rLen];
  const s = BigInt(`0x${der.subarray(6 + rLen, 6 + rLen + sLen).toString("hex")}`);
  return { x, y, r, s, authenticatorData: Buffer.from(authenticatorData), clientDataJSON: Buffer.from(clientDataJSON) };
}

// The shielded vault's state, sealed for its owners and guardians (phase 4): each publication
// carries the next state in a blob only they can open, so a vault is recovered from the chain
// alone (losing every copy of the state would lose the vault).
//
// Blob (bytes, then 31-byte felts after a length felt):
//   version (1) | SLOTS x [ephemeral X25519 public key (32) | iv (12) | wrapped content key (48)]
//   | iv (12) | AES-256-GCM(content key, JSON { state, extra } padded to BODY bytes) (BODY + 16)
// Every slot is a real X25519 wrap (unused slots wrap the key to a throwaway key): the blob says
// nothing about how many owners and guardians the vault has. Its size is fixed.
// Keys: an owner's box key is X25519; `boxKeyFromSeed` derives it from 32 secret bytes (e.g. an
// Ethereum signature of `BOX_KEY_MESSAGE`, or a passkey PRF output), so no new secret to keep.
import { firstState, stateCommitment, stateNullifier } from "./shielded.mjs";
import { base64UrlToBytes, bigIntToBytes, bytesToBigInt, hexToBytes } from "./bytes.mjs";

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();
export const VERSION = 1;
export const SLOTS = 16;
export const BODY = 2048;
const SLOT_LEN = 32 + 12 + 48;
export const BOX_KEY_MESSAGE = "Euthyna: my key to read my vaults' state (v1). Sign only on app.euthyna.io.";
const PKCS8_X25519 = hexToBytes("302e020100300506032b656e04220420");

const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};

/** X25519 key pair from 32 secret bytes: `{ publicKey: Uint8Array(32), privateKey: CryptoKey }`. */
export async function boxKeyFromSeed(seed) {
  const material = await subtle.importKey("raw", seed, "HKDF", false, ["deriveBits"]);
  const scalar = new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: enc.encode("euthyna-box-key"), info: new Uint8Array() }, material, 256));
  const privateKey = await subtle.importKey("pkcs8", concat(PKCS8_X25519, scalar), { name: "X25519" }, true, ["deriveBits"]);
  const jwk = await subtle.exportKey("jwk", privateKey);
  return { publicKey: base64UrlToBytes(jwk.x), privateKey };
}

export const randomBoxKey = () => boxKeyFromSeed(random(32));

async function wrapKey(ephemeral, recipientPub, iv) {
  const pub = await subtle.importKey("raw", recipientPub, { name: "X25519" }, false, []);
  const shared = await subtle.deriveBits({ name: "X25519", public: pub }, ephemeral.privateKey, 256);
  const material = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: concat(ephemeral.publicKey, recipientPub), info: enc.encode("euthyna-state-wrap-v1") },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
  );
}

const toJson = (x) => JSON.stringify(x, (_, v) => (typeof v === "bigint" ? `${v}n` : v));
const fromJson = (s) => JSON.parse(s, (_, v) => (typeof v === "string" && /^-?\d+n$/.test(v) ? BigInt(v.slice(0, -1)) : v));

/** bytes -> felts: [byte length, 31-byte chunks...]. */
export function bytesToFelts(bytes) {
  const felts = [BigInt(bytes.length)];
  for (let i = 0; i < bytes.length; i += 31) felts.push(bytesToBigInt(bytes.subarray(i, i + 31)));
  return felts;
}

export function feltsToBytes(felts) {
  const n = Number(felts[0]);
  const out = new Uint8Array(n);
  for (let k = 1, o = 0; o < n; k++, o += 31) {
    const len = Math.min(31, n - o);
    out.set(bigIntToBytes(felts[k], len), o);
  }
  return out;
}

const b64 = (u8) => btoa(String.fromCharCode(...u8));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

/** The box keys a state was sealed for (`extra.boxKeys`): whoever seals the next state seals it
 *  for the same people, so no owner loses the vault. */
export const recipientsOf = (extra) => (extra?.boxKeys ?? []).map(unb64);

/** Seals `{ state, extra }` for `recipients` (X25519 public keys of owners and guardians). The
 *  recipients' keys travel inside (`extra.boxKeys`, see `recipientsOf`). */
export async function sealState({ state, extra = {}, recipients, slots = SLOTS, body = BODY }) {
  if (recipients.length > slots) throw new Error(`more than ${slots} recipients`);
  const unique = [...new Map(recipients.map((r) => [b64(Uint8Array.from(r)), Uint8Array.from(r)])).values()];
  recipients = unique;
  const json = enc.encode(toJson({ state, extra: { ...extra, boxKeys: unique.map(b64) } }));
  if (json.length + 4 > body) throw new Error(`state too large (${json.length} bytes, ${body - 4} max)`);
  const plain = concat(new Uint8Array(new Uint32Array([json.length]).buffer), json, new Uint8Array(body - 4 - json.length));
  const contentKeyRaw = random(32);
  const contentKey = await subtle.importKey("raw", contentKeyRaw, "AES-GCM", false, ["encrypt"]);
  const iv = random(12);
  const sealed = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, contentKey, plain));
  const targets = [...recipients];
  while (targets.length < slots) targets.push((await randomBoxKey()).publicKey);
  // Shuffle: an owner's slot is not its position in the config.
  for (let i = targets.length - 1; i > 0; i--) {
    const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i + 1);
    [targets[i], targets[j]] = [targets[j], targets[i]];
  }
  const ring = [];
  for (const target of targets) {
    const ephemeral = await randomBoxKey();
    const wiv = random(12);
    const key = await wrapKey(ephemeral, target, wiv);
    ring.push(concat(ephemeral.publicKey, wiv, new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: wiv }, key, contentKeyRaw))));
  }
  return bytesToFelts(concat(Uint8Array.of(VERSION), ...ring, iv, sealed));
}

/** Opens a blob with an owner's box key; null when it is not for this key. */
export async function openState({ blob, boxKey, slots = SLOTS }) {
  let bytes;
  try {
    bytes = feltsToBytes(blob);
  } catch {
    return null;
  }
  if (bytes[0] !== VERSION || bytes.length < 1 + slots * SLOT_LEN + 12 + 16) return null;
  for (let k = 0; k < slots; k++) {
    const slot = bytes.subarray(1 + k * SLOT_LEN, 1 + (k + 1) * SLOT_LEN);
    const ephPub = slot.subarray(0, 32);
    let contentKeyRaw;
    try {
      const pub = await subtle.importKey("raw", ephPub, { name: "X25519" }, false, []);
      const shared = await subtle.deriveBits({ name: "X25519", public: pub }, boxKey.privateKey, 256);
      const material = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
      const key = await subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: concat(ephPub, boxKey.publicKey), info: enc.encode("euthyna-state-wrap-v1") },
        material, { name: "AES-GCM", length: 256 }, false, ["decrypt"],
      );
      contentKeyRaw = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: slot.subarray(32, 44) }, key, slot.subarray(44)));
    } catch {
      continue;
    }
    const contentKey = await subtle.importKey("raw", contentKeyRaw, "AES-GCM", false, ["decrypt"]);
    const start = 1 + slots * SLOT_LEN;
    const plain = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: bytes.subarray(start, start + 12) }, contentKey, bytes.subarray(start + 12)));
    const n = new Uint32Array(plain.slice(0, 4).buffer)[0];
    return fromJson(dec.decode(plain.subarray(4, 4 + n)));
  }
  return null;
}

/**
 * The vaults' current states from the chain: `events` are `StatePublished { commitment, blob }`
 * (oldest first), `isSpent(nullifier)` and `isState(commitment)` read the contract. Anyone can
 * publish a blob, sealed for anyone: only two kinds of states count, a first state that is the one
 * its seed and configuration give, and a state out of a proven action (`isState`). Returns, per
 * vault this key opens, the unspent one, with its `extra` data.
 */
export async function syncVault({ events, boxKey, isSpent, isState, slots = SLOTS }) {
  const states = new Map(); // vault id -> best
  for (const e of events) {
    const opened = await openState({ blob: e.blob, boxKey, slots });
    if (!opened?.state) continue;
    const st = opened.state;
    const commitment = stateCommitment(st);
    if (commitment !== BigInt(e.commitment)) continue;
    const real = BigInt(st.nonce) === 0n ? stateCommitment(firstState(st)) === commitment : await isState(commitment);
    if (!real) continue;
    const best = states.get(String(st.id));
    if (!best || BigInt(st.nonce) > BigInt(best.state.nonce)) states.set(String(st.id), { ...opened, commitment });
  }
  const out = [];
  for (const s of states.values()) {
    if (await isSpent(stateNullifier(s.state))) continue;
    out.push(s);
  }
  return out;
}

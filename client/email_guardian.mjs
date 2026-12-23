// Email guardians (phase 7): a guardian approves a recovery by sending an email whose subject is
// exactly `approvalSubject(digest)`: a reply ("Re: …") approves nothing. This module builds what the
// proof checks (`cairo/src/email.cairo`) from the raw email: the DKIM-signed header block (relaxed
// canonicalization), the offsets of its `from:` and `subject:` lines, and the RSA steps of
// `s^65537 mod n`.
import { createPublicKey } from "node:crypto";
import { hash, shortString } from "starknet";
import { keccak256, toHex } from "viem";

const poseidon = (items) => BigInt(hash.computePoseidonHashOnElements(items.map(BigInt)));
export const EMAIL_TAG = BigInt(shortString.encodeShortString("EUTHYNA_EMAIL_GUARDIAN_V1"));
export const SIGNER_EMAIL = 3;
const LIMBS = 16;
const MASK = (1n << 128n) - 1n;

export const limbs = (x, n = LIMBS) => Array.from({ length: n }, (_, i) => (BigInt(x) >> (128n * BigInt(i))) & MASK);
export const modulusHash = (modulus) => poseidon(limbs(modulus));

/** The guardian's id (what the vault's config holds): address, provider DKIM key, salt. */
export function emailGuardianId({ address, modulus, salt }) {
  const h = BigInt(keccak256(toHex(address)));
  return poseidon([EMAIL_TAG, h & MASK, h >> 128n, modulusHash(modulus), BigInt(salt)]);
}

/** The whole subject an approval of `digest` needs. */
export const approvalSubject = (digest) => `euthyna approve 0x${BigInt(digest).toString(16).padStart(64, "0")}`;

/** The address of a `From:` value, in the two plain forms the proof reads: `alice@example.com` or
 *  `Alice <alice@example.com>` (the name: plain words or one quoted string). Comments, lists and
 *  anything after the `>` are refused (null): two programs could read two senders there. */
export function plainSender(value) {
  const v = value.replace(/^ +/, "");
  const word = "[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+";
  const m = v.match(new RegExp(`^(?:(?:"[^"<>\\\\]*" *|[^"<>\\\\(),:;@\\[\\]]*)<(${word}@${word})>|(${word}@${word}))$`));
  return m ? m[1] ?? m[2] : null;
}

const relaxedHeader = (name, value) =>
  `${name.toLowerCase().trim()}:${value.replace(/\r\n(?=[ \t])/g, "").replace(/[ \t]+/g, " ").replace(/[ \t]+$/g, "").replace(/^[ \t]+/, "")}`;

function parseHeaders(raw) {
  const text = Buffer.isBuffer(raw) ? raw.toString("latin1") : raw;
  const end = text.indexOf("\r\n\r\n");
  const block = end < 0 ? text : text.slice(0, end);
  const fields = [];
  for (const line of block.split(/\r\n(?![ \t])/)) {
    const i = line.indexOf(":");
    if (i > 0) fields.push({ name: line.slice(0, i), value: line.slice(i + 1) });
  }
  return fields;
}

const tags = (value) =>
  Object.fromEntries(
    value.replace(/\r\n/g, "").split(";").map((t) => t.trim()).filter(Boolean).map((t) => {
      const i = t.indexOf("=");
      return [t.slice(0, i).trim(), t.slice(i + 1).replace(/[ \t]/g, "")];
    }),
  );

/** From a raw email (CRLF line ends): the signed header block, offsets, signature, DKIM tags. */
export function dkimHeaderBlock(raw) {
  const fields = parseHeaders(raw);
  const dkim = fields.find((f) => f.name.toLowerCase() === "dkim-signature");
  if (!dkim) throw new Error("no DKIM-Signature");
  const t = tags(dkim.value);
  if (t.a !== "rsa-sha256") throw new Error(`unsupported a=${t.a}`);
  if (!(t.c ?? "simple/simple").startsWith("relaxed")) throw new Error("header canonicalization must be relaxed");
  const used = new Map();
  const lines = [];
  for (const name of t.h.split(":")) {
    const lower = name.toLowerCase();
    const same = fields.filter((f) => f.name.toLowerCase() === lower && f !== dkim);
    const k = (used.get(lower) ?? 0) + 1;
    used.set(lower, k);
    const field = same[same.length - k];
    if (field) lines.push(relaxedHeader(field.name, field.value));
  }
  // The DKIM-Signature header itself, with an empty b=, no trailing CRLF.
  const dkimLine = relaxedHeader(dkim.name, dkim.value.replace(/(;\s*b=)[^;]*/i, "$1").replace(/(^|;)(\s*)b=[^;]*$/i, "$1$2b="));
  const header = [...lines, dkimLine].join("\r\n");
  const fromAt = header.split("\r\n").reduce((acc, line, i, all) => (acc < 0 && line.startsWith("from:") ? all.slice(0, i).reduce((n, l) => n + l.length + 2, 0) : acc), -1);
  const subjectAt = header.split("\r\n").reduce((acc, line, i, all) => (acc < 0 && line.startsWith("subject:") ? all.slice(0, i).reduce((n, l) => n + l.length + 2, 0) : acc), -1);
  if (fromAt < 0 || subjectAt < 0) throw new Error("from and subject must be signed");
  const all = header.split("\r\n");
  if (all.filter((l) => l.startsWith("from:")).length !== 1 || all.filter((l) => l.startsWith("subject:")).length !== 1) throw new Error("one From and one Subject");
  const address = plainSender(all.find((l) => l.startsWith("from:")).slice(5));
  if (!address) throw new Error("the From line is not a plain address");
  const subject = all.find((l) => l.startsWith("subject:")).slice(8);
  return { header, fromAt, subjectAt, address, subject, signature: BigInt(`0x${Buffer.from(t.b, "base64").toString("hex")}`), domain: t.d, selector: t.s };
}

/** The steps of `s^65537 mod n`: 16 squarings then one multiplication by s. */
export function rsaSteps(s, n) {
  const quotients = [];
  const remainders = [];
  let x = BigInt(s);
  for (let step = 0; step < 17; step++) {
    const y = step === 16 ? BigInt(s) : x;
    const p = x * y;
    quotients.push(p / n);
    remainders.push(p % n);
    x = p % n;
  }
  return { quotients, remainders, result: x };
}

/** Cairo `EmailSignature` (Serde) of a raw email for a guardian with `modulus` and `salt`. */
export function emailSignatureFelts(raw, { modulus, salt }) {
  const w = dkimHeaderBlock(raw);
  const n = BigInt(modulus);
  const { quotients, remainders } = rsaSteps(w.signature, n);
  const bytes = Buffer.from(w.header, "latin1");
  const words = [];
  let i = 0;
  for (; i + 31 <= bytes.length; i += 31) words.push(BigInt(`0x${bytes.subarray(i, i + 31).toString("hex")}`));
  const pending = bytes.subarray(i);
  const byteArray = [BigInt(words.length), ...words, pending.length ? BigInt(`0x${pending.toString("hex")}`) : 0n, BigInt(pending.length)];
  const span = (xs) => [BigInt(xs.length), ...xs];
  return {
    witness: w,
    felts: [
      ...byteArray, BigInt(w.fromAt), BigInt(w.subjectAt),
      ...span(limbs(n)), ...span(limbs(w.signature)),
      ...span(quotients.flatMap((q) => limbs(q))), ...span(remainders.flatMap((r) => limbs(r))),
      BigInt(salt),
    ],
  };
}

/** The modulus of a DKIM key from its DNS TXT record (`v=DKIM1; k=rsa; p=<base64 SPKI>`). */
export function modulusFromDkimRecord(txt) {
  const p = tags(txt).p;
  if (!p) throw new Error("no key in the record (revoked selector)");
  const jwk = createPublicKey({ key: Buffer.from(p, "base64"), format: "der", type: "spki" }).export({ format: "jwk" });
  return BigInt(`0x${Buffer.from(jwk.n, "base64url").toString("hex")}`);
}

/** DNS-over-HTTPS lookup of `selector._domainkey.domain` (pin the result in the guardian's id). */
export async function fetchDkimModulus({ selector, domain, fetch = globalThis.fetch }) {
  const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${selector}._domainkey.${domain}&type=TXT`, { headers: { accept: "application/dns-json" } });
  const json = await res.json();
  const txt = (json.Answer ?? []).map((a) => a.data.replace(/^"|"$/g, "").replace(/"\s*"/g, "")).join("");
  return modulusFromDkimRecord(txt);
}

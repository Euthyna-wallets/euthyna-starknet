// Byte helpers that run in browsers and in Node (no Buffer), for the modules the console uses.
export const hexToBytes = (hex) => {
  const h = String(hex).replace(/^0x/, "");
  if (h.length % 2) throw new Error("odd hex length");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
};
export const bytesToHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
export const concatBytes = (...parts) => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};
export const bytesToBigInt = (bytes) => BigInt(`0x${bytesToHex(bytes) || "0"}`);
export const bigIntToBytes = (x, n) => hexToBytes(BigInt(x).toString(16).padStart(2 * n, "0"));
export const base64UrlToBytes = (s) => {
  const b64 = String(s).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
export const base64ToBytes = (s) => base64UrlToBytes(s);
export const bytesToBase64 = (bytes) => btoa(String.fromCharCode(...bytes));
export const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));
export const equalBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

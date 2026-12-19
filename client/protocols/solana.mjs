// Solana presets: Jupiter swaps whose output lands in the role's own token accounts, the compute
// budget and associated token accounts they need. Jupiter transactions must be legacy (or v0
// without lookup tables): ask the Jupiter API for `asLegacyTransaction`.
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { allowSolana, budget, eq, oneOf, priced, self } from "../permissions/builder.mjs";
import { base58Decode } from "../mpc.mjs";
import { bytesToHex, concatBytes } from "../bytes.mjs";

export const PROGRAMS = {
  system: "11111111111111111111111111111111",
  token: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
  token2022: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
  ata: "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
  computeBudget: "ComputeBudget111111111111111111111111111111",
  jupiter: "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4",
};
export const MINTS = { USDC: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", SOL: "So11111111111111111111111111111111111111112", USDT: "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB" };

const key = (b58) => BigInt(`0x${bytesToHex(base58Decode(b58).length === 32 ? base58Decode(b58) : new Uint8Array(32))}`);
const keyBytes = (b58) => {
  const b = base58Decode(b58);
  if (b.length === 32) return b;
  const out = new Uint8Array(32);
  out.set(b, 32 - b.length);
  return out;
};
const onCurve = (bytes) => {
  try {
    ed25519.Point.fromBytes(bytes);
    return true;
  } catch {
    return false;
  }
};
/** `findProgramAddress(seeds, program)` -> 32 bytes. */
export function findProgramAddress(seeds, programB58) {
  for (let bump = 255; bump >= 0; bump--) {
    const h = sha256(concatBytes(...seeds, Uint8Array.of(bump), keyBytes(programB58), new TextEncoder().encode("ProgramDerivedAddress")));
    if (!onCurve(h)) return h;
  }
  throw new Error("no program address");
}
/** The associated token account of `owner` for `mint` (both base58). */
export const ata = (owner, mint, tokenProgram = PROGRAMS.token) => findProgramAddress([keyBytes(owner), keyBytes(tokenProgram), keyBytes(mint)], PROGRAMS.ata);
const word = (bytes) => BigInt(`0x${bytesToHex(bytes)}`);
const disc = (name) => bytesToHex(sha256(new TextEncoder().encode(`global:${name}`)).subarray(0, 8));

/** `self`: the role's wallet (base58); `tokensIn` / `tokensOut`: `[{ mint, decimals,
 *  priceMicroUsd? }]` (input amounts charged by mint). */
export function jupiter({ cluster = "solana", self: me, tokensIn, tokensOut }) {
  const selfKey = word(keyBytes(me));
  const inAta = (t) => word(ata(me, t.mint));
  const outAtas = tokensOut.map((t) => word(ata(me, t.mint)));
  const charge = (t) => (t.priceMicroUsd === undefined ? budget(t.decimals) : priced({ priceMicroUsd: t.priceMicroUsd, decimals: t.decimals }));
  const program = key(PROGRAMS.jupiter);
  // in_amount: 19 bytes from the end (in_amount u64, quoted_out u64, slippage u16, fee u8).
  return [
    allowSolana({ cluster, program, prefix: disc("route"), selfKey, label: "Jupiter route", accounts: { 1: self(), 3: oneOf(outAtas), 4: oneOf([...outAtas, program]) }, $or: tokensIn.map((t) => ({ accounts: { 2: eq(inAta(t)) }, data: { [-19]: charge(t) } })) }),
    allowSolana({ cluster, program, prefix: disc("shared_accounts_route"), selfKey, label: "Jupiter shared accounts route", accounts: { 2: self(), 6: oneOf(outAtas) }, $or: tokensIn.map((t) => ({ accounts: { 3: eq(inAta(t)) }, data: { [-19]: charge(t) } })) }),
    allowSolana({ cluster, program: key(PROGRAMS.computeBudget), prefix: "02", selfKey, label: "compute unit limit" }),
    allowSolana({ cluster, program: key(PROGRAMS.computeBudget), prefix: "03", selfKey, label: "compute unit price" }),
    allowSolana({ cluster, program: key(PROGRAMS.ata), prefix: "01", selfKey, label: "create own token account", accounts: { 0: self(), 2: self() } }),
  ];
}
export { disc as anchorDiscriminator };

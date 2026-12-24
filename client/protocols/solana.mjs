// Solana presets: what a role may do on a cluster, read instruction by instruction by the proof
// (program, data prefix, accounts by position, little-endian u64 data fields).
// - every Solana role: its durable nonce (created once from its wallet with a seed, advanced by each
//   transaction: a proof takes longer than a blockhash lives), with the role's wallet as authority;
// - transfers of SOL and tokens to listed wallets (their token accounts), charged to the budget;
// - Jupiter swaps whose output lands in the role's own token accounts, SOL wrapped and unwrapped in
//   its own account. Jupiter transactions must be legacy (or v0 without lookup tables): ask the
//   Jupiter API for `asLegacyTransaction`.
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { allowSolana, bitmask, budget, eq, oneOf, priced, self } from "../permissions/builder.mjs";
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
export const SYSVARS = { recentBlockhashes: "SysvarRecentB1ockHashes11111111111111111111", rent: "SysvarRent111111111111111111111111111111111" };
export const MINTS = { USDC: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", SOL: "So11111111111111111111111111111111111111112", USDT: "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB" };
/** The clusters served, and the tokens known on each (SOL: wrapped SOL's mint, its own coin). */
export const SOLANA_CLUSTERS = ["solana", "solana-devnet"];
export const isSolana = (chain) => SOLANA_CLUSTERS.includes(String(chain));
export const SOLANA_TOKENS = {
  solana: {
    SOL: { address: MINTS.SOL, decimals: 9, feed: "SOL/USD", native: true },
    USDC: { address: MINTS.USDC, decimals: 6, stable: true },
    USDT: { address: MINTS.USDT, decimals: 6, stable: true },
    JUP: { address: "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN", decimals: 6 },
  },
  "solana-devnet": {
    SOL: { address: MINTS.SOL, decimals: 9, feed: "SOL/USD", native: true },
    // Circle's devnet USDC.
    USDC: { address: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU", decimals: 6, stable: true },
  },
};
/** The seed of a role wallet's durable nonce account (`createAccountWithSeed`, base: the wallet). */
export const NONCE_SEED = "euthyna-nonce";
export const NONCE_SPACE = 80;

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function base58Encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let s = "";
  while (n > 0n) {
    s = B58[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b) break;
    s = `1${s}`;
  }
  return s;
}
export const keyBytes = (b58) => {
  const b = base58Decode(b58);
  if (b.length === 32) return b;
  const out = new Uint8Array(32);
  out.set(b, 32 - b.length);
  return out;
};
const key = (b58) => BigInt(`0x${bytesToHex(keyBytes(b58))}`);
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
export const ataAddress = (owner, mint, tokenProgram) => base58Encode(ata(owner, mint, tokenProgram));
/** `createWithSeed(base, seed, owner)`: sha256(base ‖ seed ‖ owner), as the system program derives it. */
export const createWithSeed = (base, seed, owner = PROGRAMS.system) => sha256(concatBytes(keyBytes(base), new TextEncoder().encode(seed), keyBytes(owner)));
/** The durable nonce account of a role's wallet. */
export const nonceAddress = (wallet) => base58Encode(createWithSeed(wallet, NONCE_SEED));
const word = (bytes) => BigInt(`0x${bytesToHex(bytes)}`);
const disc = (name) => bytesToHex(sha256(new TextEncoder().encode(`global:${name}`)).subarray(0, 8));
/** A 32-byte key in instruction data, as four little-endian u64 words at `offset`. */
const keyInData = (b58, offset) => {
  const b = keyBytes(b58);
  const out = {};
  for (let i = 0; i < 4; i++) {
    let v = 0n;
    for (let j = 7; j >= 0; j--) v = v * 256n + BigInt(b[8 * i + j]);
    out[offset + 8 * i] = eq(v);
  }
  return out;
};
const charge = (t) => (t.price === undefined ? budget(t.decimals) : priced({ price: t.price, decimals: t.decimals }));

/** The role's durable nonce: create it once (rent charged at `sol`, the price of SOL), initialize it
 *  with the role's wallet as authority, advance it in each transaction. */
export function nonceRights({ cluster, self: me, sol }) {
  const selfKey = word(keyBytes(me));
  const nonce = key(nonceAddress(me));
  const system = key(PROGRAMS.system);
  // CreateAccountWithSeed: [u32 3][base 32][seed: u64 len + bytes][lamports u64][space u64][owner 32].
  const lamportsAt = 4 + 32 + 8 + NONCE_SEED.length;
  return [
    allowSolana({ cluster, program: system, prefix: "03000000", selfKey, label: "Create its durable nonce", accounts: { 0: self(), 1: eq(nonce) }, data: { [lamportsAt]: priced({ price: sol.price, decimals: 9 }) } }),
    allowSolana({ cluster, program: system, prefix: "06000000", selfKey, label: "Set up its durable nonce", accounts: { 0: eq(nonce) }, data: keyInData(me, 4) }),
    allowSolana({ cluster, program: system, prefix: "04000000", selfKey, label: "Advance its durable nonce", accounts: { 0: eq(nonce), 2: self() } }),
  ];
}

/** SOL and tokens sent to `recipients` (base58 wallets): SOL by system transfers, tokens by
 *  `TransferChecked` from the role's own token account to theirs (created if needed, paid by the
 *  role). `tokens: [{ address (mint), decimals, price?, native? }]` (native: SOL itself). */
export function solanaTransfers({ cluster, self: me, tokens, recipients }) {
  if (!recipients.length) throw new Error("transfer: recipients required");
  const selfKey = word(keyBytes(me));
  const out = [];
  const sol = tokens.find((t) => t.native);
  if (sol) out.push(allowSolana({ cluster, program: key(PROGRAMS.system), prefix: "02000000", selfKey, label: "transfer SOL", accounts: { 0: self(), 1: oneOf(recipients.map(key)) }, data: { 4: priced({ price: sol.price, decimals: 9 }) } }));
  const spl = tokens.filter((t) => !t.native);
  for (const t of spl) {
    out.push(allowSolana({ cluster, program: key(PROGRAMS.token), prefix: "0c", selfKey, label: `transfer ${t.symbol ?? t.address}`, accounts: { 0: eq(word(ata(me, t.address))), 1: eq(key(t.address)), 2: oneOf(recipients.map((r) => word(ata(r, t.address)))), 3: self() }, data: { 1: charge(t) } }));
  }
  if (spl.length) out.push(allowSolana({ cluster, program: key(PROGRAMS.ata), prefix: "01", selfKey, label: "create a recipient's token account", accounts: { 0: self(), 2: oneOf(recipients.map(key)) } }));
  return out;
}

/** `self`: the role's wallet (base58); `tokensIn` / `tokensOut`: `[{ address (mint), decimals,
 *  price? }]` (input amounts charged by mint; `price`: an index in the policy's prices). SOL sold or
 *  bought goes through the role's own wrapped SOL account (wrapped, synced, closed back to it). The
 *  compute budget instructions need no permission: their fee counts in the budget. No platform fee
 *  account: nobody takes a share of the output. */
export function jupiter({ cluster = "solana", self: me, tokensIn, tokensOut }) {
  const mint = (t) => t.mint ?? t.address;
  const selfKey = word(keyBytes(me));
  const inAta = (t) => word(ata(me, mint(t)));
  const outAtas = tokensOut.map((t) => word(ata(me, mint(t))));
  const program = key(PROGRAMS.jupiter);
  const wsol = word(ata(me, MINTS.SOL));
  const usesSol = [...tokensIn, ...tokensOut].some((t) => mint(t) === MINTS.SOL);
  // in_amount: 19 bytes from the end (in_amount u64, quoted_out u64, slippage u16, fee bps u8); the
  // fee byte is the top byte of the last u64: zero.
  const noFee = { [-8]: bitmask({ shift: 56, mask: 0xff, expected: 0 }) };
  return [
    allowSolana({ cluster, program, prefix: disc("route"), selfKey, label: "Jupiter route", accounts: { 1: self(), 3: oneOf(outAtas), 4: oneOf([...outAtas, program]), 6: eq(program) }, data: noFee, $or: tokensIn.map((t) => ({ accounts: { 2: eq(inAta(t)) }, data: { [-19]: charge(t) } })) }),
    allowSolana({ cluster, program, prefix: disc("shared_accounts_route"), selfKey, label: "Jupiter shared accounts route", accounts: { 2: self(), 6: oneOf(outAtas), 9: eq(program) }, data: noFee, $or: tokensIn.map((t) => ({ accounts: { 3: eq(inAta(t)) }, data: { [-19]: charge(t) } })) }),
    allowSolana({ cluster, program: key(PROGRAMS.ata), prefix: "01", selfKey, label: "create own token account", accounts: { 0: self(), 2: self() } }),
    ...(usesSol ? [
      // SOL into its own wrapped SOL account (charged when the route sells it), synced, and closed back.
      allowSolana({ cluster, program: key(PROGRAMS.system), prefix: "02000000", selfKey, label: "wrap SOL", accounts: { 0: self(), 1: eq(wsol) } }),
      allowSolana({ cluster, program: key(PROGRAMS.token), prefix: "11", selfKey, label: "sync wrapped SOL", accounts: { 0: eq(wsol) } }),
      allowSolana({ cluster, program: key(PROGRAMS.token), prefix: "09", selfKey, label: "unwrap SOL", accounts: { 0: eq(wsol), 1: self(), 2: self() } }),
    ] : []),
  ];
}
export { disc as anchorDiscriminator };

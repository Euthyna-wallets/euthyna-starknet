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
import { allowSolana, and, bitmask, budget, eq, oneOf, priced, self } from "../permissions/builder.mjs";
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
    // Orca's devnet USDC (its devnet pools trade it).
    devUSDC: { address: "BRjpCHtyQLNCo8gqRUr8jtdAj5AjPYQaoqbvcZiHok1k", decimals: 6, stable: true },
    mSOL: { address: "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So", decimals: 9 },
  },
};
SOLANA_TOKENS.solana.mSOL = { address: "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So", decimals: 9 };

/** Orca Whirlpools (the same program on mainnet and devnet) and the pools known on each cluster. */
export const ORCA = {
  program: "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc",
  pools: {
    solana: { "Czfq3xZZDmsdGdUyrNLtRhGc47cXcZtLG4crryfu44zE": { mintA: MINTS.SOL, mintB: MINTS.USDC, label: "SOL/USDC" } },
    "solana-devnet": { "3KBZiL2g8C7tiJ32hTv5v3KM7aK9htpqTw4cTXz1HvPt": { mintA: MINTS.SOL, mintB: "BRjpCHtyQLNCo8gqRUr8jtdAj5AjPYQaoqbvcZiHok1k", label: "SOL/devUSDC" } },
  },
};
/** Marinade liquid staking (the same program and state on mainnet and devnet). */
export const MARINADE = { program: "MarBmsSgKXdrN1egZf5sqe1TMai9K1rChYNDJgjq7aD", state: "8szGkuLTAux9XMgZ2vtY39jVSowEcpBfFfD8hXSEqdGC", msolMint: "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So" };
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

/** SOL in the role's own wrapped SOL account: in (not charged: the swap that sells it is), synced,
 *  and closed back to the role's wallet; and the role's own token accounts created. */
export function ownAccountRights({ cluster, self: me, sol = true }) {
  const selfKey = word(keyBytes(me));
  const wsol = word(ata(me, MINTS.SOL));
  return [
    allowSolana({ cluster, program: key(PROGRAMS.ata), prefix: "01", selfKey, label: "create own token account", accounts: { 0: self(), 2: self() } }),
    ...(sol ? [
      allowSolana({ cluster, program: key(PROGRAMS.system), prefix: "02000000", selfKey, label: "wrap SOL", accounts: { 0: self(), 1: eq(wsol) } }),
      allowSolana({ cluster, program: key(PROGRAMS.token), prefix: "11", selfKey, label: "sync wrapped SOL", accounts: { 0: eq(wsol) } }),
      allowSolana({ cluster, program: key(PROGRAMS.token), prefix: "09", selfKey, label: "unwrap SOL", accounts: { 0: eq(wsol), 1: self(), 2: self() } }),
    ] : []),
  ];
}

/** Orca Whirlpools swaps, exact input, on the listed pools: both token accounts are the role's own
 *  (the output can only land there), the amount sold is charged at its token's price.
 *  `pools: [{ address, mintA, mintB }]`; `tokensIn: [{ address (mint), decimals, price? }]`: what may
 *  be sold. Data: [disc][amount u64][threshold u64][sqrt price limit u128][exact input][a to b]. */
export function orca({ cluster, self: me, pools, tokensIn }) {
  const selfKey = word(keyBytes(me));
  const sells = (m) => tokensIn.find((t) => (t.mint ?? t.address) === m);
  const branches = pools.flatMap((pl) => [[pl.mintA, true], [pl.mintB, false]].filter(([m]) => sells(m)).map(([m, aToB]) => ({
    accounts: { 2: eq(key(pl.address)), 3: eq(word(ata(me, pl.mintA))), 5: eq(word(ata(me, pl.mintB))) },
    // Bytes 40 and 41 (bytes 6 and 7 of the u64 at 34): exact input (1), and the direction. Read
    // where the program reads them, from the start: bytes added at the end cannot move them.
    data: { 8: charge(sells(m)), 34: and(bitmask({ shift: 6, mask: 0xff, expected: 1 }), bitmask({ shift: 7, mask: 0xff, expected: aToB ? 1 : 0 })) },
  })));
  if (!branches.length) throw new Error("orca: no pool sells these tokens");
  return [
    allowSolana({ cluster, program: key(ORCA.program), prefix: disc("swap"), selfKey, label: "Orca swap", accounts: { 1: self() }, $or: branches }),
    ...ownAccountRights({ cluster, self: me, sol: pools.some((pl) => pl.mintA === MINTS.SOL || pl.mintB === MINTS.SOL) }),
  ];
}

/** Marinade: SOL staked into mSOL in the role's own account (charged as it leaves), and mSOL unstaked
 *  back to the role's wallet (the pool's fee aside). `sol`: the price of SOL. */
export function marinade({ cluster, self: me, sol }) {
  const selfKey = word(keyBytes(me));
  const state = key(MARINADE.state);
  const msol = word(ata(me, MARINADE.msolMint));
  const program = key(MARINADE.program);
  return [
    allowSolana({ cluster, program, prefix: disc("deposit"), selfKey, label: "Marinade stake", accounts: { 0: eq(state), 6: self(), 7: eq(msol) }, data: { 8: priced({ price: sol.price, decimals: 9 }) } }),
    allowSolana({ cluster, program, prefix: disc("liquid_unstake"), selfKey, label: "Marinade unstake", accounts: { 0: eq(state), 5: eq(msol), 6: self(), 7: self() } }),
    ...ownAccountRights({ cluster, self: me, sol: false }),
  ];
}

/** Jupiter (v6 `route`): direct routes (one AMM) on the AMMs listed here, so that every field the
 *  rules read is where the program reads it, from the start of the data. (Its fields follow the
 *  route plan, a vector: read from the end, bytes added after them would be read instead, while the
 *  program ignores them.) `unit`: the AMMs whose step is its tag alone; `flagged`: one bool after
 *  the tag (the direction). Tags: Jupiter's `Swap` enum, its IDL on chain. */
export const JUPITER = {
  dexes: "Raydium,Raydium CLMM,Raydium CP,Meteora DLMM,Meteora DAMM v2,Whirlpool",
  unit: { Raydium: 7, RaydiumV2: 105, RaydiumCP: 46, RaydiumClmm: 26, RaydiumClmmV2: 40, MeteoraDlmm: 38, MeteoraDammV2: 77 },
  flagged: { Whirlpool: 17 },
};

/** A Jupiter `route` instruction's data, read as the program reads it, or null: one step on a
 *  listed AMM (percent 100, from token 0 to token 1), nothing after the fee byte. */
export function jupiterRoute(data) {
  const d = data instanceof Uint8Array ? data : Uint8Array.from(data);
  const hex = Array.from(d.slice(0, 8), (b) => b.toString(16).padStart(2, "0")).join("");
  if (hex !== disc("route") || d.length < 13) return null;
  const u32 = d[8] | (d[9] << 8) | (d[10] << 16) | (d[11] << 24);
  const tag = d[12];
  const unit = Object.entries(JUPITER.unit).find(([, v]) => v === tag)?.[0];
  const flagged = Object.entries(JUPITER.flagged).find(([, v]) => v === tag)?.[0];
  if (u32 !== 1 || (!unit && !flagged)) return null;
  const at = unit ? 13 : 14;
  if (flagged && d[13] > 1) return null;
  if (d.length !== at + 3 + 19 || d[at] !== 100 || d[at + 1] !== 0 || d[at + 2] !== 1) return null;
  const le = (o, n) => { let v = 0n; for (let j = n - 1; j >= 0; j--) v = v * 256n + BigInt(d[o + j]); return v; };
  const o = at + 3;
  return { dex: unit ?? flagged, inAmount: le(o, 8), quotedOut: le(o + 8, 8), slippageBps: Number(le(o + 16, 2)), feeBps: d[o + 18], inAt: o };
}

/** `self`: the role's wallet (base58); `tokensIn` / `tokensOut`: `[{ address (mint), decimals,
 *  price? }]` (input amounts charged by mint; `price`: an index in the policy's prices). SOL sold or
 *  bought goes through the role's own wrapped SOL account (wrapped, synced, closed back to it). The
 *  compute budget instructions need no permission: their fee counts in the budget. No platform fee
 *  account and a zero fee: nobody takes a share of the output. One permission per step layout. */
export function jupiter({ cluster = "solana", self: me, tokensIn, tokensOut }) {
  const mint = (t) => t.mint ?? t.address;
  const selfKey = word(keyBytes(me));
  const inAta = (t) => word(ata(me, mint(t)));
  const outAtas = tokensOut.map((t) => word(ata(me, mint(t))));
  const program = key(PROGRAMS.jupiter);
  const usesSol = [...tokensIn, ...tokensOut].some((t) => mint(t) === MINTS.SOL);
  const accounts = { 1: self(), 3: oneOf(outAtas), 4: oneOf([...outAtas, program]), 6: eq(program) };
  // The u64 at 8: the plan's length (1), the step's tag, then percent 100 from token 0 to token 1.
  const pack = (bytes) => bytes.reduce((v, b, i) => v | (BigInt(b) << BigInt(8 * i)), 0n);
  const fee = () => bitmask({ shift: 7, mask: 0xff, expected: 0 });
  const tokens = (at) => tokensIn.map((t) => ({ accounts: { 2: eq(inAta(t)) }, data: { [at]: charge(t) } }));
  const unit = Object.values(JUPITER.unit).map((tag) => pack([1, 0, 0, 0, tag, 100, 0, 1]));
  const flagged = Object.values(JUPITER.flagged).flatMap((tag) => [0, 1].map((flag) => pack([1, 0, 0, 0, tag, flag, 100, 0])));
  return [
    // [disc][1 u32][tag][100][0][1] in_amount@16 quoted_out@24 slippage@32 fee@34 (top byte of the u64 at 27).
    allowSolana({ cluster, program, prefix: disc("route"), selfKey, label: "Jupiter route", accounts, data: { 8: oneOf(unit), 27: fee() }, $or: tokens(16) }),
    // [disc][1 u32][tag][flag][100][0] [1]@16 in_amount@17 quoted_out@25 slippage@33 fee@35.
    allowSolana({ cluster, program, prefix: disc("route"), selfKey, label: "Jupiter route (Whirlpool)", accounts, data: { 8: oneOf(flagged), 16: bitmask({ shift: 0, mask: 0xff, expected: 1 }), 28: fee() }, $or: tokens(17) }),
    ...ownAccountRights({ cluster, self: me, sol: usesSol }),
  ];
}
export { disc as anchorDiscriminator };

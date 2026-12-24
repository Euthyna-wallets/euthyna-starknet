// Permissions from ABIs (phase 5, the role editor's engine): write what a role may do in terms of a
// protocol's own function and parameter names, get the hidden policy's permission leaves.
//
//   allowCall({ chainId, target, fn: "function exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params)",
//               where: { params: { tokenIn: oneOf([USDC, WETH]), recipient: self(), amountIn: budget(6) } } })
//
// Conditions (they compose): eq, oneOf, gt, lt, between, self (the role's own wallet), wallets(list)
// (one of the vault's wallets, e.g. on another chain for a bridge), budget(decimals) (charged to the
// rolling budget, a stablecoin), priced({ price, decimals }) (charged at one of the policy's prices),
// bytesEq, maxLength, every, some, bitmask, and, or, none, any. Native value is always charged,
// unless `keepsValue`. Static tuples are flattened; dynamic tuples become MATCHES
// nodes; arrays of static elements take every / some. Unknown names and impossible conditions are
// refused here, before the role is registered.
import { keccak256, parseAbiItem, toFunctionSelector, toHex } from "viem";
import { OP, SOLANA_ACCOUNT, SOLANA_FROM_END, priced as pricedValue } from "../gate.mjs";

// ------------------------------------------------------------------ conditions (a small tree)

const node = (kind, extra = {}) => ({ kind, ...extra });
export const any = () => node("any");
export const eq = (value) => node("eq", { value });
export const oneOf = (values) => {
  if (!values.length) throw new Error("oneOf: empty list");
  return node("oneOf", { values });
};
export const gt = (value) => node("gt", { value });
export const lt = (value) => node("lt", { value });
export const lte = (value) => lt(BigInt(value) + 1n);
export const gte = (value) => gt(BigInt(value) - 1n);
export const between = (min, max) => and(gte(min), lte(max));
export const self = () => node("self");
/** One of `addresses` (the vault's wallets: a bridge's recipient on the destination chain). */
export const wallets = (addresses) => oneOf(addresses);
export const budget = (decimals) => node("budget", { decimals });
/** `price`: an index in the policy's prices. */
export const priced = ({ price, decimals }) => node("priced", { price, decimals });
export const bytesEq = (hex) => node("bytesEq", { hex });
export const maxLength = (n) => node("maxLength", { n });
export const every = (cond) => node("every", { cond });
export const some = (cond) => node("some", { cond });
/** `(value >> 8 * shift) & mask == expected`: `shift` in bytes (0 to 31), as the proof reads it. */
export const bitmask = ({ shift = 0, mask, expected }) => {
  if (!Number.isInteger(shift) || shift < 0 || shift > 31) throw new Error(`bitmask: shift is in bytes, 0 to 31 (${shift})`);
  if (BigInt(mask) >= 1n << 120n || BigInt(expected) >= 1n << 120n || (BigInt(expected) & ~BigInt(mask)) !== 0n) throw new Error("bitmask: mask and expected below 2^120, expected within the mask");
  return node("bitmask", { shift, mask, expected });
};
export const and = (...conds) => node("and", { conds });
export const or = (...conds) => node("or", { conds });
export const none = (...conds) => node("nor", { conds });

const asWord = (v) => {
  if (typeof v === "boolean") return v ? 1n : 0n;
  if (typeof v === "string" && !v.startsWith("0x") && !/^[0-9]+$/.test(v)) throw new Error(`not a word: ${v}`);
  const x = BigInt(v);
  if (x < 0n || x >= 1n << 256n) throw new Error(`out of range: ${v}`);
  return x;
};

// ------------------------------------------------------------------ ABI layout

const isDynamic = (p) => {
  if (p.type === "bytes" || p.type === "string") return true;
  if (/\[\]$/.test(p.type)) return true;
  const fixed = p.type.match(/^(.*)\[(\d+)\]$/);
  if (fixed) return isDynamic({ ...p, type: fixed[1] });
  if (p.type === "tuple") return p.components.some(isDynamic);
  return false;
};
const staticWords = (p) => {
  const fixed = p.type.match(/^(.*)\[(\d+)\]$/);
  if (fixed) return Number(fixed[2]) * staticWords({ ...p, type: fixed[1] });
  if (p.type === "tuple") return p.components.reduce((n, c) => n + staticWords(c), 0);
  return 1;
};
const scalarKind = (type) => {
  if (type === "address") return "address";
  if (type === "bool") return "bool";
  if (/^uint\d*$/.test(type)) return "uint";
  if (/^int\d*$/.test(type)) return "int";
  if (/^bytes\d+$/.test(type)) return "bytesN";
  return null;
};
/** Bits a value of `type` really uses, when contracts may ignore the others. */
const narrowBits = (type) => {
  if (type === "bool") return 1;
  const m = type.match(/^uint(\d+)$/);
  return m && Number(m[1]) < 256 ? Number(m[1]) : null;
};
const hasNone = (c) => c?.kind === "nor" || (c?.conds ?? []).some(hasNone);
/** "None of" on a type narrower than a word: a contract that ignores the unused bits would accept
 *  another way of writing the value refused, so the word itself must be in range. (Addresses are
 *  compared with EQ_ADDRESS, which refuses such words.) */
function inRange(cond, type, name) {
  if (!hasNone(cond) || type === "address") return cond;
  const bits = narrowBits(type);
  if (bits) return and(node("lt", { value: 1n << BigInt(bits) }), cond);
  if (/^(u?int(256)?|bytes32)$/.test(type)) return cond;
  throw new Error(`${name}: "none" is not available on ${type}`);
}

/** Compiles `where` (an object keyed by parameter names) over `params` laid out from word 0. */
function compileFields(params, where, path, out, parent) {
  const names = new Set(params.map((p) => p.name));
  for (const k of Object.keys(where)) if (k !== "$or" && !names.has(k)) throw new Error(`unknown parameter ${[...path, k].join(".")} (have: ${[...names].join(", ")})`);
  if (where.$or) {
    // One of several sets of conditions over the same fields (e.g. a token and how its amount is
    // charged); only the branch taken is charged.
    const o = { op: OP.OR, param: 0, parentRef: parent, id: Symbol([...path, "$or"].join(".")) };
    out.push(o);
    for (const branch of where.$or) {
      const a = { op: OP.AND, param: 0, parentRef: o.id, id: Symbol("branch") };
      out.push(a);
      compileFields(params, branch, path, out, a.id);
    }
  }
  let word = 0;
  for (const p of params) {
    const cond = where[p.name];
    const at = word;
    word += isDynamic(p) ? 1 : staticWords(p);
    if (cond === undefined) continue;
    const name = [...path, p.name].join(".");
    if (p.type === "tuple" && !isDynamic(p)) {
      // Static tuple: its fields are consecutive words.
      if (cond.kind) throw new Error(`${name} is a struct: give conditions per field`);
      const sub = [];
      compileFields(p.components, cond, [...path, p.name], sub, null);
      for (const s of sub) out.push({ ...s, param: s.param + at, parentRef: s.parentRef ?? parent });
      continue;
    }
    if (p.type === "tuple") {
      if (cond.kind) throw new Error(`${name} is a struct: give conditions per field`);
      const m = { op: OP.MATCHES, param: at, parentRef: parent, id: Symbol(name) };
      out.push(m);
      compileFields(p.components, cond, [...path, p.name], out, m.id);
      continue;
    }
    if (/\[\]$/.test(p.type)) {
      const elem = { ...p, type: p.type.slice(0, -2) };
      if (cond.kind === "maxLength") { out.push({ op: OP.LEN_LTE, param: at, value: BigInt(cond.n), parentRef: parent }); continue; }
      if (isDynamic(elem) || elem.type === "tuple") throw new Error(`${name}: arrays of ${elem.type} can only be bounded (maxLength), not read`);
      if (cond.kind !== "every" && cond.kind !== "some") throw new Error(`${name} is an array: use every(...), some(...) or maxLength(n)`);
      const a = { op: cond.kind === "every" ? OP.ARRAY_EVERY : OP.ARRAY_SOME, param: at, parentRef: parent, id: Symbol(name) };
      out.push(a);
      compileScalar(inRange(cond.cond, elem.type, name), scalarKind(elem.type), 0, name, out, a.id);
      continue;
    }
    if (p.type === "bytes" || p.type === "string") {
      if (cond.kind === "bytesEq") out.push({ op: OP.EQ_BYTES, param: at, value: BigInt(keccak256(p.type === "string" && !cond.hex.startsWith("0x") ? toHex(cond.hex) : cond.hex)), parentRef: parent });
      else if (cond.kind === "maxLength") out.push({ op: OP.LEN_LTE, param: at, value: BigInt(cond.n), parentRef: parent });
      else if (cond.kind === "any") continue;
      else throw new Error(`${name} is ${p.type}: use bytesEq(...) or maxLength(n)`);
      continue;
    }
    const kind = scalarKind(p.type);
    if (!kind) throw new Error(`${name}: type ${p.type} not supported`);
    compileScalar(inRange(cond, p.type, name), kind, at, name, out, parent);
  }
}

function compileScalar(cond, kind, param, name, out, parent) {
  const push = (op, value = 0n) => out.push({ op, param, value, parentRef: parent });
  const EQ = kind === "address" ? OP.EQ_ADDRESS : OP.EQ;
  const word = (v) => {
    const x = asWord(v);
    if (kind === "address" && x >> 160n) throw new Error(`${name}: not an address: ${v}`);
    return x;
  };
  switch (cond.kind) {
    case "any":
      return;
    case "eq":
      return push(EQ, word(cond.value));
    case "oneOf": {
      if (cond.values.length === 1) return push(EQ, word(cond.values[0]));
      const o = { op: OP.OR, param: 0, parentRef: parent, id: Symbol(name) };
      out.push(o);
      for (const v of cond.values) out.push({ op: EQ, param, value: word(v), parentRef: o.id });
      return;
    }
    case "gt":
    case "lt":
      if (kind !== "uint" && kind !== "bool") throw new Error(`${name}: ${cond.kind} needs an unsigned integer (is ${kind})`);
      return push(cond.kind === "gt" ? OP.GT : OP.LT, asWord(cond.value));
    case "self":
      if (!["address", "key", "bytesN", "uint"].includes(kind)) throw new Error(`${name}: self() needs an address`);
      return push(OP.EQ_SELF);
    case "budget":
      if (kind !== "uint") throw new Error(`${name}: budget() needs an amount`);
      return push(OP.ALLOWANCE, BigInt(cond.decimals));
    case "priced":
      if (kind !== "uint") throw new Error(`${name}: priced() needs an amount`);
      return push(OP.ALLOWANCE_PRICED, pricedValue(cond));
    case "bitmask":
      return push(OP.BITMASK, (BigInt(cond.shift) << 240n) | (BigInt(cond.mask) << 120n) | BigInt(cond.expected));
    case "and":
    case "or":
    case "nor": {
      const l = { op: { and: OP.AND, or: OP.OR, nor: OP.NOR }[cond.kind], param: 0, parentRef: parent, id: Symbol(name) };
      out.push(l);
      for (const c of cond.conds) compileScalar(c, kind, param, name, out, l.id);
      return;
    }
    default:
      throw new Error(`${name}: ${cond.kind} does not apply to a ${kind}`);
  }
}

/** Flattened Condition list (root AND at 0), or [] when nothing is constrained. */
function flatten(items) {
  if (!items.length) return [];
  const list = [{ parent: 0, op: OP.AND, param: 0, value: 0n }];
  const index = new Map();
  for (const it of items) {
    const parent = it.parentRef ? index.get(it.parentRef) : 0;
    if (parent === undefined) throw new Error("internal: parent before child");
    list.push({ parent, op: it.op, param: it.param, value: it.value ?? 0n });
    if (it.id) index.set(it.id, list.length - 1);
  }
  if (list.length > 64) throw new Error(`too many conditions (${list.length} > 64)`);
  return list;
}

const fnItem = (fn) => (typeof fn === "string" ? parseAbiItem(fn.startsWith("function") ? fn : `function ${fn}`) : fn);

/** An EVM call permission. `fn`: a human-readable signature or an ABI item; `where`: conditions by
 *  parameter name; `maxValue`: native value per call (wei), charged to the budget unless
 *  `keepsValue` (the call gives it back as a token of the wallet: wrapping ETH); `support`: a step
 *  the protocol's other functions need (the role editor keeps it whatever functions are chosen). */
export function allowCall({ chainId, target, fn, where = {}, maxValue = 0n, keepsValue = false, label, support = false }) {
  const item = fnItem(fn);
  const items = [];
  compileFields(item.inputs, where, [], items, null);
  const permission = { kind: "evm", chainId, target, call: "function", selector: Number(BigInt(toFunctionSelector(item))), maxValue: BigInt(maxValue), keepsValue, conditions: flatten(items), label: label ?? `${item.name} on ${target}` };
  // What it was built from (not serialized): the role editor describes it and adds conditions.
  Object.defineProperty(permission, "origin", { value: { chainId, target, fn, where, maxValue, keepsValue, label, support, name: item.name, inputs: item.inputs }, enumerable: false });
  return permission;
}

/** Any function of a contract (no condition possible): use sparingly. */
export const allowAnyCall = ({ chainId, target, maxValue = 0n, label }) => ({ kind: "evm", chainId, target, call: "any", selector: 0, maxValue: BigInt(maxValue), keepsValue: false, conditions: [], label });

/** Sends the chain's coin to `target`, nothing else (no calldata); charged to the budget. */
export const allowTransfer = ({ chainId, target, maxValue = (1n << 128n) - 1n, label }) => ({ kind: "evm", chainId, target, call: "transfer", selector: 0, maxValue: BigInt(maxValue), keepsValue: false, conditions: [], label });

// ------------------------------------------------------------------ EIP-712

const typeString = (types, primary) => {
  const deps = new Set();
  const walk = (t) => {
    for (const f of types[t]) {
      const base = f.type.replace(/\[\d*\]$/, "");
      if (types[base] && !deps.has(base) && base !== primary) {
        deps.add(base);
        walk(base);
      }
    }
  };
  walk(primary);
  const enc = (t) => `${t}(${types[t].map((f) => `${f.type} ${f.name}`).join(",")})`;
  return enc(primary) + [...deps].sort().map(enc).join("");
};

/** A typed-data permission: one domain, one primary type, conditions on its fields by name (as in
 *  `allowCall`, `$or` included). Strings and bytes compare by value (hashed here, as EIP-712 does);
 *  nested structs and arrays are hashes: only `eq(hash)`. */
export function allowTyped({ chainId, domainSeparator, types, primaryType, where = {}, label }) {
  const fields = types[primaryType];
  const kindOf = Object.fromEntries(fields.map((f) => [f.name, f.type]));
  const hashCond = (type, c) => {
    if (type !== "string" && type !== "bytes") return c;
    const h = (v) => BigInt(keccak256(type === "string" ? toHex(v) : v));
    if (c.kind === "eq") return eq(h(c.value));
    if (c.kind === "oneOf") return oneOf(c.values.map(h));
    if (c.kind === "or" || c.kind === "and" || c.kind === "nor") return { ...c, conds: c.conds.map((x) => hashCond(type, x)) };
    throw new Error(`${type} fields: use eq, oneOf or or`);
  };
  const transform = (w) => Object.fromEntries(Object.entries(w).map(([k, c]) => (k === "$or" ? [k, c.map(transform)] : [k, hashCond(kindOf[k], c)])));
  // Every field is one word of encodeData: scalars as they are, the rest as hashes (bytes32).
  const params = fields.map((f) => ({ name: f.name, type: scalarKind(f.type) ? f.type : "bytes32" }));
  const items = [];
  compileFields(params, transform(where), [], items, null);
  return { kind: "typed", chainId, domainSeparator: BigInt(domainSeparator), typeHash: BigInt(keccak256(toHex(typeString(types, primaryType)))), conditions: flatten(items), label: label ?? primaryType };
}

// ------------------------------------------------------------------ Solana

/** One Solana instruction: `program` (32-byte hex or base58 decoded), `prefix` (hex: Anchor
 *  discriminator, SPL tag), conditions on accounts by position (`accounts: { 1: self() }`) and on
 *  little-endian u64 data fields by byte offset (`data: { 8: budget(6) }`). */
export function allowSolana({ cluster, program, prefix, selfKey, accounts = {}, data = {}, $or, label }) {
  // Solana fields as pseudo-parameters: account i is word SOLANA_ACCOUNT + i, data offsets as u64.
  const items = [];
  const branch = (acc, dat, parent) => {
    for (const [pos, cond] of Object.entries(acc)) compileScalar(cond, "key", SOLANA_ACCOUNT + Number(pos), `account ${pos}`, items, parent);
    // `data` keys: a byte offset, or `-n` for the u64 n bytes from the end.
    for (const [offset, cond] of Object.entries(dat)) compileScalar(cond, "uint", Number(offset) < 0 ? SOLANA_FROM_END - Number(offset) : Number(offset), `data@${offset}`, items, parent);
  };
  branch(accounts, data, null);
  if ($or) {
    const o = { op: OP.OR, param: 0, parentRef: null, id: Symbol("$or") };
    items.push(o);
    for (const b of $or) {
      const a = { op: OP.AND, param: 0, parentRef: o.id, id: Symbol("branch") };
      items.push(a);
      branch(b.accounts ?? {}, b.data ?? {}, a.id);
    }
  }
  return { kind: "solana", cluster, program: BigInt(program), dataPrefix: prefix, selfKey: BigInt(selfKey), conditions: flatten(items), label };
}

/** `amountField` charged by token (`tokenField`): `{ $or: [{ token: eq(USDC), amount: budget(6) },
 *  { token: eq(WETH), amount: priced(...) }] }`. `tokens: [{ address, decimals, price? }]` (`price`:
 *  an index in the policy's prices; none: a stablecoin). Also restricts the token to the list. */
export function spend(tokenField, amountField, tokens) {
  return {
    $or: tokens.map((t) => ({
      [tokenField]: eq(t.address),
      [amountField]: t.price === undefined ? budget(t.decimals) : priced({ price: t.price, decimals: t.decimals }),
    })),
  };
}

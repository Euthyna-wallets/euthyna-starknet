// A JavaScript mirror of `cairo/src/conditions.cairo` (check_permission): the role editor shows
// whether a transaction passes, and what it charges, before anything is proved. Tests check it
// against Cairo on shared vectors.
import { keccak256 } from "viem";
import { OP, SOLANA_ACCOUNT, SOLANA_FROM_END } from "../gate.mjs";
import { hexToBytes, bytesToHex } from "../bytes.mjs";

const pow = (b, e) => b ** BigInt(e);
const word = (data, offset) => {
  if (data.length < offset + 32) throw new Error("CALLDATA_TOO_SHORT");
  return BigInt(`0x${bytesToHex(data.subarray(offset, offset + 32))}`);
};
const le64 = (data, offset) => {
  if (data.length < offset + 8) throw new Error("CALLDATA_TOO_SHORT");
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = v * 256n + BigInt(data[offset + i]);
  return v;
};
const toBudget = (amount, decimals) => (decimals >= 6n ? (amount + pow(10n, decimals - 6n) - 1n) / pow(10n, decimals - 6n) : amount * pow(10n, 6n - decimals));

function read(src, param) {
  if (src.kind === "abi") return word(src.data, src.base + 32 * param);
  if (param >= SOLANA_ACCOUNT) {
    const a = src.accounts[param - SOLANA_ACCOUNT];
    if (a === undefined) throw new Error("CALLDATA_TOO_SHORT");
    return a;
  }
  if (param >= SOLANA_FROM_END) {
    const back = param - SOLANA_FROM_END;
    if (back < 8 || src.data.length < back) throw new Error("CALLDATA_TOO_SHORT");
    return le64(src.data, src.data.length - back);
  }
  return le64(src.data, param);
}
function dynamic(src, param) {
  if (src.kind !== "abi") throw new Error("BAD_CONDITIONS");
  const at = src.base + Number(word(src.data, src.base + 32 * param));
  return { at: at + 32, len: Number(word(src.data, at)) };
}
const isLogic = (op) => [OP.AND, OP.OR, OP.NOR, OP.ARRAY_SOME, OP.ARRAY_EVERY, OP.MATCHES].includes(op);

function children(cs, i, op, src, selfWord, element, acc) {
  let anyOk = false;
  let all = true;
  for (let j = i + 1; j < cs.length; j++) {
    if (cs[j].parent !== i) continue;
    const branch = { charged: 0n };
    const ok = evalNode(cs, j, src, selfWord, element, branch);
    if (ok) {
      if (!anyOk || op === OP.AND) acc.charged += branch.charged;
      anyOk = true;
    } else all = false;
    if (op === OP.OR && anyOk) break;
  }
  return op === OP.AND ? all : op === OP.OR ? anyOk : !anyOk;
}

function evalNode(cs, i, src, selfWord, element, acc) {
  const n = cs[i];
  const op = Number(n.op);
  const value = BigInt(n.value ?? 0);
  const param = Number(n.param ?? 0);
  if (op === OP.PASS) return true;
  if (op === OP.AND || op === OP.OR || op === OP.NOR) return children(cs, i, op, src, selfWord, element, acc);
  if (op === OP.MATCHES) {
    if (src.kind !== "abi") throw new Error("BAD_CONDITIONS");
    return children(cs, i, OP.AND, { ...src, base: src.base + Number(word(src.data, src.base + 32 * param)) }, selfWord, element, acc);
  }
  if (op === OP.ARRAY_SOME || op === OP.ARRAY_EVERY) {
    const { at, len } = dynamic(src, param);
    if (len > 64) return false;
    let result = op === OP.ARRAY_EVERY;
    for (let k = 0; k < len; k++) {
      const branch = { charged: 0n };
      const ok = children(cs, i, OP.AND, src, selfWord, word(src.data, at + 32 * k), branch);
      if (op === OP.ARRAY_SOME && ok) { acc.charged += branch.charged; result = true; break; }
      if (op === OP.ARRAY_EVERY) { if (!ok) { result = false; break; } acc.charged += branch.charged; }
    }
    return result;
  }
  if (op === OP.VALUE_LTE) return src.value <= value;
  if (op === OP.VALUE_PRICED) {
    acc.charged += (src.value * value + 10n ** 18n - 1n) / 10n ** 18n;
    return true;
  }
  if (op === OP.EQ_BYTES || op === OP.LEN_LTE) {
    const { at, len } = dynamic(src, param);
    if (op === OP.LEN_LTE) return BigInt(len) <= value;
    return BigInt(keccak256(src.data.subarray(at, at + len))) === value;
  }
  const w = element ?? read(src, param);
  switch (op) {
    case OP.EQ: return w === value;
    case OP.GT: return w > value;
    case OP.LT: return w < value;
    case OP.EQ_SELF: return w === selfWord;
    case OP.BITMASK: {
      const two120 = 1n << 120n;
      const shift = value >> 240n;
      return ((w >> (8n * shift)) & ((value >> 120n) % two120)) === value % two120;
    }
    case OP.ALLOWANCE: acc.charged += toBudget(w, value); return true;
    case OP.ALLOWANCE_PRICED: {
      const unit = pow(10n, value % 256n);
      acc.charged += (w * (value >> 8n) + unit - 1n) / unit;
      return true;
    }
    default: throw new Error("BAD_CONDITIONS");
  }
}

function checkShape(cs) {
  if (cs.length > 64) throw new Error("BAD_CONDITIONS");
  cs.forEach((n, i) => {
    if (i === 0 ? n.parent !== 0 : !(n.parent < i && isLogic(Number(cs[n.parent].op)))) throw new Error("BAD_CONDITIONS");
  });
}

export function evaluate(conditions, src, selfWord) {
  if (!conditions.length) return { ok: true, charged: 0n };
  checkShape(conditions);
  const acc = { charged: 0n };
  try {
    return { ok: evalNode(conditions, 0, src, BigInt(selfWord ?? 0), undefined, acc), charged: acc.charged };
  } catch (e) {
    return { ok: false, error: e.message, charged: 0n };
  }
}

/** Would `tx` ({ chainId, to, value, data }) pass `permission` (evm)? `{ ok, charged, reason }`. */
export function checkCall(permission, tx, selfAddress) {
  if (Number(permission.chainId) !== Number(tx.chainId) || BigInt(permission.target) !== BigInt(tx.to)) return { ok: false, reason: "FUNCTION_NOT_ALLOWED" };
  if (BigInt(tx.value ?? 0) > BigInt(permission.maxValue ?? 0)) return { ok: false, reason: "VALUE_OVER_LIMIT" };
  if (permission.anyFunction) return { ok: true, charged: 0n };
  const data = hexToBytes(tx.data ?? "0x");
  if (data.length < 4 || Number(BigInt(`0x${bytesToHex(data.subarray(0, 4))}`)) !== Number(permission.selector)) return { ok: false, reason: "FUNCTION_NOT_ALLOWED" };
  const r = evaluate(permission.conditions, { kind: "abi", data, base: 4, value: BigInt(tx.value ?? 0) }, BigInt(selfAddress ?? 0));
  return r.ok ? r : { ...r, reason: r.error ?? "PARAMETER_NOT_ALLOWED" };
}

/** Typed data: `encoded` (encodeData hex) against a typed permission. */
export function checkTyped(permission, { domainSeparator, encoded }, selfAddress) {
  if (BigInt(permission.domainSeparator) !== BigInt(domainSeparator)) return { ok: false, reason: "FUNCTION_NOT_ALLOWED" };
  const data = hexToBytes(encoded);
  if (word(data, 0) !== BigInt(permission.typeHash)) return { ok: false, reason: "FUNCTION_NOT_ALLOWED" };
  const r = evaluate(permission.conditions, { kind: "abi", data, base: 32, value: 0n }, BigInt(selfAddress ?? 0));
  return r.ok ? r : { ...r, reason: r.error ?? "PARAMETER_NOT_ALLOWED" };
}

/** One Solana instruction `{ program, accounts (bigint keys), data (hex) }`. */
export function checkSolana(permission, ix) {
  if (BigInt(permission.program) !== BigInt(ix.program)) return { ok: false, reason: "FUNCTION_NOT_ALLOWED" };
  const data = hexToBytes(ix.data);
  const prefix = hexToBytes(permission.dataPrefix ?? "0x");
  if (data.length < prefix.length || prefix.some((b, i) => data[i] !== b)) return { ok: false, reason: "FUNCTION_NOT_ALLOWED" };
  const r = evaluate(permission.conditions, { kind: "solana", data, accounts: ix.accounts.map(BigInt) }, BigInt(permission.selfKey ?? 0));
  return r.ok ? r : { ...r, reason: r.error ?? "PARAMETER_NOT_ALLOWED" };
}

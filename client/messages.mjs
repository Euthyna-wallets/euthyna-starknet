// Messages the account's EVM wallet signs for a dApp (the owners approve them): plain text
// (`personal_sign`) and EIP-712 typed data, read in words before anyone signs. A signature can be
// worth a transaction: permits and orders say who may take what. What cannot be read safely is
// refused.
import { concat, getTypesForEIP712Domain, hashDomain, hashMessage, hashStruct, isAddress, keccak256, toHex } from "viem";

export const PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
export const COW_SETTLEMENT = "0x9008D19f58AAbD9eD0D60971565AA8510560ab41";
const ZERO = "0x0000000000000000000000000000000000000000";
const refuse = (m) => {
  throw new Error(m);
};
const same = (a, b) => typeof a === "string" && isAddress(a, { strict: false }) && a.toLowerCase() === String(b).toLowerCase();
const short = (a) => `${String(a).slice(0, 6)}…${String(a).slice(-4)}`;
const big = (x) => {
  try {
    return BigInt(x);
  } catch {
    return refuse(`not a number: ${String(x).slice(0, 40)}`);
  }
};
const until = (s) => (big(s) === 0n ? "no date given" : big(s) > 253402300799n ? "never expires" : `until ${new Date(Number(big(s)) * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`);

/** `eth_signTypedData_v4`'s JSON, as a string or an object. */
export function parseTypedData(raw) {
  let x = raw;
  if (typeof raw === "string") {
    try {
      x = JSON.parse(raw);
    } catch {
      refuse("the message is not JSON");
    }
  }
  if (!x || typeof x !== "object" || !x.domain || !x.types || typeof x.primaryType !== "string" || !x.message || typeof x.message !== "object") refuse("not an EIP-712 message (domain, types, primaryType, message)");
  if (x.primaryType === "EIP712Domain") refuse("the domain itself is not a message to sign");
  return x;
}

/** The digest `eth_signTypedData_v4` signs, with the domain's fields as the dApp typed them. */
export function typedDataHash(raw) {
  const x = parseTypedData(raw);
  const { EIP712Domain: fields, ...types } = x.types;
  try {
    const domain = hashDomain({ domain: x.domain, types: { EIP712Domain: fields ?? getTypesForEIP712Domain({ domain: x.domain }), ...types } });
    return keccak256(concat(["0x1901", domain, hashStruct({ data: x.message, primaryType: x.primaryType, types })]));
  } catch (e) {
    return refuse(`the message does not match its types (${String(e.message).split("\n")[0]})`);
  }
}

/** `personal_sign`'s message (0x bytes, or a text) -> { hex, text (null when it is not one) }. */
export function personalMessage(message) {
  if (typeof message !== "string") refuse("message: a text, or 0x bytes");
  const hex = /^0x([0-9a-fA-F]{2})*$/.test(message) ? message.toLowerCase() : toHex(message);
  const bytes = Uint8Array.from(hex.slice(2).match(/../g) ?? [], (b) => parseInt(b, 16));
  let text = null;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    /* bytes */
  }
  return { hex, text: text !== null && text.length && !/[\u0000-\u0008\u000e-\u001f]/.test(text) ? text : null };
}

/** What the wallet signs (`{ personal: 0x… }` or `{ typed: {…} }`) -> its hash (0x…, 32 bytes). */
export const messageHash = (m) => (m.typed !== undefined ? typedDataHash(m.typed) : hashMessage({ raw: personalMessage(m.personal).hex }));

/**
 * A message in words: `{ kind, headline, rows: [{ label, value, address? }], warnings }`. Throws
 * what makes it unsafe to sign. `account`: the wallet that signs; `chainId`: where the dApp is;
 * `tokenAt(address)`: { symbol, decimals } or null; `amountOf(raw, token)`: a readable amount.
 */
export function readMessage(m, { account, chainId, tokenAt = () => null, amountOf = (raw, t) => (t ? `${raw} ${t.symbol} (units)` : `${raw} units`) }) {
  if (m.typed === undefined) {
    const { text, hex } = personalMessage(m.personal);
    if (text === null) return { kind: "message", headline: "Signs bytes that are not a text", rows: [{ label: "Bytes", value: hex }], warnings: ["Nobody can tell what these bytes mean: approve only if you know what asks for them."] };
    const site = /^(\S+) wants you to sign in with your Ethereum account/.exec(text)?.[1];
    return { kind: site ? "sign_in" : "message", headline: site ? `Signs in to ${site}` : "Signs a message", rows: [{ label: "Message", value: text }], warnings: site ? [] : ["A signed message can count as your agreement: read it whole."] };
  }
  const x = parseTypedData(m.typed);
  const on = x.domain.chainId === undefined ? null : Number(big(x.domain.chainId));
  if (on !== null && Number(chainId) !== on) refuse(`the message is for network ${on}, not ${chainId}`);
  const contract = String(x.domain.verifyingContract ?? "");
  const v = x.message;
  const ANY = (1n << 160n) - 1n;
  const much = (raw, token) => (big(raw) >= ANY ? `any amount of ${tokenAt(token)?.symbol ?? "this token"}` : amountOf(big(raw), tokenAt(token)));
  const where = isAddress(contract, { strict: false }) ? { label: "Contract", value: x.domain.name ? `${x.domain.name} · ${contract}` : contract, address: contract } : { label: "For", value: String(x.domain.name ?? "an app") };
  const noChain = on === null ? ["This message names no network: the signature could be used on any of them."] : [];
  const takes = "No transaction is needed: with this signature they can take these tokens. Make sure you know them.";
  if (x.primaryType === "Permit" && v.spender !== undefined && v.value !== undefined) {
    if (v.owner !== undefined && !same(v.owner, account)) refuse("a permit for another account than this one");
    return { kind: "permit", headline: `Lets ${short(v.spender)} take ${much(v.value, contract)} from this account`, rows: [{ label: "Who can take it", value: String(v.spender), address: String(v.spender) }, { label: "How much", value: much(v.value, contract) }, { label: "Valid", value: until(v.deadline ?? 0) }, where], warnings: [takes, ...noChain] };
  }
  if (same(contract, PERMIT2) && /^Permit/.test(x.primaryType)) {
    const list = [v.details ?? v.permitted].flat().filter(Boolean);
    const items = list.map((d) => much(d.amount, d.token));
    return { kind: "permit", headline: `Lets ${short(v.spender)} take ${items.join(" and ")} from this account`, rows: [{ label: "Who can take it", value: String(v.spender), address: String(v.spender) }, ...list.map((d, i) => ({ label: tokenAt(d.token)?.symbol ?? "Token", value: `${items[i]}${d.expiration !== undefined ? `, ${until(d.expiration)}` : ""}`, address: String(d.token) })), { label: "Signature valid", value: until(v.sigDeadline ?? v.deadline ?? 0) }, where], warnings: [takes, ...noChain] };
  }
  if (same(contract, COW_SETTLEMENT) && x.primaryType === "Order") {
    if (!same(v.receiver, ZERO) && !same(v.receiver, account)) refuse("an order that pays another address than this account");
    return { kind: "order", headline: `Sells ${much(v.sellAmount, v.sellToken)} for at least ${much(v.buyAmount, v.buyToken)} on CoW Swap`, rows: [{ label: "Sells", value: much(v.sellAmount, v.sellToken), address: String(v.sellToken) }, { label: "Gets at least", value: much(v.buyAmount, v.buyToken), address: String(v.buyToken) }, { label: "Paid to", value: "This account" }, { label: "Valid", value: until(v.validTo ?? 0) }, where], warnings: noChain };
  }
  const flat = (o, path = "") => Object.entries(o).flatMap(([k, y]) => (y && typeof y === "object" && !Array.isArray(y) ? flat(y, `${path}${k}.`) : [{ label: `${path}${k}`, value: typeof y === "object" ? JSON.stringify(y) : String(y) }]));
  return { kind: "typed", headline: `Signs “${x.primaryType}” for ${x.domain.name ?? (contract ? short(contract) : "an app")}`, rows: [where, ...flat(v).slice(0, 40)], warnings: ["Euthyna does not know this kind of message: read every line.", ...noChain] };
}

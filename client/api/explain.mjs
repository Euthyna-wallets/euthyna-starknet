// What a proposal does, in words, for whoever has to approve it: read from the transaction itself
// (its bytes), never from what the asker says about it. A function's name comes from a short list
// of known ones, else from the contract's verified code; a name only the asker gives is said to be
// just that (four bytes are easy to collide: a harmless name can hide another function).
import { decodeFunctionData, formatUnits, maxUint256, parseAbi, parseAbiItem, toFunctionSelector } from "viem";
import { UNISWAP } from "../protocols/evm.mjs";
import { PROTOCOLS } from "./roles.mjs";
import { readable } from "./transactions.mjs";

const lower = (x) => String(x ?? "").toLowerCase();
const short = (a) => `${String(a).slice(0, 6)}…${String(a).slice(-4)}`;
const same = (a, b) => lower(a) === lower(b);
const KNOWN = parseAbi([
  "function transfer(address to,uint256 amount)",
  "function transferFrom(address from,address to,uint256 amount)",
  "function approve(address spender,uint256 amount)",
  "function increaseAllowance(address spender,uint256 amount)",
  "function setApprovalForAll(address operator,bool approved)",
]);
const WETH = parseAbi(["function deposit()", "function withdraw(uint256 amount)"]);
const ROUTER = parseAbi([
  "struct In { address tokenIn; address tokenOut; uint24 fee; address recipient; uint256 amountIn; uint256 amountOutMinimum; uint160 sqrtPriceLimitX96; }",
  "struct Out { address tokenIn; address tokenOut; uint24 fee; address recipient; uint256 amountOut; uint256 amountInMaximum; uint160 sqrtPriceLimitX96; }",
  "function exactInputSingle(In params)", "function exactOutputSingle(Out params)",
]);
const UNLIMITED = maxUint256 / 2n;

const text = (v) => (typeof v === "bigint" ? v.toString() : Array.isArray(v) ? `[${v.map(text).join(", ")}]` : v && typeof v === "object" ? `{ ${Object.entries(v).map(([k, x]) => `${k}: ${text(x)}`).join(", ")} }` : String(v));
/** Arguments one by one, structs opened. */
function flat(inputs, values, path = "") {
  return inputs.flatMap((p, i) => {
    const v = Array.isArray(values) ? values[i] : values?.[p.name];
    const name = `${path}${p.name || `#${i + 1}`}`;
    return p.type === "tuple" ? flat(p.components, v, `${name}.`) : [{ name, type: p.type, value: text(v) }];
  });
}

/**
 * `tx`: { to, value, data }; `chain`: chains.mjs entry; `from`: the wallet; `who(address)`: { name,
 * kind } known on this account (owner, payee, the account itself); `isContract(address)`;
 * `abiOf(address)`: verified ABI ({ verified, name, abi }); `claimed`: the signature the asker gave.
 */
export async function explainTransaction({ tx, chain, from, who = () => null, isContract = async () => null, abiOf = async () => null, claimed = null }) {
  const value = BigInt(tx.value ?? 0);
  const data = tx.data ?? "0x";
  const eth = formatUnits(value, 18);
  const uni = UNISWAP[chain?.id];
  const tokenAt = (a) => Object.values(chain?.tokens ?? {}).find((t) => same(t.address, a)) ?? null;
  const amountOf = (raw, t) => (t ? `${readable(formatUnits(BigInt(raw), t.decimals))} ${t.symbol}` : `${BigInt(raw)} units of an unknown token`);
  /** An address, named as far as we know it. */
  const name = async (a) => {
    if (same(a, from)) return { address: a, name: "this account", kind: "account" };
    const w = who(a);
    if (w) return { address: a, ...w };
    if (uni && same(a, uni.router)) return { address: a, name: "Uniswap", kind: "protocol" };
    const t = tokenAt(a);
    if (t) return { address: a, name: `the ${t.symbol} token`, kind: "token" };
    const code = await isContract(a).catch(() => null);
    return { address: a, name: null, kind: code === null ? "unknown" : code ? "contract" : "wallet" };
  };
  const say = (p) => (p.kind === "account" ? "this account" : p.kind === "owner" ? `${p.name ?? short(p.address)}, an owner of this account` : p.kind === "payee" ? `${p.name} (payee)` : p.name ?? `${short(p.address)}${p.kind === "contract" ? ", a contract" : ""}`);
  const out = (type, headline, more = {}) => ({ type, headline, about: null, rows: [], warnings: [], contract: null, function: null, ...more });

  if (data === "0x") {
    const to = await name(tx.to);
    return out("transfer", `Sends ${readable(eth)} ETH to ${say(to)}`, {
      about: to.kind === "contract" || to.kind === "protocol" || to.kind === "token" ? "A plain ETH transfer, but the recipient is a contract: it may run its own code when it receives it." : "A plain transfer: no contract is called.",
      rows: [{ label: "Amount", value: `${eth} ETH` }, { label: "To", address: tx.to, note: to.kind === "wallet" ? "a wallet" : to.name ?? to.kind }],
      warnings: to.kind === "contract" ? ["Check that this contract is meant to receive ETH: it could be stuck there."] : [],
    });
  }

  const selector = data.slice(0, 10).toLowerCase();
  const target = await name(tx.to);
  const token = tokenAt(tx.to);
  const decode = (abi) => { try { const d = decodeFunctionData({ abi, data }); const item = abi.find((x) => x.type === "function" && x.name === d.functionName && toFunctionSelector(x) === selector); return { name: d.functionName, args: d.args ?? [], item }; } catch { return null; } };
  let source = "known";
  let fn = (uni && same(tx.to, uni.router) && decode(ROUTER)) || (uni && same(tx.to, uni.weth) && decode(WETH)) || decode(KNOWN);
  let verified = null;
  if (!token && !(uni && same(tx.to, uni.router))) verified = await abiOf(tx.to).catch(() => null);
  if (!fn && verified?.abi) { fn = decode(verified.abi); source = "verified"; }
  if (!fn && claimed) { try { const item = parseAbiItem(`function ${claimed.replace(/^function\s+/, "")}`); fn = decode([item]); source = "claimed"; } catch { /* unreadable */ } }
  const contract = { address: tx.to, name: target.name ?? verified?.name ?? null, verified: Boolean(token || target.kind === "protocol" || verified?.verified) };
  const where = target.name ?? verified?.name ?? `the contract ${short(tx.to)}`;
  const withEth = value > 0n ? ` and sends it ${readable(eth)} ETH` : "";
  const base = { contract, function: fn ? { name: fn.name, source, arguments: flat(fn.item.inputs, fn.args) } : null };
  const unknownToken = token ? [] : ["This token is not one Euthyna knows: check its address."];

  if (!fn) {
    return out("unknown_call", `Calls an unknown function of ${where}${withEth}`, { ...base, about: `The contract's code is not public, so nobody can tell what ${selector} does.`, rows: [{ label: "Contract", address: tx.to }, { label: "Data", value: data }], warnings: ["Do not approve this unless you know this contract and expect this call."] });
  }
  if (source === "known") {
    if (fn.name === "transfer") {
      const to = await name(fn.args[0]);
      return out("token_transfer", `Sends ${amountOf(fn.args[1], token)} to ${say(to)}`, { ...base, about: `A token transfer (it calls ${where}).`, rows: [{ label: "Amount", value: amountOf(fn.args[1], token) }, { label: "To", address: fn.args[0], note: to.kind === "wallet" ? "a wallet" : to.name ?? to.kind }, { label: "Token", address: tx.to, note: token?.symbol ?? "unknown token" }], warnings: unknownToken });
    }
    if (fn.name === "approve" || fn.name === "increaseAllowance") {
      const spender = await name(fn.args[0]);
      const all = fn.args[1] >= UNLIMITED;
      const none = fn.args[1] === 0n;
      return out("approval", none ? `Takes back ${say(spender)}'s right to use ${token ? `your ${token.symbol}` : "a token"}` : `Lets ${say(spender)} take ${all ? `any amount of ${token?.symbol ?? "a token"}` : `up to ${amountOf(fn.args[1], token)}`} from this account`, {
        ...base, about: "A token approval: nothing moves now, but the spender can move these tokens later.", rows: [{ label: "Who can take them", address: fn.args[0], note: spender.name ?? spender.kind }, { label: "How much", value: all ? "Unlimited" : amountOf(fn.args[1], token) }, { label: "Token", address: tx.to, note: token?.symbol ?? "unknown token" }],
        warnings: [...(!none && spender.kind !== "protocol" && spender.kind !== "account" ? [`${spender.kind === "wallet" ? "The spender is a plain wallet, not a protocol: this is how most thefts work." : "Make sure you know this spender."}`] : []), ...unknownToken],
      });
    }
    if (fn.name === "transferFrom") {
      const [a, b] = [await name(fn.args[0]), await name(fn.args[1])];
      return out("token_transfer", `Moves ${amountOf(fn.args[2], token)} from ${say(a)} to ${say(b)}`, { ...base, rows: [{ label: "Amount", value: amountOf(fn.args[2], token) }, { label: "From", address: fn.args[0], note: a.name }, { label: "To", address: fn.args[1], note: b.name }, { label: "Token", address: tx.to, note: token?.symbol ?? "unknown token" }], warnings: unknownToken });
    }
    if (fn.name === "setApprovalForAll") {
      const op = await name(fn.args[0]);
      return out("approval", fn.args[1] ? `Lets ${say(op)} move every NFT of ${where}` : `Takes back ${say(op)}'s right to move your NFTs of ${where}`, { ...base, rows: [{ label: "Who", address: fn.args[0], note: op.name }, { label: "Collection", address: tx.to }], warnings: fn.args[1] ? ["It covers the whole collection, now and later."] : [] });
    }
    if (fn.name === "deposit") return out("wrap", `Turns ${readable(eth)} ETH into WETH`, { ...base, about: "WETH is ETH as a token. It stays in this account.", rows: [{ label: "Amount", value: `${eth} ETH` }] });
    if (fn.name === "withdraw") return out("unwrap", `Turns ${readable(formatUnits(fn.args[0], 18))} WETH back into ETH`, { ...base, about: "It stays in this account.", rows: [{ label: "Amount", value: `${formatUnits(fn.args[0], 18)} WETH` }] });
    if (fn.name === "exactInputSingle" || fn.name === "exactOutputSingle") {
      const p = fn.args[0];
      const [tin, tout] = [tokenAt(p.tokenIn), tokenAt(p.tokenOut)];
      const exact = fn.name === "exactInputSingle";
      const [give, get] = exact ? [p.amountIn, p.amountOutMinimum] : [p.amountInMaximum, p.amountOut];
      const to = await name(p.recipient);
      return out("swap", `Swaps ${exact ? "" : "at most "}${amountOf(give, tin)} for ${exact ? "at least " : ""}${amountOf(get, tout)} on Uniswap`, {
        ...base, about: to.kind === "account" ? "What it buys comes back to this account." : null,
        rows: [{ label: exact ? "Sells" : "Sells, at most", value: amountOf(give, tin) }, { label: exact ? "Gets, at least" : "Gets", value: amountOf(get, tout) }, { label: "Goes to", address: p.recipient, note: to.name ?? to.kind }, { label: "Pool fee", value: `${Number(p.fee) / 10_000} %` }],
        warnings: [...(to.kind === "account" ? [] : ["What it buys does not come back to this account."]), ...(exact && get === 0n ? ["No minimum is set: it could get almost nothing."] : [])],
      });
    }
  }
  return out("call", `Calls ${fn.name} on ${where}${withEth}`, {
    ...base, about: source === "verified" ? "The function's name and arguments come from the contract's verified code." : null,
    rows: [{ label: "Contract", address: tx.to, note: contract.name ?? "not verified" }, ...(value > 0n ? [{ label: "ETH sent", value: `${eth} ETH` }] : [])],
    warnings: source === "claimed" ? ["The contract is not verified: this function's name is only what the asker says, it could be another one."] : [],
  });
}

// ------------------------------------------------------------------ why the owners are asked

const list = (xs) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs.at(-1)}`);
/** What a role may do alone, one line per permission. */
export function allowedBy(spec, { chains, payeeName = () => null }) {
  const on = (c) => chains[Number(c)]?.name ?? `chain ${c}`;
  const VERB = { swap: "Swap", lending: "Use", yield: "Use", staking: "Stake with", bridge: "Bridge" };
  return (spec?.permissions ?? []).map((p) => {
    if (p.protocol) {
      const proto = PROTOCOLS.find((x) => x.id === p.protocol);
      const tokens = [...new Set([...(p.params?.tokensIn ?? []), ...(p.params?.tokensOut ?? []), ...(p.params?.tokens ?? [])])];
      const what = VERB[proto?.category] ?? "Use";
      return what === "Swap" ? `Swap ${list(tokens)} on ${proto.name} (${on(p.chain)})` : `${what} ${proto?.name ?? p.protocol}${tokens.length ? ` with ${list(tokens)}` : ""} (${on(p.chain)})`;
    }
    if (p.type === "transfer") return `Send ${list(p.tokens ?? [])} to ${list((p.recipients ?? []).map((r) => payeeName(r) ?? short(r)))} (${on(p.chain)})`;
    return `${p.label ?? (p.function ? p.function.split("(")[0] : "Any function")} on ${short(p.to)} (${on(p.chain)})`;
  });
}
export const budgetOf = (spec) => (spec?.limits?.budget?.amountUsd ? `$${spec.limits.budget.amountUsd} ${Number(spec.limits.budget.periodDays ?? 1) === 1 ? "a day" : `every ${spec.limits.budget.periodDays} days`}` : null);

/** The failed checks of a member's request, in words (`what`: explainTransaction). */
export function whyAsked(checks, what, roleName) {
  return checks.filter((c) => !c.ok).map((c) => {
    if (c.label === "Function allowed") {
      if (what?.type === "transfer") return `The role “${roleName}” has no right to send ETH.`;
      if (what?.type === "token_transfer") return `The role “${roleName}” may not send this token to this address.`;
      if (what?.type === "approval") return `The role “${roleName}” may not give this approval.`;
      return `${what?.function ? `“${what.function.name}”` : "This function"} on ${what?.contract?.name ?? "this contract"} is not in the role “${roleName}”.`;
    }
    if (c.label === "Within the budget") {
      const m = /^\$([\d.,]+) \+ \$([\d.,]+) ≤ \$([\d.,]+)$/.exec(c.detail ?? "");
      return m ? `Over its budget: it would spend $${m[2]}, and $${m[1]} of its $${m[3]} is already used.` : "Over its budget.";
    }
    if (c.label.startsWith("Parameters allowed by ")) return `“${c.label.slice(22)}” is in its role, but not with these values.`;
    const [have, max] = String(c.detail ?? "").split(" ≤ ");
    if (c.label === "ETH sent within the limit") return `It sends ${have} ETH; the role stops at ${max} ETH per transaction.`;
    if (c.label === "Network fee within the limit") return `The network fee could reach ${have} ETH; the role stops at ${max}.`;
    if (c.label === "Chain allowed") return "The role does not cover this network.";
    if (c.label === "Role valid") return "The role has expired.";
    return c.label;
  });
}

// What moved on an account, as people read it: one line per operation. A swap is one line, though it
// takes several transactions; a member's request the owners decided on is one line too.
//   { id, kind: "swap" | "payment" | "call" | "batch", title, status, chain, chainName, by, sell, buy,
//     amount, asset, to, steps: [{ label, status, transactionHash, explorer }], explorer, reason,
//     proposal, chargedUsd, createdAt, doneAt, seconds, starknetTransaction }
//   status: waiting_owners | in_progress | done | refused | rejected | failed | reverted
import { formatUnits } from "viem";
import { UNISWAP } from "../protocols/evm.mjs";
import { CLUSTER_NAMES, explorerOf } from "./solana.mjs";

const lower = (x) => String(x ?? "").toLowerCase();
const short = (a) => (a ? `${String(a).slice(0, 6)}…${String(a).slice(-4)}` : "?");
const fnOf = (d) => d?.function?.name ?? null;

/** Decimal string, trimmed for reading (six significant decimals). */
export function readable(x) {
  const [i, f = ""] = String(x).split(".");
  const lead = f.match(/^0*/)[0].length;
  const cut = f.slice(0, i === "0" ? lead + 6 : 6).replace(/0+$/, "");
  return cut ? `${i}.${cut}` : i;
}

function tokenOf(chain, address) {
  const t = Object.values(chain?.tokens ?? {}).find((x) => lower(x.address) === lower(address));
  return { symbol: t?.symbol ?? short(address), decimals: t?.decimals ?? null };
}
const units = (raw, t) => (t.decimals === null || raw === undefined || raw === null ? null : formatUnits(BigInt(raw), t.decimals));

/** The swap a list of steps makes (ETH when it is wrapped before, or unwrapped after). */
function swapIn(steps, chain) {
  const at = steps.findIndex((s) => fnOf(s.details) === "exactInputSingle" && lower(s.details.to) === lower(UNISWAP[chain?.id]?.router));
  if (at < 0) return null;
  const p = steps[at].details.function.args?.[0];
  if (!p) return null;
  const weth = lower(UNISWAP[chain.id].weth);
  const has = (name) => steps.some((s) => fnOf(s.details) === name && lower(s.details.to) === weth);
  const [tin, tout] = [tokenOf(chain, p.tokenIn), tokenOf(chain, p.tokenOut)];
  const got = steps[at].settled?.transfers?.filter((t) => t.direction === "in" && lower(t.token) === lower(p.tokenOut)).at(-1)?.amountRaw;
  return {
    sell: { symbol: lower(p.tokenIn) === weth && has("deposit") ? "ETH" : tin.symbol, amount: units(p.amountIn, tin) },
    buy: { symbol: lower(p.tokenOut) === weth && has("withdraw") ? "ETH" : tout.symbol, amount: units(got, tout), minimum: units(p.amountOutMinimum, tout) },
  };
}

/** A call that only sends the chain's coin (no data): a payment. -> { amount, asset } or null */
function coinSent(d, chain) {
  if (!d || d.type === "transfer" || (d.data && d.data !== "0x") || d.valueRaw === undefined || BigInt(d.valueRaw) === 0n) return null;
  return { amount: formatUnits(BigInt(d.valueRaw), 18), asset: chain?.symbol ?? "ETH" };
}

const LABEL = { deposit: "Wrap ETH", withdraw: "Unwrap to ETH", approve: "Token approval", exactInputSingle: "Swap", exactOutputSingle: "Swap" };
const stepLabel = (d, chain) => {
  const sent = coinSent(d, chain);
  return d?.type === "transfer" ? `${readable(d.amount)} ${d.asset}` : sent ? `${readable(sent.amount)} ${sent.asset}` : LABEL[fnOf(d)] ?? `${fnOf(d) ?? "call"} on ${tokenOf(chain, d?.to).symbol}`;
};

function describe(steps, chain, nameOf = () => null) {
  const d = steps[0].details ?? {};
  // A Solana swap (Jupiter) is one transaction: what it sold and the least it buys.
  if (d.type === "swap" && d.sell && d.buy) return { kind: "swap", sell: { symbol: d.sell.symbol, amount: d.sell.amount }, buy: { symbol: d.buy.symbol, amount: null, minimum: d.buy.minimum }, title: `${readable(d.sell.amount)} ${d.sell.symbol} → ${d.buy.symbol}` };
  if (d.type === "nonce_setup") return { kind: "call", title: "Durable nonce (set up once)", to: { address: d.nonce ?? null, name: null } };
  const swap = swapIn(steps, chain);
  if (swap) return { kind: "swap", ...swap, title: `${readable(swap.sell.amount ?? "?")} ${swap.sell.symbol} → ${swap.buy.amount ? `${readable(swap.buy.amount)} ` : ""}${swap.buy.symbol}` };
  if (steps.length > 1) return { kind: "batch", title: `${steps.length} transactions` };
  if (d.type === "transfer") return { kind: "payment", amount: d.amount, asset: d.asset, to: { address: d.to, name: d.payee?.name ?? null }, title: `${readable(d.amount)} ${d.asset} to ${d.payee?.name ?? short(d.to)}` };
  const sent = steps.length === 1 ? coinSent(d, chain) : null;
  if (sent) {
    const name = d.payee?.name ?? nameOf(d.to);
    return { kind: "payment", amount: sent.amount, asset: sent.asset, to: { address: d.to, name }, title: `${readable(sent.amount)} ${sent.asset} to ${name ?? short(d.to)}` };
  }
  return { kind: "call", title: stepLabel(d, chain), to: { address: d.to ?? null, name: null } };
}

function statusOf(steps) {
  const all = steps.map((s) => s.status);
  for (const s of ["failed", "refused", "rejected"]) if (all.includes(s)) return s;
  if (steps.some((s) => s.settled?.status === "reverted")) return "reverted";
  if (all.includes("awaiting_approval")) return "waiting_owners";
  if (steps.every((s) => s.settled?.status === "success")) return "done";
  return "in_progress";
}

/** `requests`, `members`: of the vault; `payments`: the owners' signed proposals (proposalView);
 *  `nameOf(address)`: an owner's or a payee's name. */
export function transactionsOf({ requests, members, payments, chains, nameOf = () => null }) {
  const who = new Map(members.map((m) => [m.id, { id: m.id, name: m.name, kind: m.kind }]));
  const groups = new Map();
  for (const r of requests) {
    if (r.status === "awaiting_signature") continue; // not sent yet
    const key = r.batch?.id ?? r.id;
    groups.set(key, [...(groups.get(key) ?? []), r]);
  }
  const out = [];
  for (const [id, list] of groups) {
    const steps = list.sort((a, b) => (a.batch?.index ?? 0) - (b.batch?.index ?? 0));
    const cluster = steps[0].solana?.cluster ?? null;
    const chain = cluster ? { id: cluster, name: CLUSTER_NAMES[cluster] ?? cluster } : chains[Number(steps[0].transaction?.chainId)];
    const status = statusOf(steps);
    const doneAt = steps.map((s) => s.settled?.at).filter(Boolean).sort().at(-1) ?? null;
    const link = (s) => (!s.transactionHash ? null : cluster ? explorerOf(cluster, s.transactionHash) : chain?.explorer ? `${chain.explorer}/tx/${s.transactionHash}` : null);
    const what = describe(steps, chain);
    const main = steps.find((s) => LABEL[fnOf(s.details)] === "Swap") ?? steps.at(-1);
    out.push({
      id, ...what, status, chain: chain?.id ?? null, chainName: chain?.name ?? null, by: who.get(steps[0].memberId) ?? { id: steps[0].memberId, name: "Member", kind: "agent" },
      steps: steps.map((s) => ({ label: stepLabel(s.details, chain), status: s.settled?.status === "success" ? "done" : s.settled?.status ?? s.status, transactionHash: s.transactionHash ?? null, explorer: link(s) })),
      explorer: link(main), reason: steps.find((s) => s.reason)?.reason ?? null, note: steps[0].note ?? null,
      proposal: steps.find((s) => s.proposalId)?.proposalId ?? null, chargedUsd: steps.reduce((n, s) => n + Number(s.chargedUsd ?? 0), 0).toString(),
      createdAt: steps[0].createdAt, doneAt: status === "done" ? doneAt : null, seconds: status === "done" && doneAt ? Math.round((Date.parse(doneAt) - Date.parse(steps[0].createdAt)) / 1000) : null,
      starknetTransaction: steps[0].starknetTransaction ?? null,
    });
  }
  const mine = new Set(requests.map((r) => r.proposalId).filter(Boolean));
  for (const p of payments) {
    if (!p.transaction || mine.has(p.id) || ["cancelled", "stale"].includes(p.status)) continue;
    const chain = chains[Number(p.transaction.chainId)];
    const status = p.status === "pending" ? "waiting_owners" : p.status === "failed" || p.result?.status === "broadcast_failed" ? "failed" : p.result?.transactionHash ? "done" : "in_progress";
    out.push({
      id: `proposal_${p.id}`, ...describe([{ details: p.details ?? {} }], chain, nameOf), status, app: p.details?.app ?? null, chain: chain?.id ?? null, chainName: chain?.name ?? null, by: { id: null, name: "Owners", kind: "owners" },
      steps: [{ label: stepLabel(p.details ?? {}, chain), status, transactionHash: p.result?.transactionHash ?? null, explorer: p.result?.explorer ?? null }],
      explorer: p.result?.explorer ?? null, reason: p.error ?? p.result?.error ?? null, note: p.note, proposal: p.id, chargedUsd: null,
      createdAt: p.createdAt, doneAt: null, seconds: null, starknetTransaction: p.starknetTransaction,
    });
  }
  return out; // the API lists them latest first
}

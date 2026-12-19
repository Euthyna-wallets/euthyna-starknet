// What an observer can do with public data (Starknet events, destination-chain transactions), as
// code: each attack returns the links it finds. The tests run them on simulated activity of an
// organisation with and without the phase-3 rules; `scripts/attack_live.mjs` runs them on Sepolia.

/** Timing: a destination transaction broadcast within `windowMs` after a batch publication is
 *  linked to it; returns, per broadcast, the candidate publications. A link is "sure" when one
 *  publication holds one real payment and only one broadcast follows it. */
export function linkByTiming(publications, broadcasts, { windowMs = 120_000 } = {}) {
  return broadcasts.map((b) => ({
    tx: b.tx,
    candidates: publications.filter((p) => b.atMs >= p.atMs && b.atMs - p.atMs <= windowMs).map((p) => p.id),
  }));
}

/** Share of broadcasts whose publication the timing attack pins down (exactly one candidate
 *  publication with exactly one entry). */
export function timingPrecision(publications, broadcasts, opts) {
  const sizes = new Map(publications.map((p) => [p.id, p.entries]));
  const links = linkByTiming(publications, broadcasts, opts);
  const sure = links.filter((l) => l.candidates.length === 1 && sizes.get(l.candidates[0]) === 1);
  return broadcasts.length ? sure.length / broadcasts.length : 0;
}

/** Funding graph: wallets linked when one funded the other (directly). Returns clusters of size > 1. */
export function linkByFunding(transfers) {
  const parent = new Map();
  const find = (x) => {
    while (parent.get(x) !== x) x = parent.get(x);
    return x;
  };
  const add = (x) => parent.has(x) || parent.set(x, x);
  for (const { from, to } of transfers) {
    add(from);
    add(to);
    parent.set(find(from), find(to));
  }
  const groups = new Map();
  for (const x of parent.keys()) {
    const r = find(x);
    groups.set(r, [...(groups.get(r) ?? []), x]);
  }
  return [...groups.values()].filter((g) => g.length > 1);
}

/** Amounts: a transfer whose amount equals exactly an earlier one with a rare value links the two
 *  recipients (e.g. "fund 1.2345 then spend 1.2345"). Returns pairs. */
export function linkByAmount(transfers, { rareBelow = 2 } = {}) {
  const byAmount = new Map();
  for (const t of transfers) byAmount.set(String(t.amount), [...(byAmount.get(String(t.amount)) ?? []), t]);
  const pairs = [];
  for (const [amount, list] of byAmount) {
    if (list.length !== 2 || list.length > rareBelow) continue;
    if (/^(1|2|5)0*$/.test(amount)) continue; // round denominations are everybody's
    pairs.push([list[0].to, list[1].from]);
  }
  return pairs;
}

/** Fingerprint: transactions grouped by their fee/gas parameters; a group of one is identifying. */
export function linkByParameters(txs) {
  const groups = new Map();
  for (const t of txs) {
    const k = [t.gas, t.maxFeePerGas, t.maxPriorityFeePerGas, t.accessList?.length ?? 0].join("/");
    groups.set(k, [...(groups.get(k) ?? []), t.tx]);
  }
  return [...groups.values()];
}

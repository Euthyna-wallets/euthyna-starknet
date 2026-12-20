// Gas, nothing fixed: amounts come from the node's estimate when it gives one, otherwise from what
// the same call used last time (its receipt), and double when a transaction runs out; prices follow
// the latest block. The first guess for a call never seen is only a starting point.
const OUT_OF_GAS = /out of gas|insufficient max|max_amount|exceed|Insufficient (max )?L2|L2Gas|l2_gas/i;

export function gasPlanner({ fetchBlock, estimate = null, log = () => {} }) {
  const used = new Map(); // key -> { l2, l1Data }
  const up = (x, pct) => (BigInt(x) * BigInt(100 + pct)) / 100n;
  async function prices() {
    const b = await fetchBlock();
    // Prices move between the estimate and the block: room above the current ones, no floor.
    return {
      l1: up(b.l1_gas_price?.price_in_fri ?? 1, 100),
      l2: up(b.l2_gas_price.price_in_fri, 50),
      l1Data: up(b.l1_data_gas_price?.price_in_fri ?? 1, 100),
    };
  }
  async function amounts(key, calls, extra) {
    if (estimate) {
      try {
        const e = await estimate(calls, extra);
        return { l2: up(e.l2_gas_consumed ?? e.l2Gas, 50), l1Data: up((e.l1_data_gas_consumed ?? e.l1DataGas ?? 0) || 1, 50), from: "estimate" };
      } catch (err) {
        log(`gas estimate for ${key}: ${String(err.message).slice(0, 120)}`);
      }
    }
    const last = used.get(key);
    if (last) return { l2: up(last.l2, 50), l1Data: up(last.l1Data || 1, 50), from: "last use" };
    return { l2: 100_000_000n, l1Data: 10_000n, from: "first guess" };
  }
  /** Sends with `submit(resourceBounds)`, which returns { transactionHash, receipt }. */
  async function send(key, calls, extra, submit) {
    let a = await amounts(key, calls, extra);
    for (let attempt = 0; ; attempt++) {
      const p = await prices();
      const resourceBounds = { l1_gas: { max_amount: 0n, max_price_per_unit: p.l1 }, l2_gas: { max_amount: a.l2, max_price_per_unit: p.l2 }, l1_data_gas: { max_amount: a.l1Data, max_price_per_unit: p.l1Data } };
      try {
        const out = await submit(resourceBounds);
        const r = out.receipt?.execution_resources;
        if (r?.l2_gas) used.set(key, { l2: BigInt(r.l2_gas), l1Data: BigInt(r.l1_data_gas ?? 0) });
        return out;
      } catch (err) {
        if (attempt >= 6 || !OUT_OF_GAS.test(String(err.message))) throw err;
        a = { l2: a.l2 * 2n, l1Data: a.l1Data * 2n, from: "doubled" };
        log(`${key}: out of gas, again with ${a.l2} L2 gas`);
      }
    }
  }
  /** The virtual transaction a proof runs: its L2 gas cap grows when the run needs more. */
  async function prove(key, run) {
    let cap = used.get(`virtual:${key}`)?.l2 ?? 1_000_000_000n;
    for (let attempt = 0; ; attempt++) {
      try {
        const out = await run(cap);
        return out;
      } catch (err) {
        if (attempt >= 4 || !OUT_OF_GAS.test(String(err.message))) throw err;
        cap *= 4n;
        used.set(`virtual:${key}`, { l2: cap, l1Data: 0n });
        log(`${key}: the proved run needs more gas, cap ${cap}`);
      }
    }
  }
  return { send, prove, prices, used };
}

export const virtualBounds = (l2) => ({ l1_gas: { max_amount: "0x0", max_price_per_unit: "0x0" }, l2_gas: { max_amount: `0x${BigInt(l2).toString(16)}`, max_price_per_unit: "0x0" }, l1_data_gas: { max_amount: "0x0", max_price_per_unit: "0x0" } });

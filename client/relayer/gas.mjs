// Gas, nothing fixed: amounts come from what the same call used last time (its receipt), the first
// time from the node's estimate, and double when a transaction runs out; prices follow
// the latest block. The first guess for a call never seen is only a starting point.

/** What went wrong, without the transaction an RPC error repeats (its fields name every gas bound). */
export function reasonOf(err) {
  const b = err?.baseError ?? err?.cause?.baseError;
  if (b) return `${b.message ?? ""}${b.data === undefined ? "" : ` ${typeof b.data === "string" ? b.data : JSON.stringify(b.data)}`}`.slice(0, 1500);
  const m = String(err?.message ?? err);
  const at = m.startsWith("RPC:") ? m.lastIndexOf("\n\n") : -1; // starknet.js: params, a blank line, the error
  return (at > 0 ? m.slice(at).trim() : m).slice(0, 1500);
}
/** Only an amount of gas that was too small: anything else must surface as it is. */
const GAS = "(l1[ _]?data[ _]?|l1[ _]?|l2[ _]?)?gas";
const TOO_SMALL = [`out of ${GAS}`, `(insufficient|not enough|too low)[^.]{0,40}\\b${GAS}`, `\\bmax(imum)? ${GAS}[^.]{0,40}(too (low|small)|lower|less|smaller|exceeded)`, `exceed\\w*[^.]{0,30}\\b${GAS}[ _]?(limit|bound|amount)`].map((x) => new RegExp(x, "i"));
export const ranOut = (err) => { const r = reasonOf(err); return !/balance/i.test(r) && TOO_SMALL.some((x) => x.test(r)); };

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
    // A call already seen needs about the same again: no estimate to wait for.
    const last = used.get(key);
    if (last) return { l2: up(last.l2, 50), l1Data: up(last.l1Data || 1, 50), from: "last use" };
    if (estimate) {
      try {
        const e = await estimate(calls, extra);
        return { l2: up(e.l2_gas_consumed ?? e.l2Gas, 50), l1Data: up((e.l1_data_gas_consumed ?? e.l1DataGas ?? 0) || 1, 50), from: "estimate" };
      } catch (err) {
        log(`gas estimate for ${key}: ${reasonOf(err).slice(0, 300)}`);
      }
    }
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
        if (attempt >= 6 || !ranOut(err)) {
          const reason = reasonOf(err);
          log(`${key}: refused with ${a.l2} L2 gas (${a.from}): ${reason}`);
          throw Object.assign(new Error(reason, { cause: err }), { reason });
        }
        a = { l2: a.l2 * 2n, l1Data: a.l1Data * 2n, from: "doubled" };
        log(`${key}: ${reasonOf(err).slice(0, 160)}; again with ${a.l2} L2 gas`);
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
        if (attempt >= 4 || !ranOut(err)) throw err;
        cap *= 4n;
        used.set(`virtual:${key}`, { l2: cap, l1Data: 0n });
        log(`${key}: the proved run needs more gas, cap ${cap}`);
      }
    }
  }
  return { send, prove, prices, used };
}

export const virtualBounds = (l2) => ({ l1_gas: { max_amount: "0x0", max_price_per_unit: "0x0" }, l2_gas: { max_amount: `0x${BigInt(l2).toString(16)}`, max_price_per_unit: "0x0" }, l1_data_gas: { max_amount: "0x0", max_price_per_unit: "0x0" } });

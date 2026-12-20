import assert from "node:assert/strict";
import test from "node:test";
import { gasPlanner } from "../relayer/gas.mjs";

const block = async () => ({ l1_gas_price: { price_in_fri: "100" }, l2_gas_price: { price_in_fri: "10" }, l1_data_gas_price: { price_in_fri: "4" } });

test("gas follows the estimate, then what the call used, and doubles when it runs out", async () => {
  const seen = [];
  let estimateWorks = true;
  const g = gasPlanner({ fetchBlock: block, estimate: async () => { if (!estimateWorks) throw new Error("no estimate"); return { l2_gas_consumed: 1000n, l1_data_gas_consumed: 100n }; } });
  const ok = (used) => async (b) => { seen.push(b); return { transactionHash: "0x1", receipt: { execution_resources: { l2_gas: used, l1_data_gas: 50 } } }; };
  await g.send("k", [], {}, ok(2000));
  assert.equal(seen[0].l2_gas.max_amount, 1500n);
  assert.equal(seen[0].l2_gas.max_price_per_unit, 15n);
  assert.equal(seen[0].l1_data_gas.max_price_per_unit, 8n);
  estimateWorks = false;
  await g.send("k", [], {}, ok(2000));
  assert.equal(seen[1].l2_gas.max_amount, 3000n); // 1.5 × what it used
  let tries = 0;
  await g.send("k", [], {}, async (b) => { seen.push(b); if (tries++ < 2) throw new Error("Out of gas"); return { transactionHash: "0x2", receipt: {} }; });
  assert.deepEqual(seen.slice(2).map((b) => b.l2_gas.max_amount), [3000n, 6000n, 12000n]);
  await assert.rejects(g.send("k", [], {}, async () => { throw new Error("nonce too low"); }), /nonce/);
  let caps = [];
  await g.prove("p", async (cap) => { caps.push(cap); if (caps.length < 2) throw new Error("Out of gas in the run"); return 1; });
  assert.deepEqual(caps, [1_000_000_000n, 4_000_000_000n]);
});

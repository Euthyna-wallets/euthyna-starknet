import assert from "node:assert/strict";
import test from "node:test";
import { gasPlanner, ranOut, reasonOf } from "../relayer/gas.mjs";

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

test("only a real lack of gas is retried: an RPC error repeats the transaction, gas bounds included", async () => {
  const params = 'RPC: starknet_addInvokeTransaction with params {\n  "invoke_transaction": { "resource_bounds": { "l2_gas": { "max_amount": "0x1", "max_price_per_unit": "0x2" } } }\n}\n\n';
  const rpc = (code, message, data) => Object.assign(new Error(`${params} ${code}: ${message}: ${JSON.stringify(data)}`), { baseError: { code, message, data } });
  const proof = rpc(69, "The proof field in the invoke v3 transaction is invalid");
  assert.equal(ranOut(proof), false);
  assert.equal(reasonOf(proof), "The proof field in the invoke v3 transaction is invalid");
  assert.equal(ranOut(Object.assign(new Error(`${params} 69: The proof field is invalid`))), false); // no structured error: its last part
  assert.equal(ranOut(rpc(54, "Account balance is smaller than the transaction's maximal fee", "l2_gas max_amount exceeds balance")), false);
  assert.equal(ranOut(new Error("reverted: Transaction execution error: Out of gas")), true);
  assert.equal(ranOut(rpc(53, "The transaction's resources don't cover validation or the minimal transaction fee", "Max L2Gas amount (100) is lower than the minimal gas amount: 200")), true);
  let sent = 0;
  const logs = [];
  const g = gasPlanner({ fetchBlock: block, log: (m) => logs.push(m) });
  await assert.rejects(g.send("publish", [], {}, async () => { sent++; throw proof; }), /^Error: The proof field/);
  assert.equal(sent, 1);
  assert.match(logs.at(-1), /refused with .* The proof field/);
  let runs = 0;
  await assert.rejects(g.prove("p", async () => { runs++; throw proof; }), /proof field/);
  assert.equal(runs, 1);
});

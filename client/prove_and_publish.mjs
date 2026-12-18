// Agent side: proves the gate's virtual `authorize` with a StarkWare transaction prover, then
// publishes the authorization on Starknet (any funded account can submit it).
//
//   PROVER_URL=http://localhost:3000 STARKNET_RPC=... GATE=0x... AGENT_ID=... AGENT_KEY=0x...
//   SUBMITTER_ADDRESS=0x... SUBMITTER_KEY=0x... node prove_and_publish.mjs request.json
//
// request.json = { "tx": {...}, "policy": {...}, "budget": { "note": {...}, "epoch": 0 }, "stateBlocks": [] }
// (shapes in scripts/vectors.mjs). The script prints the next budget note to keep for next time.
// Prover: ghcr.io/starkware-libs/starknet-privacy/transaction-prover:PRIVACY-0.14.4-RC.2
//         (README: starkware-libs/sequencer crates/starknet_transaction_prover)
import fs from "node:fs";
import { Account, RpcProvider, num } from "starknet";
import {
  authorizeCalldata,
  AUTHORIZE_SELECTOR,
  budgetNoteCommitment,
  budgetNullifier,
  nextBudgetNote,
  randomSalt,
  ethSigningHash,
} from "./gate.mjs";

const env = (k) => {
  if (!process.env[k]) throw new Error(`missing ${k}`);
  return process.env[k];
};
const hex = (v) => num.toHex(v);
const request = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const provider = new RpcProvider({ nodeUrl: env("STARKNET_RPC") });
const chainId = await provider.getChainId();
const gate = env("GATE");

const agentId = env("AGENT_ID");
const period = BigInt(request.policy.budget?.period ?? 0);
const newSalt = randomSalt();
const budget = period ? { note: request.budget.note, newSalt } : undefined;
const { payloadHash, calldata } = authorizeCalldata({
  chainId,
  gate,
  agentId,
  tx: request.tx,
  policy: request.policy,
  budget,
  stateBlocks: request.stateBlocks ?? [],
  agentPrivateKey: env("AGENT_KEY"),
});
// Budget amount: what the gate counts (ERC-20 transfers of tokens flagged counts_in_budget).
let nullifier = 0n;
let newNote = 0n;
let next;
if (period) {
  const epoch = BigInt(request.budget.epoch ?? 0);
  next = nextBudgetNote({
    note: request.budget.note,
    period,
    limit: request.policy.budget.limit,
    amount: BigInt(request.budgetAmount),
    now: BigInt((await provider.getBlock("latest")).timestamp),
    newSalt,
  });
  nullifier = budgetNullifier({ gate, agentId, salt: request.budget.note.salt });
  newNote = budgetNoteCommitment({ gate, agentId, epoch, note: next });
}
if (payloadHash !== ethSigningHash(request.tx)) throw new Error("hash mismatch");

// Virtual transaction: the gate is the "account"; zero prices, as the prover requires.
const executeCalldata = [1n, BigInt(gate), AUTHORIZE_SELECTOR, BigInt(calldata.length), ...calldata];
const latest = await provider.getBlockNumber();
const provingBlock = latest - 10;
const virtualTx = {
  type: "INVOKE",
  version: "0x3",
  sender_address: gate,
  calldata: executeCalldata.map(hex),
  signature: [],
  nonce: "0x0",
  resource_bounds: {
    l1_gas: { max_amount: "0x0", max_price_per_unit: "0x0" },
    l2_gas: { max_amount: "0x5f5e100", max_price_per_unit: "0x0" },
    l1_data_gas: { max_amount: "0x0", max_price_per_unit: "0x0" },
  },
  tip: "0x0",
  paymaster_data: [],
  account_deployment_data: [],
  nonce_data_availability_mode: "L1",
  fee_data_availability_mode: "L1",
};
const t0 = Date.now();
const res = await fetch(env("PROVER_URL"), {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "starknet_proveTransaction",
    params: { block_id: { block_number: provingBlock }, transaction: virtualTx },
  }),
});
const body = await res.json();
if (body.error) throw new Error(`prover: ${JSON.stringify(body.error)}`);
const { proof, proof_facts: proofFacts, l2_to_l1_messages: messages } = body.result;
console.log(`proved in ${((Date.now() - t0) / 1000).toFixed(1)} s, ${messages.length} message(s)`);

const submitter = new Account({ provider, address: env("SUBMITTER_ADDRESS"), signer: env("SUBMITTER_KEY") });
const MASK128 = (1n << 128n) - 1n;
const { transaction_hash } = await submitter.execute(
  {
    contractAddress: gate,
    entrypoint: "publish",
    calldata: [hex(BigInt(agentId)), hex(BigInt(request.tx.chainId)), hex(payloadHash & MASK128), hex(payloadHash >> 128n), hex(nullifier), hex(newNote)],
  },
  { tip: 0n, proof, proofFacts },
);
console.log("publish tx:", transaction_hash);
const receipt = await provider.waitForTransaction(transaction_hash);
console.log("status:", receipt.isSuccess() ? "SUCCESS" : "REVERTED", "| authorized hash:", hex(payloadHash));
if (next) console.log("keep this budget note:", JSON.stringify(next, (k, v) => (typeof v === "bigint" ? v.toString() : v)));

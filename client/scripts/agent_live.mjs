// Live: an AI agent pays on Base Sepolia within its hidden rules, with a real STARK proof.
//   docker run -d -p 3000:3000 -e RPC_URL=<sepolia rpc> -e CHAIN_ID=SN_SEPOLIA \
//     ghcr.io/starkware-libs/starknet-privacy/transaction-prover:PRIVACY-0.14.4-RC.2
//   node scripts/agent_live.mjs register   (the vault registers the agent: only the policy commitment goes on chain)
//   node scripts/agent_live.mjs pay        (prove `authorize` off chain, publish, relayer -> NEAR -> Base)
// Uses the Sepolia vault v1 (owner: the deployer's Starknet account), its gate and the locked arm
// signer-v2; the agent spends from the vault wallet "evm/ops".
import fs from "node:fs";
import nodeHttp from "node:http";
import os from "node:os";
import path from "node:path";
import { ec, hash, num } from "starknet";
import { createPublicClient, http } from "viem";
import * as g from "../gate.mjs";
import { Relayer, evmTxHash } from "../relayer/core.mjs";
import { makeAdapters } from "../relayer/adapters.mjs";
import * as v from "../vault.mjs";
import { walletSeed } from "./seed.mjs";

const DIR = path.join(os.homedir(), ".starknet-credentials");
const stateFile = path.join(DIR, "sepolia-euthyna.json");
const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, null, 2), { mode: 0o600 });
const RPC = process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia";
const PROVER = process.env.PROVER_URL ?? "http://localhost:3000";
const BASE_RPC = "https://sepolia.base.org";
// The agent's wallet secret (legacy per-vault gate: the secret is public in its record).
const CHAIN = 84532;
const ROLE_WALLET = v.walletSecret({ seed: walletSeed(state, save), chain: CHAIN, index: 0 });
const walletPathOf = (chain) => v.walletPath({ vault: state.vault, walletSecret: ROLE_WALLET, domain: 0n, chain });
const base = createPublicClient({ transport: http(BASE_RPC) });
const jsonBig = (o) => JSON.parse(JSON.stringify(o, (_, v) => (typeof v === "bigint" ? `${v}n` : v)), (_, v) => (typeof v === "string" && /^\d+n$/.test(v) ? BigInt(v.slice(0, -1)) : v));

const adapters = await makeAdapters({ ...process.env, NEAR_ACCOUNT: "euthyna-sn-relay-470256.testnet", NEAR_SIGNER: "signer-v2.euthyna-sn-relay-470256.testnet", EVM_RPC_84532: BASE_RPC, STARKNET_RPC: RPC, INVOKE_GAS: process.env.INVOKE_GAS ?? "120000000" });
const relayer = new Relayer({ ...adapters, hub: state.hub, log: (m) => console.log("  relayer:", m) });
const wallet = (await adapters.near.wallet(walletPathOf(CHAIN))).address;

const [cmd] = process.argv.slice(2);

if (cmd === "register") {
  const agentKey = `0x${Buffer.from(crypto.getRandomValues(new Uint8Array(31))).toString("hex")}`;
  const agentId = g.randomSalt();
  const now = BigInt(Math.floor(Date.now() / 1000));
  // Hidden policy: Base Sepolia only, native transfers to the vault's own wallet (test funds stay),
  // at most 0.0001 ETH and 0.001 ETH of gas per transaction, rolling 24 h budget.
  const policy = {
    expiresAt: now + 30n * 86400n,
    chainIds: [84532],
    maxValue: 100_000_000_000_000n,
    maxGasCost: 1_000_000_000_000_000n,
    allowedTargets: [wallet],
    erc20Limits: [],
    erc20Recipients: [],
    budget: { period: 86400n, limit: 15_000_000n },
    conditions: [],
    salt: g.randomSalt(),
  };
  const note = { windowStart: 0n, spent: 0n, salt: g.randomSalt() };
  const calldata = [agentId, BigInt(ec.starkCurve.getStarkKey(agentKey)), g.policyCommitment(policy), ROLE_WALLET, g.budgetNoteCommitment({ gate: state.gate, agentId, note })];
  const action = { Call: [{ to: BigInt(state.gate), selector: BigInt(hash.getSelectorFromName("register_agent")), calldata }] };
  const { id } = await relayer.propose({ vault: BigInt(state.vault), action });
  const { transactionHash } = await relayer.execute({ vault: BigInt(state.vault), id, action });
  console.log("vault registered the agent:", transactionHash);
  state.payAgent = JSON.parse(JSON.stringify({ agentId, agentKey, policy, note, epoch: 0n }, (_, v) => (typeof v === "bigint" ? `${v}n` : v)));
  save();
}

if (cmd === "pay") {
  const { agentId, agentKey, policy, note, epoch } = jsonBig(state.payAgent);
  const provider = adapters.starknet;
  // 1. The agent builds its Base transaction (self-transfer of 1000 wei from the vault wallet).
  const [nonce, block, tip] = await Promise.all([base.getTransactionCount({ address: wallet }), base.getBlock(), base.request({ method: "eth_maxPriorityFeePerGas" }).then(BigInt)]);
  const tx = { chainId: 84532, nonce, to: wallet, value: 1000n, data: "0x", gas: 21000n, maxPriorityFeePerGas: tip, maxFeePerGas: block.baseFeePerGas * 2n + tip };
  // 2. Request + hidden policy + budget witness, in a virtual transaction of the gate.
  const rpc = async (method, params) => (await (await fetch(RPC, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) })).json()).result;
  const chainId = await rpc("starknet_chainId", []);
  const latest = await rpc("starknet_blockNumber", []);
  const provingBlock = latest - 5;
  const now = BigInt((await rpc("starknet_getBlockWithTxHashes", [{ block_number: provingBlock }])).timestamp);
  const newSalt = g.randomSalt();
  const next = g.nextBudgetNote({ note, period: policy.budget.period, limit: policy.budget.limit, amount: 0n, now, newSalt });
  const { payloadHash, calldata } = g.authorizeCalldata({ chainId, gate: state.gate, agentId, tx, policy, budget: { note, newSalt }, agentPrivateKey: agentKey });
  if (payloadHash !== evmTxHash(tx)) throw new Error("hash mismatch");
  const nullifier = g.budgetNullifier({ gate: state.gate, agentId, salt: note.salt });
  const newNote = g.budgetNoteCommitment({ gate: state.gate, agentId, epoch, note: next });
  const executeCalldata = [1n, BigInt(state.gate), g.AUTHORIZE_SELECTOR, BigInt(calldata.length), ...calldata];
  const virtualTx = {
    type: "INVOKE", version: "0x3", sender_address: state.gate, calldata: executeCalldata.map((x) => num.toHex(x)), signature: [], nonce: "0x0",
    resource_bounds: { l1_gas: { max_amount: "0x0", max_price_per_unit: "0x0" }, l2_gas: { max_amount: "0x5f5e100", max_price_per_unit: "0x0" }, l1_data_gas: { max_amount: "0x0", max_price_per_unit: "0x0" } },
    tip: "0x0", paymaster_data: [], account_deployment_data: [], nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
  };
  // 3. Prove (off chain: the policy never leaves the agent and its prover).
  let t0 = Date.now();
  // Proving can take minutes: plain http request with no client timeout.
  const proved = await new Promise((resolve, reject) => {
    const url = new URL(PROVER);
    const req = nodeHttp.request({ hostname: url.hostname, port: url.port, method: "POST", headers: { "Content-Type": "application/json" }, timeout: 0 }, (res) => {
      let data = "";
      res.on("data", (c) => (data += c));
      res.on("end", () => resolve(JSON.parse(data)));
    });
    req.on("error", reject);
    req.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "starknet_proveTransaction", params: { block_id: { block_number: provingBlock }, transaction: virtualTx } }));
  });
  if (proved.error) throw new Error(`prover: ${JSON.stringify(proved.error).slice(0, 800)}`);
  const { proof, proof_facts: proofFacts } = proved.result;
  console.log(`1. proof generated in ${((Date.now() - t0) / 1000).toFixed(1)} s (${(JSON.stringify(proof).length / 1024).toFixed(0)} KB)`);
  // 4. The relayer waits for the hub's request for this exact transaction.
  relayer.expect({ path: walletPathOf(tx.chainId), foreign: { evmTx: tx } });
  relayer.cursor = await provider.events({ address: state.hub, keys: [[]], fromBlock: 10 ** 12 }).then((r) => r.lastBlock);
  // 5. Publish on Starknet with the proof: only the hash, a nullifier and a note are public.
  const { Account, RpcProvider } = await import("starknet");
  const key = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-deployer.json"), "utf8"));
  const sn = new RpcProvider({ nodeUrl: RPC });
  const submitter = new Account({ provider: sn, address: key.address, signer: key.private_key });
  const price = (BigInt((await sn.getBlockWithTxHashes("latest")).l2_gas_price.price_in_fri) * 105n) / 100n;
  const MASK = (1n << 128n) - 1n;
  const { transaction_hash } = await submitter.execute(
    { contractAddress: state.gate, entrypoint: "publish", calldata: [agentId, BigInt(tx.chainId), payloadHash & MASK, payloadHash >> 128n, nullifier, newNote].map((x) => num.toHex(x)) },
    { tip: 0n, proof, proofFacts, resourceBounds: { l1_gas: { max_amount: 0n, max_price_per_unit: 70_000_000_000_000n }, l2_gas: { max_amount: BigInt(process.env.PUBLISH_GAS ?? 200_000_000), max_price_per_unit: price }, l1_data_gas: { max_amount: 20_000n, max_price_per_unit: 2_000_000_000n } } },
  );
  const receipt = await sn.waitForTransaction(transaction_hash);
  console.log(`2. publish ${transaction_hash}: ${receipt.execution_status}, fee ${Number(BigInt(receipt.actual_fee.amount)) / 1e18} STRK, resources ${JSON.stringify(receipt.execution_resources)}`);
  // 6. Relayer: SignRequested -> NEAR MPC -> Base.
  t0 = Date.now();
  for (let i = 0; i < 30 && relayer.pending.size; i++) {
    await relayer.poll();
    if (relayer.pending.size) await new Promise((r) => setTimeout(r, 3000));
  }
  const [result] = [...relayer.done.values()];
  console.log(`3. signed by ${result?.wallet} (${((Date.now() - t0) / 1000).toFixed(1)} s), Base tx ${JSON.stringify(result?.broadcast)}`);
  if (typeof result?.broadcast === "string") {
    const r = await base.waitForTransactionReceipt({ hash: result.broadcast });
    console.log("   mined in block", r.blockNumber, r.status);
  }
  state.payAgent.note = JSON.parse(JSON.stringify(next, (_, v) => (typeof v === "bigint" ? `${v}n` : v)));
  save();
}

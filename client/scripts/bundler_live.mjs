// Live: bundled role payments on Sepolia (shared gate, real STARK proofs).
//   node scripts/bundler_live.mjs deploy      (declare SharedGate + hub v3, deploy hub v3 (it deploys the gate), create a vault)
//   node scripts/bundler_live.mjs roles <n>   (the vault registers n roles in ONE action)
//   node scripts/bundler_live.mjs run <size>  (size requests -> one proof, one publish_batch; prints gas)
// Prover: starknet_transaction_prover (PRIVACY-0.14.4-RC.3 commit) on PROVER_URL.
import fs from "node:fs";
import nodeHttp from "node:http";
import os from "node:os";
import path from "node:path";
import { Account, RpcProvider, ec, hash, num, shortString } from "starknet";
import * as g from "../gate.mjs";
import * as v from "../vault.mjs";
import { Bundler } from "../relayer/bundler.mjs";
import { SATELLITE } from "../satellite.mjs";
import { createPublicClient, http as viemHttp } from "viem";
import { Relayer } from "../relayer/core.mjs";
import { makeAdapters } from "../relayer/adapters.mjs";
import { walletSeed } from "./seed.mjs";

const DIR = path.join(os.homedir(), ".starknet-credentials");
const stateFile = path.join(DIR, "sepolia-euthyna.json");
const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, (_, x) => (typeof x === "bigint" ? `${x}n` : x), 2), { mode: 0o600 });
const big = (o) => JSON.parse(JSON.stringify(o), (_, x) => (typeof x === "string" && /^-?\d+n$/.test(x) ? BigInt(x.slice(0, -1)) : x));
const RPC = process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia";
const PROVER = process.env.PROVER_URL ?? "http://127.0.0.1:3000";
const HUB_SALT = BigInt(shortString.encodeShortString("euthyna-hub-v3"));
// Roles' path: each role's wallet on a chain is chainPath(ROLE_PATH, chain).
const ROLE_PATH = v.rolePathId({ seed: walletSeed(state, save), index: 1 });
const ARTIFACTS = new URL("../../cairo/target/dev/", import.meta.url).pathname;
const artifact = (name) => ({
  contract: JSON.parse(fs.readFileSync(`${ARTIFACTS}euthyna_starknet_${name}.contract_class.json`, "utf8")),
  casm: JSON.parse(fs.readFileSync(`${ARTIFACTS}euthyna_starknet_${name}.compiled_contract_class.json`, "utf8")),
});
const provider = new RpcProvider({ nodeUrl: RPC });
const key = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-deployer.json"), "utf8"));
const account = new Account({ provider, address: key.address, signer: key.private_key });
const price = async () => (BigInt((await provider.getBlockWithTxHashes("latest")).l2_gas_price.price_in_fri) * 105n) / 100n;
const bounds = async (l2) => ({ resourceBounds: { l1_gas: { max_amount: 0n, max_price_per_unit: 70_000_000_000_000n }, l2_gas: { max_amount: l2, max_price_per_unit: await price() }, l1_data_gas: { max_amount: 60_000n, max_price_per_unit: 2_000_000_000n } } });
async function invoke(calls, l2 = 150_000_000n) {
  const { transaction_hash } = await account.execute(calls.map((c) => ({ ...c, calldata: c.calldata.map((x) => num.toHex(x)) })), await bounds(l2));
  const receipt = await provider.waitForTransaction(transaction_hash);
  if (receipt.execution_status !== "SUCCEEDED") throw new Error(`reverted ${transaction_hash}: ${receipt.revert_reason}`);
  return { transaction_hash, receipt };
}

const [cmd, arg] = process.argv.slice(2);
const b3 = state.bundler ? big(state.bundler) : {};

if (cmd === "deploy") {
  const vaultClass = state.v2.vaultClass;
  for (const name of ["SharedGate", "VaultHub"]) {
    const { contract, casm } = artifact(name);
    const res = await account.declareIfNot({ contract, casm, compiledClassHash: hash.computeCompiledClassHashBlake(casm) }, await bounds(BigInt(contract.sierra_program.length) * 150_000n));
    if (res.transaction_hash) await provider.waitForTransaction(res.transaction_hash);
    b3[`${name}Class`] = res.class_hash;
    console.log("declared", name, res.class_hash);
  }
  const ctor = [vaultClass, b3.SharedGateClass, 450, SATELLITE.SN_SEPOLIA];
  const hub = num.toHex64(hash.calculateContractAddressFromHash(HUB_SALT, b3.VaultHubClass, ctor, 0));
  if (!(await provider.getClassHashAt(hub).catch(() => null))) {
    const res = await account.deploy({ classHash: b3.VaultHubClass, constructorCalldata: ctor, salt: num.toHex(HUB_SALT), unique: false }, await bounds(150_000_000n));
    await provider.waitForTransaction(res.transaction_hash);
  }
  const [gate] = await provider.callContract({ contractAddress: hub, entrypoint: "get_shared_gate", calldata: [] });
  b3.hub = hub;
  b3.gate = num.toHex64(gate);
  console.log("hub v3", hub, "shared gate", b3.gate);
  const { receipt } = await invoke([{ contractAddress: hub, entrypoint: "create_vault", calldata: [...v.encodeConfig({ owners: [v.owner(v.OWNER_STARKNET, key.address)], threshold: 1 }), BigInt(shortString.encodeShortString("bundler-demo"))] }]);
  b3.vault = num.toHex64(receipt.events.find((e) => BigInt(e.from_address) === BigInt(hub)).keys[1]);
  console.log("vault", b3.vault);
  state.bundler = b3;
  save();
}

/** The vault proposes + executes an action (threshold 1, the deployer is the owner). */
async function vaultDo(action, l2) {
  const actionHash = v.actionHash(action);
  const { receipt } = await invoke([{ contractAddress: b3.vault, entrypoint: "propose", calldata: [actionHash] }]);
  const id = BigInt(receipt.events.find((e) => BigInt(e.from_address) === BigInt(b3.vault)).keys[1]);
  return invoke([{ contractAddress: b3.vault, entrypoint: "execute", calldata: v.executeCalldata(id, action) }], l2);
}

if (cmd === "roles") {
  const n = Number(arg);
  const wallet = "0x591a962a8d2711ac6712a83f9fade690f7713752"; // any EVM address: native transfers to it are allowed
  const now = BigInt(Math.floor(Date.now() / 1000));
  const roles = [];
  const calls = [];
  for (let k = 0; k < n; k++) {
    const roleKey = `0x${Buffer.from(crypto.getRandomValues(new Uint8Array(31))).toString("hex")}`;
    const roleId = g.randomSalt();
    const policy = { expiresAt: now + 30n * 86400n, chainIds: [84532], maxValue: 100_000_000_000_000n, maxGasCost: 10n ** 15n, allowedTargets: [wallet], erc20Limits: [], erc20Recipients: [], budget: { period: 86400n, limit: 15_000_000n }, conditions: [], salt: g.randomSalt() };
    const note = { windowStart: 0n, spent: 0n, salt: g.randomSalt() };
    calls.push({ to: BigInt(b3.gate), selector: BigInt(hash.getSelectorFromName("register_role")), calldata: [roleId, BigInt(ec.starkCurve.getStarkKey(roleKey)), g.policyCommitment(policy), ROLE_PATH, g.budgetNoteCommitment({ gate: b3.gate, agentId: roleId, note })] });
    roles.push({ roleId, roleKey, policy, note, target: wallet });
  }
  const { transaction_hash, receipt } = await vaultDo({ Call: calls }, 400_000_000n);
  console.log(`vault registered ${n} roles in one action: ${transaction_hash}, fee ${Number(BigInt(receipt.actual_fee.amount)) / 1e18} STRK`);
  b3.roles = [...(b3.roles ?? []), ...roles];
  state.bundler = b3;
  save();
}

if (cmd === "run") {
  const size = Number(arg);
  const used = new Set((b3.runs ?? []).flatMap((run) => run.roles ?? []));
  const roles = b3.roles.filter((r) => !r.stale && !used.has(String(r.roleId))).slice(0, size);
  if (roles.length < size) throw new Error(`only ${roles.length} fresh roles: run "roles <n>"`);
  const chainId = await provider.getChainId();
  const prover = {
    async prove({ block, virtualTx }) {
      const out = await new Promise((resolve, reject) => {
        const url = new URL(PROVER);
        const req = nodeHttp.request({ hostname: url.hostname, port: url.port, method: "POST", headers: { "Content-Type": "application/json" }, timeout: 0 }, (res) => {
          let d = "";
          res.on("data", (c) => (d += c));
          res.on("end", () => resolve(JSON.parse(d)));
        });
        req.on("error", reject);
        req.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "starknet_proveTransaction", params: { block_id: { block_number: block }, transaction: virtualTx } }));
      });
      if (out.error) throw new Error(`prover: ${JSON.stringify(out.error).slice(0, 600)}`);
      return { proof: out.result.proof, proofFacts: out.result.proof_facts, messages: out.result.l2_to_l1_messages };
    },
  };
  const starknet = {
    async role(roleId) {
      const r = await provider.callContract({ contractAddress: b3.gate, entrypoint: "get_role", calldata: [num.toHex(roleId)] });
      return { vault: BigInt(r[0]), publicKey: BigInt(r[1]), policyCommitment: BigInt(r[2]), pathId: BigInt(r[3]), budgetEpoch: BigInt(r[4]), active: BigInt(r[5]) === 1n };
    },
    provingBlock: async () => (await provider.getBlockNumber()) - 5,
    blockTimestamp: async (block) => (await provider.getBlockWithTxHashes(block)).timestamp,
    async publish(calldata, { proof, proofFacts }) {
      const { transaction_hash } = await account.execute(
        { contractAddress: b3.gate, entrypoint: "publish_batch", calldata: calldata.map((x) => num.toHex(x)) },
        { tip: 0n, proof, proofFacts, ...(await bounds(BigInt(process.env.PUBLISH_GAS ?? 1_200_000_000))) },
      );
      const receipt = await provider.waitForTransaction(transaction_hash);
      if (receipt.execution_status !== "SUCCEEDED") throw new Error(`publish reverted: ${receipt.revert_reason}`);
      return { transactionHash: transaction_hash, receipt };
    },
  };
  const bundler = new Bundler({ prover, starknet, gate: b3.gate, maxBatch: size, windowMs: 60_000, log: (m) => console.log("  bundler:", m) });
  // SIGN=1: real Base Sepolia transactions from the vault wallet, signed by the NEAR arm and broadcast.
  const sign = process.env.SIGN === "1";
  const SIGNER = process.env.NEAR_SIGNER ?? "signer-v5.euthyna-sn-relay-470256.testnet";
  let adapters;
  let base;
  let walletNonce = 0;
  let fees = { maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1_000_000n };
  if (sign) {
    adapters = await makeAdapters({ ...process.env, NEAR_ACCOUNT: "euthyna-sn-relay-470256.testnet", NEAR_SIGNER: SIGNER, EVM_RPC_84532: "https://sepolia.base.org", STARKNET_RPC: RPC });
    base = createPublicClient({ transport: viemHttp("https://sepolia.base.org") });
    const wallet = (await adapters.near.wallet(BigInt(b3.vault), v.chainPath(ROLE_PATH, 84532))).address;
    const [nonce, block, tip] = await Promise.all([base.getTransactionCount({ address: wallet }), base.getBlock(), base.request({ method: "eth_maxPriorityFeePerGas" }).then(BigInt)]);
    walletNonce = nonce;
    fees = { maxFeePerGas: block.baseFeePerGas * 2n + tip, maxPriorityFeePerGas: tip };
    console.log("vault wallet", wallet, "nonce", nonce);
  }
  const txs = [];
  const requests = roles.map((role, k) => {
    const tx = { chainId: 84532, nonce: sign ? walletNonce + k : 1000 + k + Number(Date.now() % 100000) * 100, to: role.target, value: 1000n, data: "0x", gas: 21000n, ...fees };
    txs.push(tx);
    const newSalt = g.randomSalt();
    role.newSalt = newSalt;
    return g.roleRequest({ chainId, gate: b3.gate, roleId: role.roleId, tx, policy: role.policy, note: role.note, newSalt, roleKey: role.roleKey });
  });
  const t0 = Date.now();
  // Agents submit one after another (public RPC rate limits on the role lookups).
  const pending = [];
  for (const q of requests) {
    pending.push(bundler.submit(q));
    await new Promise((r) => setTimeout(r, 400));
  }
  const entries = await Promise.all(pending);
  const stat = bundler.stats.at(-1);
  const r = stat.receipt;
  const fee = Number(BigInt(r.actual_fee.amount)) / 1e18;
  console.log(`batch ${size}: proof ${(stat.provingMs / 1000).toFixed(0)} s, publish ${stat.transactionHash}, L2 gas ${r.execution_resources.l2_gas}, data gas ${r.execution_resources.l1_data_gas}, fee ${fee.toFixed(3)} STRK (${(fee / size).toFixed(3)} per payment), total ${((Date.now() - t0) / 1000).toFixed(0)} s`);
  const requested = r.events.filter((e) => BigInt(e.from_address) === BigInt(b3.hub)).length;
  console.log(`hub SignRequested events: ${requested}; first hash ${num.toHex(entries[0].payloadHash)}`);
  if (sign) {
    const relayer = new Relayer({ ...adapters, hub: b3.hub, log: (m) => console.log("  relayer:", m) });
    txs.forEach((tx) => relayer.expect({ vault: BigInt(b3.vault), pathId: v.chainPath(ROLE_PATH, tx.chainId), foreign: { evmTx: tx } }));
    relayer.cursor = r.block_number;
    const t1 = Date.now();
    for (let i = 0; i < 40 && relayer.pending.size; i++) {
      await relayer.poll();
      if (relayer.pending.size) await new Promise((res) => setTimeout(res, 3000));
    }
    console.log(`signed ${relayer.done.size}/${txs.length} through the NEAR arm in ${((Date.now() - t1) / 1000).toFixed(0)} s`);
    for (const out of relayer.done.values()) {
      if (typeof out.broadcast === "string") {
        const rc = await base.waitForTransactionReceipt({ hash: out.broadcast });
        console.log(`  Base tx ${out.broadcast} mined in block ${rc.blockNumber} (${rc.status})`);
      } else console.log("  broadcast:", JSON.stringify(out.broadcast));
    }
  }
  // Each role rebuilds its new budget note at the proved block time and checks it is the published one.
  roles.forEach((role, k) => {
    const next = g.nextBudgetNote({ note: role.note, period: role.policy.budget.period, limit: role.policy.budget.limit, amount: 0n, now: entries[k].provedAt, newSalt: role.newSalt });
    if (g.budgetNoteCommitment({ gate: b3.gate, agentId: role.roleId, note: next }) !== entries[k].newBudgetNote) throw new Error("budget note mismatch");
    role.note = next;
    delete role.newSalt;
  });
  b3.runs = [...(b3.runs ?? []), { roles: roles.map((r) => String(r.roleId)), size, l2: r.execution_resources.l2_gas, data: r.execution_resources.l1_data_gas, fee, provingMs: stat.provingMs, tx: stat.transactionHash }];
  state.bundler = b3;
  save();
}

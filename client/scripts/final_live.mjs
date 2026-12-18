// Live: a large role payment waits for L1 finality (final_above). The role transfers 1 test USDC on
// Base Sepolia, its policy says payments of 1 USD or more wait: the hub emits SignRequestedFinal,
// the relayer waits until the block is accepted on L1 (hours on Sepolia), the NEAR arm checks the
// event at AcceptedOnL1.
//   node scripts/final_live.mjs
// (Former header:) one role signs on four kinds of payloads in ONE proof: a Solana devnet transfer (ed25519),
// an EIP-712 Permit and an EIP-7702 authorization on Base Sepolia, and a Bitcoin testnet spend
// (two inputs, BIP143). Each payload opens its own permission of the role's hidden tree.
//   node scripts/payloads_live.mjs
// Uses the hub, gate and vault of `bundler_live.mjs deploy`, the NEAR relayer account (NEAR_ACCOUNT)
// and arm (NEAR_SIGNER), the prover on PROVER_URL.
import fs from "node:fs";
import nodeHttp from "node:http";
import os from "node:os";
import path from "node:path";
import { Account, RpcProvider, hash, num } from "starknet";
import { encodeAbiParameters, hashDomain, keccak256, recoverAddress, toHex } from "viem";
import { recoverAuthorizationAddress } from "viem/utils";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import * as g from "../gate.mjs";
import * as v from "../vault.mjs";
import * as rp from "../role_payloads.mjs";
import { base58Decode } from "../mpc.mjs";
import { Bundler } from "../relayer/bundler.mjs";
import { Relayer } from "../relayer/core.mjs";
import { makeAdapters } from "../relayer/adapters.mjs";
import { loadRoleTree, roleLeavesIn } from "../roles.mjs";
import { bytesToHex } from "../bytes.mjs";

const DIR = path.join(os.homedir(), ".starknet-credentials");
const stateFile = path.join(DIR, "sepolia-euthyna.json");
const big = (o) => JSON.parse(JSON.stringify(o), (_, x) => (typeof x === "string" && /^-?\d+n$/.test(x) ? BigInt(x.slice(0, -1)) : x));
const state = big(JSON.parse(fs.readFileSync(stateFile, "utf8")));
const b3 = state.bundler;
const RPC = process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia/rpc/v0_10";
const PROVER = process.env.PROVER_URL ?? "http://127.0.0.1:3000";
const SOLANA = "https://api.devnet.solana.com";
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
const sol = async (method, params) => {
  const r = await fetch(SOLANA, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }).then((x) => x.json());
  if (r.error) throw new Error(`${method}: ${JSON.stringify(r.error)}`);
  return r.result;
};
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const b58 = (bytes) => {
  let x = BigInt(`0x${bytesToHex(bytes) || "0"}`);
  let s = "";
  while (x > 0n) { s = B58[Number(x % 58n)] + s; x /= 58n; }
  for (const b of bytes) { if (b) break; s = `1${s}`; }
  return s;
};


const adapters = await makeAdapters({ ...process.env, EVM_RPC_84532: "https://sepolia.base.org", STARKNET_RPC: RPC });
const walletSecret = g.randomSalt();
const walletPath = v.walletPath({ vault: b3.vault, walletSecret, domain: 0n, chain: 84532 });
const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const TO = "0x2222222222222222222222222222222222222222";
const now = BigInt(Math.floor(Date.now() / 1000));
const policy = { expiresAt: now + 7n * 86400n, chainIds: [84532], maxValue: 0n, maxGasCost: 10n ** 16n, allowedTargets: [], erc20Limits: [{ token: USDC, maxAmount: 10_000_000n, countsInBudget: true, decimals: 6 }], erc20Recipients: [TO], budget: { period: 0n, limit: 0n }, conditions: [], finalAbove: 1_000_000n, salt: g.randomSalt() };
const role = g.newRole({ gate: b3.gate, vault: b3.vault, roleKey: `0x${bytesToHex(crypto.getRandomValues(new Uint8Array(31)))}`, policy, walletSecret });
const action = { Call: [{ to: BigInt(b3.gate), selector: BigInt(hash.getSelectorFromName("register_role")), calldata: [role.inner, role.firstNoteCommitment] }] };
const { receipt: r1 } = await invoke([{ contractAddress: b3.vault, entrypoint: "propose", calldata: [v.actionHash(action)] }]);
const id = BigInt(r1.events.find((e) => BigInt(e.from_address) === BigInt(b3.vault)).keys[1]);
const { receipt: r2 } = await invoke([{ contractAddress: b3.vault, entrypoint: "execute", calldata: v.executeCalldata(id, action) }], 300_000_000n);
role.index = roleLeavesIn(r2, b3.gate).find((l) => l.leaf === role.leaf).index;
while ((await provider.getBlockNumber()) - 5 < r2.block_number) await new Promise((r) => setTimeout(r, 5000));
const data = `0xa9059cbb${TO.slice(2).padStart(64, "0")}${(1_000_000n).toString(16).padStart(64, "0")}`;
const tx = { chainId: 84532, nonce: 0, to: USDC, value: 0n, data, gas: 65_000n, maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1_000_000n };
const q = g.roleRequest({ chainId: await provider.getChainId(), gate: b3.gate, role, index: role.index, tree: await loadRoleTree(provider, b3.gate), tx, note: role.note, newSalt: g.randomSalt() });
const block = (await provider.getBlockNumber()) - 5;
const virtualTx = {
  type: "INVOKE", version: "0x3", sender_address: num.toHex(b3.gate), calldata: g.authorizeBatchExecuteCalldata(b3.gate, [q]).map((x) => num.toHex(x)), signature: [], nonce: "0x0",
  resource_bounds: { l1_gas: { max_amount: "0x0", max_price_per_unit: "0x0" }, l2_gas: { max_amount: "0x3b9aca00", max_price_per_unit: "0x0" }, l1_data_gas: { max_amount: "0x0", max_price_per_unit: "0x0" } },
  tip: "0x0", paymaster_data: [], account_deployment_data: [], nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
};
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
if (out.error) throw new Error(JSON.stringify(out.error).slice(0, 2000));
const entries = g.decodeBatchMessage(out.result.l2_to_l1_messages[0].payload);
console.log("entry final_l1:", entries[0].finalL1);
const { transaction_hash } = await account.execute({ contractAddress: b3.gate, entrypoint: "publish_batch", calldata: g.publishBatchCalldata(entries).map((x) => num.toHex(x)) }, { tip: 0n, proof: out.result.proof, proofFacts: out.result.proof_facts, ...(await bounds(1_200_000_000n)) });
const receipt = await provider.waitForTransaction(transaction_hash);
const finalEvent = receipt.events.some((e) => BigInt(e.keys[0]) === BigInt(hash.getSelectorFromName("SignRequestedFinal")));
console.log("published", transaction_hash, "SignRequestedFinal:", finalEvent, new Date().toISOString());
const relayer = new Relayer({ ...adapters, hub: b3.hub, log: (m) => console.log("  relayer:", m) });
const { key: k } = relayer.expect({ path: walletPath, foreign: { evmTx: tx } });
relayer.cursor = receipt.block_number;
const t0 = Date.now();
for (let i = 0; i < 2000 && !relayer.done.has(k); i++) {
  await relayer.poll().catch((e) => console.log("poll:", e.message));
  if (i % 20 === 0) console.log(new Date().toISOString(), "status:", await provider.getTransactionStatus(transaction_hash).then((s) => s.finality_status), "awaiting L1:", relayer.awaitingL1.size);
  if (!relayer.done.has(k)) await new Promise((r) => setTimeout(r, 30_000));
}
console.log(`signed by the arm at L1 finality after ${((Date.now() - t0) / 60000).toFixed(0)} min:`, JSON.stringify(relayer.done.get(k)?.signedTransaction?.slice(0, 20)));

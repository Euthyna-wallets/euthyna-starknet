// Live: an auditor's property proof on Sepolia. The owners of the shielded vault (shielded_live.mjs)
// prove "threshold >= 2, at most 2 owners, admin delay >= 1 h, nothing pending" for the auditor's
// challenge, and attest it on chain; the auditor, told the vault id, checks `attested_at`.
//   node scripts/disclosure_live.mjs
import fs from "node:fs";
import nodeHttp from "node:http";
import os from "node:os";
import path from "node:path";
import { Account, RpcProvider, num } from "starknet";
import * as sh from "../shielded.mjs";
import * as d from "../disclosure.mjs";

const DIR = path.join(os.homedir(), ".starknet-credentials");
const big = (o) => JSON.parse(JSON.stringify(o), (_, x) => (typeof x === "string" && /^-?\d+n$/.test(x) ? BigInt(x.slice(0, -1)) : x));
const state = big(JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-euthyna.json"), "utf8")));
const RPC = process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia/rpc/v0_10";
const provider = new RpcProvider({ nodeUrl: RPC });
const key = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-deployer.json"), "utf8"));
const account = new Account({ provider, address: key.address, signer: key.private_key });
const contract = state.bundler.shielded;
const vaultState = state.shielded.state;
const challenge = BigInt(`0x${Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex")}`);
const properties = [[d.PROP.THRESHOLD_GTE, 2], [d.PROP.OWNERS_LTE, 2], [d.PROP.ADMIN_DELAY_GTE, 3600], [d.PROP.NO_PENDING, 0]];

const block = (await provider.getBlockNumber()) - 5;
const at = BigInt((await provider.getBlockWithTxHashes(block)).timestamp);
const virtualTx = {
  type: "INVOKE", version: "0x3", sender_address: num.toHex(contract), calldata: d.provePropertiesCalldata(contract, vaultState, challenge, properties).map((x) => num.toHex(x)), signature: [], nonce: "0x0",
  resource_bounds: { l1_gas: { max_amount: "0x0", max_price_per_unit: "0x0" }, l2_gas: { max_amount: "0x3b9aca00", max_price_per_unit: "0x0" }, l1_data_gas: { max_amount: "0x0", max_price_per_unit: "0x0" } },
  tip: "0x0", paymaster_data: [], account_deployment_data: [], nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
};
const t0 = Date.now();
const out = await new Promise((resolve, reject) => {
  const url = new URL(process.env.PROVER_URL ?? "http://127.0.0.1:3000");
  const req = nodeHttp.request({ hostname: url.hostname, port: url.port, method: "POST", headers: { "Content-Type": "application/json" }, timeout: 0 }, (res) => {
    let s = "";
    res.on("data", (c) => (s += c));
    res.on("end", () => resolve(JSON.parse(s)));
  });
  req.on("error", reject);
  req.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "starknet_proveTransaction", params: { block_id: { block_number: block }, transaction: virtualTx } }));
});
if (out.error) throw new Error(JSON.stringify(out.error).slice(0, 2000));
const tag = d.disclosureTag(sh.vaultId(vaultState.idSeed), challenge);
const calldata = [tag, at, BigInt(properties.length), ...properties.flatMap(([k, b]) => [BigInt(k), BigInt(b)])];
const price = (BigInt((await provider.getBlockWithTxHashes("latest")).l2_gas_price.price_in_fri) * 105n) / 100n;
const { transaction_hash } = await account.execute({ contractAddress: contract, entrypoint: "attest_properties", calldata: calldata.map((x) => num.toHex(x)) }, {
  tip: 0n, proof: out.result.proof, proofFacts: out.result.proof_facts,
  resourceBounds: { l1_gas: { max_amount: 0n, max_price_per_unit: 70_000_000_000_000n }, l2_gas: { max_amount: 1_200_000_000n, max_price_per_unit: price }, l1_data_gas: { max_amount: 60_000n, max_price_per_unit: 2_000_000_000n } },
});
const receipt = await provider.waitForTransaction(transaction_hash);
console.log(`proof ${((Date.now() - t0) / 1000).toFixed(0)} s, attested ${transaction_hash} (${receipt.execution_status})`);
// The auditor's side.
const check = await d.verifyProperties({ vaultId: sh.vaultId(vaultState.idSeed), challenge, at, properties, attestedAt: async (s) => (await provider.callContract({ contractAddress: contract, entrypoint: "attested_at", calldata: [num.toHex(s)] }))[0] });
console.log("auditor: attested", check.attested, "at block", check.block);

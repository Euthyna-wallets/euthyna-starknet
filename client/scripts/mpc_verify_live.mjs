// Live check of the NEAR MPC network reading Starknet: asks `verify_foreign_transaction` to attest
// one event of a Starknet Sepolia transaction, from a NEAR testnet account.
//   node scripts/mpc_verify_live.mjs <near-account> <starknet-tx-hash> [log-index]
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, JsonRpcProvider, KeyPair, KeyPairSigner } from "near-api-js";
import { buildSignPayload } from "../payload.mjs";

const [nearAccount, txHash, logIndexArg] = process.argv.slice(2);
const STARKNET = "https://starknet-sepolia-rpc.publicnode.com";
const creds = JSON.parse(fs.readFileSync(path.join(os.homedir(), ".near-credentials", "testnet", `${nearAccount}.json`), "utf8"));
const provider = new JsonRpcProvider({ url: "https://test.rpc.fastnear.com" });
const account = new Account(nearAccount, provider, new KeyPairSigner(KeyPair.fromString(creds.private_key)));

const wanted = Number(logIndexArg ?? 0);
const { payload, event } = await buildSignPayload({ rpcUrl: STARKNET, txHash, match: (_e, i) => i === wanted });
console.log("event from", event.from_address, "keys", event.keys.length, "data", event.data.length);
const t0 = Date.now();
const outcome = await account.callFunctionRaw({
  contractId: "v1.signer-prod.testnet",
  methodName: "verify_foreign_transaction",
  args: { request: { request: payload.V1.request, domain_id: 3, payload_version: 1 } },
  gas: 300_000_000_000_000n,
  deposit: 1n,
});
console.log(`NEAR tx ${outcome.transaction.hash} (${((Date.now() - t0) / 1000).toFixed(1)} s)`);
const value = outcome.status.SuccessValue;
if (value === undefined) {
  console.log("FAILED", JSON.stringify(outcome.status).slice(0, 600));
  process.exit(1);
}
console.log("MPC attestation:", Buffer.from(value, "base64").toString().slice(0, 600));

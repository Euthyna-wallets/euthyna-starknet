// Live NEAR testnet checks of the relay contract and of the MPC signing leg.
//   node scripts/relay_live.mjs deploy <account> <wasm> <gate>
//   node scripts/relay_live.mjs reject <account> <starknet-tx>      (non-gate event -> refused)
//   node scripts/relay_live.mjs sign   <account>                    (MPC signs an EIP-1559 hash on
//                                                                    an agent path; recovered signer
//                                                                    = MPC-derived agent address)
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, JsonRpcProvider, KeyPair, KeyPairSigner } from "near-api-js";
import { keccak256, recoverAddress, serializeTransaction } from "viem";
import { buildSignPayload } from "../payload.mjs";
import { derivedEthAddress } from "../mpc.mjs";
import { gatePath } from "../identities.mjs";
import { tx } from "./vectors.mjs";

const [cmd, accountId, ...rest] = process.argv.slice(2);
const MPC = "v1.signer-prod.testnet";
const creds = JSON.parse(fs.readFileSync(path.join(os.homedir(), ".near-credentials", "testnet", `${accountId}.json`), "utf8"));
const provider = new JsonRpcProvider({ url: "https://rpc.testnet.near.org" });
const account = new Account(accountId, provider, new KeyPairSigner(KeyPair.fromString(creds.private_key)));
const status = (o) => (o.status.SuccessValue !== undefined ? "SUCCESS" : JSON.stringify(o.status).slice(0, 400));

if (cmd === "deploy") {
  const [wasm, gate] = rest;
  const deployed = await account.deployContract(fs.readFileSync(wasm));
  console.log("deploy", deployed.transaction.hash, status(deployed));
  const init = await account.callFunctionRaw({
    contractId: accountId,
    methodName: "new",
    args: { owner: accountId, mpc_contract: MPC, gate, finality: "AcceptedOnL2", foreign_tx_domain: 3, sign_domain: 0 },
    gas: 30_000_000_000_000n,
  });
  console.log("init", init.transaction.hash, status(init));
  console.log("config", JSON.stringify(await provider.callFunction({ contractId: accountId, method: "get_config", args: {} })));
}

if (cmd === "reject") {
  const { payload } = await buildSignPayload({ rpcUrl: "https://starknet-sepolia-rpc.publicnode.com", txHash: rest[0], match: () => true });
  try {
    const out = await account.callFunctionRaw({ contractId: accountId, methodName: "relay", args: { sign_payload: payload }, gas: 300_000_000_000_000n });
    console.log("relay", out.transaction.hash, status(out));
  } catch (e) {
    console.log("relay refused:", String(e.message ?? e).slice(0, 300));
  }
}

if (cmd === "sign") {
  const agentId = 0xa11cen;
  const pathId = 1n;
  const pathStr = gatePath(agentId, pathId);
  const unsigned = serializeTransaction({ type: "eip1559", accessList: [], ...tx });
  const payloadHash = keccak256(unsigned);
  const t0 = Date.now();
  const out = await account.callFunctionRaw({
    contractId: MPC,
    methodName: "sign",
    args: { request: { path: pathStr, payload_v2: { Ecdsa: payloadHash.slice(2) }, domain_id: 0 } },
    gas: 300_000_000_000_000n,
    deposit: 1n,
  });
  console.log(`MPC sign tx ${out.transaction.hash} (${((Date.now() - t0) / 1000).toFixed(1)} s)`, status(out));
  const sig = JSON.parse(Buffer.from(out.status.SuccessValue, "base64").toString());
  const r = `0x${sig.big_r.affine_point.slice(2)}`;
  const s = `0x${sig.s.scalar}`;
  const signer = await recoverAddress({ hash: payloadHash, signature: { r, s, yParity: sig.recovery_id } });
  const derived = await derivedEthAddress({ provider, mpc: MPC, predecessor: accountId, path: pathStr });
  console.log("recovered", signer, "derived", derived, signer.toLowerCase() === derived.toLowerCase() ? "MATCH" : "MISMATCH");
  const signed = serializeTransaction({ type: "eip1559", accessList: [], ...tx }, { r, s, yParity: sig.recovery_id });
  console.log("signed tx bytes", (signed.length - 2) / 2);
  if (signer.toLowerCase() !== derived.toLowerCase()) process.exit(1);
}

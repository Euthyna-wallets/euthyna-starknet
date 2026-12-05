// Starknet Sepolia: deploy Euthyna contracts and run the full gate -> NEAR relay -> MPC loop.
//   node scripts/starknet_testnet.mjs status
//   node scripts/starknet_testnet.mjs deploy            (deployer account, AuthorizedEmitter, RoleGate)
//   node scripts/starknet_testnet.mjs loop <near-relay>  (emit Authorized(H) -> relay -> signed tx)
// Deployer key: ~/.starknet-credentials/sepolia-deployer.json (fund its address with STRK first).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, CallData, RpcProvider, num } from "starknet";
import { Account as NearAccount, JsonRpcProvider, KeyPair, KeyPairSigner } from "near-api-js";
import { keccak256, recoverAddress, serializeTransaction } from "viem";
import { buildSignPayload, isAuthorizedFrom } from "../payload.mjs";
import { derivedEthAddress } from "../mpc.mjs";
import { gatePath } from "../identities.mjs";
import { SATELLITE } from "../satellite.mjs";
import { tx as sampleTx } from "./vectors.mjs";

const RPC = "https://starknet-sepolia-rpc.publicnode.com";
const STRK = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const HOME = os.homedir();
const keyFile = path.join(HOME, ".starknet-credentials", "sepolia-deployer.json");
const stateFile = path.join(HOME, ".starknet-credentials", "sepolia-euthyna.json");
const ARTIFACTS = new URL("../../cairo/target/dev/", import.meta.url).pathname;
const provider = new RpcProvider({ nodeUrl: RPC });
const key = JSON.parse(fs.readFileSync(keyFile, "utf8"));
const account = new Account({ provider, address: key.address, signer: key.private_key });
const state = fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, "utf8")) : {};
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, null, 2), { mode: 0o600 });
const artifact = (name) => ({
  contract: JSON.parse(fs.readFileSync(`${ARTIFACTS}euthyna_starknet_${name}.contract_class.json`, "utf8")),
  casm: JSON.parse(fs.readFileSync(`${ARTIFACTS}euthyna_starknet_${name}.compiled_contract_class.json`, "utf8")),
});

async function strkBalance(address) {
  const [low, high] = await provider.callContract({ contractAddress: STRK, entrypoint: "balance_of", calldata: [address] });
  return BigInt(low) + (BigInt(high) << 128n);
}

const [cmd, nearRelay] = process.argv.slice(2);

if (cmd === "status") {
  console.log("deployer", key.address, "STRK", Number(await strkBalance(key.address)) / 1e18);
  console.log("state", JSON.stringify(state));
}

if (cmd === "deploy") {
  const classHash = await provider.getClassHashAt(key.address).catch(() => null);
  if (!classHash) {
    const { transaction_hash, contract_address } = await account.deployAccount({
      classHash: key.class_hash,
      constructorCalldata: CallData.compile({ publicKey: key.public_key }),
      addressSalt: key.public_key,
    });
    await provider.waitForTransaction(transaction_hash);
    console.log("deployer account deployed", contract_address);
  }
  for (const [name, calldata] of [
    ["AuthorizedEmitter", [key.address]],
    ["RoleGate", [key.address, 450, SATELLITE.SN_SEPOLIA]],
  ]) {
    if (state[name]) continue;
    const res = await account.declareAndDeploy({ ...artifact(name), constructorCalldata: calldata });
    state[name] = res.deploy.contract_address;
    save();
    console.log(name, state[name]);
  }
}

if (cmd === "loop") {
  const agentId = 0xa11cen;
  const pathId = 1n;
  const payloadHash = BigInt(keccak256(serializeTransaction({ type: "eip1559", accessList: [], ...sampleTx })));
  const MASK128 = (1n << 128n) - 1n;
  const { transaction_hash } = await account.execute({
    contractAddress: state.AuthorizedEmitter,
    entrypoint: "emit_authorized",
    calldata: [num.toHex(agentId), num.toHex(pathId), num.toHex(payloadHash & MASK128), num.toHex(payloadHash >> 128n)],
  });
  await provider.waitForTransaction(transaction_hash);
  console.log("Starknet emit", transaction_hash);

  const creds = JSON.parse(fs.readFileSync(path.join(HOME, ".near-credentials", "testnet", `${nearRelay}.json`), "utf8"));
  const near = new JsonRpcProvider({ url: "https://rpc.testnet.near.org" });
  const nearAccount = new NearAccount(nearRelay, near, new KeyPairSigner(KeyPair.fromString(creds.private_key)));
  const setGate = await nearAccount.callFunctionRaw({ contractId: nearRelay, methodName: "set_gate", args: { gate: state.AuthorizedEmitter }, gas: 30_000_000_000_000n });
  console.log("relay now reads", state.AuthorizedEmitter, setGate.status.SuccessValue !== undefined ? "OK" : "FAILED");
  const { payload } = await buildSignPayload({ rpcUrl: RPC, txHash: transaction_hash, match: isAuthorizedFrom(state.AuthorizedEmitter) });
  const t0 = Date.now();
  const out = await nearAccount.callFunctionRaw({ contractId: nearRelay, methodName: "relay", args: { sign_payload: payload }, gas: 300_000_000_000_000n });
  if (out.status.SuccessValue === undefined) throw new Error(JSON.stringify(out.status).slice(0, 500));
  console.log(`NEAR relay ${out.transaction.hash} (${((Date.now() - t0) / 1000).toFixed(1)} s)`);
  const sig = JSON.parse(Buffer.from(out.status.SuccessValue, "base64").toString());
  const hashHex = `0x${payloadHash.toString(16).padStart(64, "0")}`;
  const signer = await recoverAddress({ hash: hashHex, signature: { r: `0x${sig.big_r.affine_point.slice(2)}`, s: `0x${sig.s.scalar}`, yParity: sig.recovery_id } });
  const derived = await derivedEthAddress({ provider: near, mpc: "v1.signer-prod.testnet", predecessor: nearRelay, path: gatePath(agentId, pathId) });
  console.log("signer", signer, "agent address", derived, signer.toLowerCase() === derived.toLowerCase() ? "MATCH" : "MISMATCH");
}

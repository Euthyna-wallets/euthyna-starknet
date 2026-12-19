// Turns a vault decision on Starknet into a signed transaction on another chain.
//
//   node sign.mjs --starknet-rpc <url> --request-tx <starknet tx hash> --hub <VaultHub>
//                 --near-account <id> --signer <euthyna-signer account>
//                 (--evm-tx <eip1559.json> [--broadcast <eth rpc>] | --solana-message <hex>)
//
// 1. Builds the MPC payload for the `SignRequested` event of the Starknet transaction (a vault
//    `execute`, or a role gate `publish`).
// 2. Calls `sign` on the NEAR signer arm (MPC verifies the Starknet log, then signs).
// 3. EVM: checks the transaction hash is the requested one and the signature recovers to the vault
//    wallet, writes the signed transaction (and broadcasts it if asked).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, JsonRpcProvider, KeyPair, KeyPairSigner } from "near-api-js";
import { createPublicClient, http, keccak256, recoverAddress, serializeTransaction } from "viem";
import { buildSignPayload } from "./payload.mjs";
import { hex32, isSignRequestedFrom, requestPayloadHash, vaultWallet } from "./vault.mjs";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, cur, i, all) => (cur.startsWith("--") ? [...acc, [cur.slice(2), all[i + 1]]] : acc), []),
);
const MPC = args.mpc ?? "v1.signer-prod.testnet";
const provider = new JsonRpcProvider({ url: args["near-rpc"] ?? "https://test.rpc.fastnear.com" });
const creds = JSON.parse(fs.readFileSync(path.join(os.homedir(), ".near-credentials", "testnet", `${args["near-account"]}.json`), "utf8"));
const account = new Account(args["near-account"], provider, new KeyPairSigner(KeyPair.fromString(creds.private_key)));

const { payload, event } = await buildSignPayload({
  rpcUrl: args["starknet-rpc"],
  txHash: args["request-tx"],
  match: isSignRequestedFrom(args.hub),
});
// keys = [selector, path], data = [domain, hash.low, hash.high]: the event names no vault.
const pathId = BigInt(event.keys[1]);
const [domain, low, high] = event.data.map(BigInt);
const requested = (high << 128n) | low;
console.log("wallet path", hex32(pathId), "curve", domain, "hash", hex32(requested));

let tx;
let message = null;
if (domain === 0n) {
  tx = JSON.parse(fs.readFileSync(args["evm-tx"], "utf8"), (k, v) =>
    ["maxPriorityFeePerGas", "maxFeePerGas", "gas", "value"].includes(k) ? BigInt(v) : v,
  );
  const txHash = keccak256(serializeTransaction({ type: "eip1559", accessList: [], ...tx }));
  if (BigInt(txHash) !== requested) throw new Error(`tx hash ${txHash} is not the requested one`);
} else {
  message = args["solana-message"].replace(/^0x/, "");
  if (requestPayloadHash(1, message) !== requested) throw new Error("message is not the requested one");
}

const t0 = Date.now();
const outcome = await account.callFunctionRaw({
  contractId: args.signer,
  methodName: "sign",
  args: { sign_payload: payload, message },
  gas: 300_000_000_000_000n,
});
if (outcome.status.SuccessValue === undefined) throw new Error(`sign failed: ${JSON.stringify(outcome.status)}`);
console.log(`NEAR sign ${outcome.transaction.hash} (${((Date.now() - t0) / 1000).toFixed(1)} s)`);
const sig = JSON.parse(Buffer.from(outcome.status.SuccessValue, "base64").toString());
const { address: wallet } = await vaultWallet({ provider, mpc: MPC, signer: args.signer, path: pathId, domain });

if (domain === 0n) {
  const r = `0x${sig.big_r.affine_point.slice(2)}`;
  const s = `0x${sig.s.scalar}`;
  const signerAddress = await recoverAddress({ hash: hex32(requested), signature: { r, s, yParity: sig.recovery_id } });
  console.log("recovered", signerAddress, "vault wallet", wallet);
  if (signerAddress.toLowerCase() !== wallet.toLowerCase()) throw new Error("signature does not match the vault wallet");
  const signed = serializeTransaction({ type: "eip1559", accessList: [], ...tx }, { r, s, yParity: sig.recovery_id });
  fs.writeFileSync("signed_tx.hex", signed);
  console.log("signed transaction written to signed_tx.hex");
  if (args.broadcast) {
    const client = createPublicClient({ transport: http(args.broadcast) });
    console.log("broadcast:", await client.request({ method: "eth_sendRawTransaction", params: [signed] }));
  }
} else {
  console.log("ed25519 signature", JSON.stringify(sig), "Solana wallet", wallet);
}

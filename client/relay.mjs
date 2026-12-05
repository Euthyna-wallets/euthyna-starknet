// End-to-end relay of a Starknet gate authorization to an Ethereum signature.
//
//   node relay.mjs --starknet-rpc <url> --publish-tx <hash> --gate <address>
//                  --near-account <id> --relay <contract> --tx <eip1559.json> [--broadcast <eth rpc>]
//
// 1. Builds the MPC payload for the `Authorized` event of the `publish` transaction.
// 2. Calls `relay` on the NEAR contract (MPC verifies the Starknet log, then signs).
// 3. Assembles the Ethereum transaction, checks its hash is the authorized one and that the
//    signature recovers to the agent's MPC-derived address, then optionally broadcasts it.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, JsonRpcProvider, KeyPair, KeyPairSigner } from "near-api-js";
import {
  keccak256,
  recoverAddress,
  serializeTransaction,
  createPublicClient,
  http,
} from "viem";
import { buildSignPayload, isAuthorizedFrom } from "./payload.mjs";
import { derivedEthAddress } from "./mpc.mjs";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, cur, i, all) => (cur.startsWith("--") ? [...acc, [cur.slice(2), all[i + 1]]] : acc), []),
);
const NEAR_RPC = "https://rpc.testnet.near.org";
const MPC = args.mpc ?? "v1.signer-prod.testnet";

const credentials = JSON.parse(
  fs.readFileSync(path.join(os.homedir(), ".near-credentials", "testnet", `${args["near-account"]}.json`), "utf8"),
);
const provider = new JsonRpcProvider({ url: NEAR_RPC });
const signer = new KeyPairSigner(KeyPair.fromString(credentials.private_key));
const account = new Account(args["near-account"], provider, signer);

const tx = JSON.parse(fs.readFileSync(args.tx, "utf8"), (k, v) =>
  ["maxPriorityFeePerGas", "maxFeePerGas", "gas", "value"].includes(k) ? BigInt(v) : v,
);
const unsigned = serializeTransaction({ type: "eip1559", accessList: [], ...tx });
const expectedHash = keccak256(unsigned);

const { payload, event } = await buildSignPayload({
  rpcUrl: args["starknet-rpc"],
  txHash: args["publish-tx"],
  match: isAuthorizedFrom(args.gate),
});
const authorizedHash = `0x${BigInt(event.data[2]).toString(16).padStart(32, "0")}${BigInt(event.data[1]).toString(16).padStart(32, "0")}`;
console.log("authorized on Starknet:", authorizedHash);
if (authorizedHash !== expectedHash) throw new Error(`tx hash ${expectedHash} is not the authorized one`);

const t0 = Date.now();
const outcome = await account.callFunctionRaw({
  contractId: args.relay,
  methodName: "relay",
  args: { sign_payload: payload },
  gas: 300_000_000_000_000n,
});
console.log(`NEAR relay tx ${outcome.transaction.hash} (${((Date.now() - t0) / 1000).toFixed(1)} s)`);
const success = outcome.status.SuccessValue;
if (success === undefined) throw new Error(`relay failed: ${JSON.stringify(outcome.status)}`);
const sig = JSON.parse(Buffer.from(success, "base64").toString());
console.log("MPC signature:", JSON.stringify(sig));

const r = `0x${sig.big_r.affine_point.slice(2)}`;
const s = `0x${sig.s.scalar}`;
const yParity = sig.recovery_id;
const signerAddress = await recoverAddress({ hash: expectedHash, signature: { r, s, yParity } });
const pathStr = await account.provider.callFunction({
  contractId: args.relay,
  method: "get_derivation_path",
  args: { agent_id: event.keys[1], path_id: event.data[0] },
});
const derived = await derivedEthAddress({ provider, mpc: MPC, predecessor: args.relay, path: pathStr });
console.log("derivation path:", pathStr);
console.log("recovered signer:", signerAddress, "| MPC-derived address:", derived);
if (signerAddress.toLowerCase() !== derived.toLowerCase()) throw new Error("signature does not match the agent address");

const signed = serializeTransaction({ type: "eip1559", accessList: [], ...tx }, { r, s, yParity });
fs.writeFileSync("signed_tx.hex", signed);
console.log("signed transaction written to signed_tx.hex");
if (args.broadcast) {
  const client = createPublicClient({ transport: http(args.broadcast) });
  const hash = await client.request({ method: "eth_sendRawTransaction", params: [signed] });
  console.log("broadcast:", hash);
}

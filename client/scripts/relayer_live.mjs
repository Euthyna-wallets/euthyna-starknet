// Live check of the relayer service against the Sepolia deployment: an owner decision on the
// Starknet vault becomes a signed Base Sepolia transaction from the vault wallet, through HTTP only.
//   node scripts/relayer_live.mjs   (starts the service in-process)
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Relayer } from "../relayer/core.mjs";
import { createServer } from "../relayer/server.mjs";
import { makeAdapters } from "../relayer/adapters.mjs";
import { evmTxHash } from "../relayer/core.mjs";
import * as v from "../vault.mjs";
import { walletSeed } from "./seed.mjs";

const state = JSON.parse(fs.readFileSync(path.join(os.homedir(), ".starknet-credentials", "sepolia-euthyna.json"), "utf8"));
const env = {
  ...process.env,
  NEAR_ACCOUNT: process.env.NEAR_ACCOUNT ?? "euthyna-sn-relay-470256.testnet",
  NEAR_SIGNER: process.env.NEAR_SIGNER ?? "signer-v2.euthyna-sn-relay-470256.testnet",
  EVM_RPC_84532: process.env.EVM_RPC_84532 ?? "https://sepolia.base.org",
};
const adapters = await makeAdapters(env);
const relayer = new Relayer({ ...adapters, hub: state.hub, log: (m) => console.log("  relayer:", m) });
const server = createServer({ relayer, adapters }).listen(0);
const base = `http://127.0.0.1:${server.address().port}`;
const call = async (method, p, body) => {
  const res = await fetch(base + p, { method, headers: { "Content-Type": "application/json" }, body: body && JSON.stringify(body) });
  const out = await res.json();
  if (!res.ok) throw new Error(`${p}: ${out.error}`);
  return out;
};

const walletSecret = v.walletSecret({ seed: walletSeed(state), chain: 84532 });
const walletPath = v.walletPath({ vault: state.vault, walletSecret, domain: 0n, chain: 84532 });
const wallet = await call("GET", `/v1/wallets/0x${walletPath.toString(16)}`);
console.log("vault wallet on Base Sepolia:", wallet.address);
const tx = { chainId: 84532, nonce: 0, to: "0x2222222222222222222222222222222222222222", value: String(1_000_000_000_000 + (Date.now() % 1_000_000)), data: "0x", gas: "21000", maxFeePerGas: "3000000000", maxPriorityFeePerGas: "1000000" };
const parsed = { ...tx, value: BigInt(tx.value), gas: 21000n, maxFeePerGas: 3_000_000_000n, maxPriorityFeePerGas: 1_000_000n };
const action = { SignForeign: { walletSecret: `0x${walletSecret.toString(16)}`, domain: "0", chain: "84532", payload: v.hex32(evmTxHash(parsed)) } };
const proposed = await call("POST", "/v1/propose", { vault: state.vault, action });
console.log("proposed", proposed.id, "tx", proposed.transactionHash);
const t0 = Date.now();
const executed = await call("POST", "/v1/execute", { vault: state.vault, id: proposed.id, action, foreign: { evmTx: tx } });
console.log(`executed ${executed.transactionHash} -> signed by ${executed.wallet} (${((Date.now() - t0) / 1000).toFixed(1)} s)`);
console.log("signed Base Sepolia tx:", executed.signedTransaction.slice(0, 42) + "...");
console.log("broadcast:", JSON.stringify(executed.broadcast));
console.log(executed.wallet.toLowerCase() === wallet.address.toLowerCase() ? "MATCH vault wallet" : "MISMATCH");
server.close();

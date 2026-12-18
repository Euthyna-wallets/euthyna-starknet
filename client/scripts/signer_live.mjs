// Live NEAR testnet checks of the signer arm.
//   node scripts/signer_live.mjs create  <parent> <sub>            (sub-account funded by parent)
//   node scripts/signer_live.mjs deploy  <account> <wasm> <hub>
//   node scripts/signer_live.mjs reject  <account> <starknet-tx>   (event not from the hub -> refused)
//   node scripts/signer_live.mjs wallets <account> <vault> <path> [curve]  (one wallet: 0 secp256k1, 1 ed25519)
//   node scripts/signer_live.mjs keys    <account>                 (access keys left)
//   node scripts/signer_live.mjs lock    <account> <hub>           (delete every full-access key, only if the arm runs for <hub>)
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, JsonRpcProvider, KeyPair, KeyPairSigner } from "near-api-js";
import { buildSignPayload } from "../payload.mjs";
import { vaultWallet } from "../vault.mjs";

const [cmd, accountId, ...rest] = process.argv.slice(2);
const MPC = "v1.signer-prod.testnet";
const DIR = path.join(os.homedir(), ".near-credentials", "testnet");
const provider = new JsonRpcProvider({ url: "https://rpc.testnet.near.org" });
const load = (id) => {
  const creds = JSON.parse(fs.readFileSync(path.join(DIR, `${id}.json`), "utf8"));
  return new Account(id, provider, new KeyPairSigner(KeyPair.fromString(creds.private_key)));
};
const status = (o) => (o.status.SuccessValue !== undefined ? "SUCCESS" : JSON.stringify(o.status).slice(0, 400));

if (cmd === "create") {
  const [sub] = rest;
  const id = `${sub}.${accountId}`;
  const key = KeyPair.fromRandom("ed25519");
  const out = await load(accountId).createAccount({ newAccountId: id, publicKey: key.getPublicKey().toString(), nearToTransfer: 35n * 10n ** 23n });
  fs.writeFileSync(path.join(DIR, `${id}.json`), JSON.stringify({ account_id: id, public_key: key.getPublicKey().toString(), private_key: key.toString() }), { mode: 0o600 });
  console.log("created", id, status(out));
}

if (cmd === "deploy") {
  const [wasm, hub] = rest;
  const account = load(accountId);
  const deployed = await account.deployContract(fs.readFileSync(wasm));
  console.log("deploy", status(deployed));
  if (deployed.status.SuccessValue === undefined) process.exit(1);
  const init = await account.callFunctionRaw({
    contractId: accountId,
    methodName: "new",
    args: { mpc_contract: MPC, hub, finality: "AcceptedOnL2", foreign_tx_domain: 3, secp256k1_domain: 0, ed25519_domain: 1 },
    gas: 30_000_000_000_000n,
  });
  console.log("init", init.transaction.hash, status(init));
  console.log("config", JSON.stringify(await provider.callFunction({ contractId: accountId, method: "get_config", args: {} })));
}

if (cmd === "reject") {
  const { payload } = await buildSignPayload({ rpcUrl: "https://starknet-sepolia-rpc.publicnode.com", txHash: rest[0], match: () => true });
  try {
    const out = await load(accountId).callFunctionRaw({ contractId: accountId, methodName: "sign", args: { sign_payload: payload, message: null }, gas: 300_000_000_000_000n });
    console.log("sign", out.transaction.hash, status(out));
    process.exit(1);
  } catch (e) {
    console.log("refused:", String(e.message ?? e).slice(0, 200));
  }
}

if (cmd === "wallets") {
  const [vault, pathId, domain = "0"] = rest;
  console.log(JSON.stringify(await vaultWallet({ provider, mpc: MPC, signer: accountId, vault, pathId, domain: BigInt(domain) }), (_, x) => (typeof x === "bigint" ? x.toString() : x)));
}

if (cmd === "keys") {
  const keys = await provider.viewAccessKeyList({ accountId, finalityQuery: { finality: "final" } }).catch(() => provider.query({ request_type: "view_access_key_list", account_id: accountId, finality: "final" }));
  console.log(JSON.stringify(keys.keys.map((k) => ({ key: k.public_key, permission: k.access_key.permission }))));
}

if (cmd === "lock") {
  // Never lock an account that does not run the signer: without keys it could never be fixed.
  const expectedHub = rest[0];
  const config = await provider.callFunction({ contractId: accountId, method: "get_config", args: {} }).catch(() => null);
  if (!config) throw new Error(`${accountId} does not run the signer arm: not locking`);
  if (!expectedHub || BigInt(config.hub) !== BigInt(expectedHub)) throw new Error(`hub ${config.hub} differs from ${expectedHub}: not locking`);
  const account = load(accountId);
  const { keys } = await provider.query({ request_type: "view_access_key_list", account_id: accountId, finality: "final" });
  for (const k of keys.filter((k) => k.access_key.permission === "FullAccess")) {
    console.log("delete", k.public_key, status(await account.deleteKey(k.public_key)));
  }
}

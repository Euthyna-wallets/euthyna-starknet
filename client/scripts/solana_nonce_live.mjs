// Live: a Solana devnet transfer by a role, broadcast with a durable nonce (the proof + publication +
// NEAR signature loop takes longer than a blockhash lives). A local helper key is the nonce
// authority and co-signs; the role's wallet pays and transfers.
//   node scripts/solana_nonce_live.mjs   (helper funded: ~/.starknet-credentials/solana-helpers.json)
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


const { ed25519 } = await import("@noble/curves/ed25519.js");
const adapters = await makeAdapters({ ...process.env, STARKNET_RPC: RPC });
const helpers = JSON.parse(fs.readFileSync(path.join(DIR, "solana-helpers.json"), "utf8"));
const authSk = Buffer.from(helpers.authority.secret, "hex");
const nonceSk = Buffer.from(helpers.nonce.secret, "hex");
const authPk = ed25519.getPublicKey(authSk);
const noncePk = ed25519.getPublicKey(nonceSk);
const SYSTEM = new Uint8Array(32);
const RECENT = base58Decode("SysvarRecentB1ockHashes11111111111111111111");
const RENT = base58Decode("SysvarRent111111111111111111111111111111111");
const hx = (b) => bytesToHex(b);
const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return hx(b); };
const u64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return hx(b); };
const send = async (signatures, message) => {
  const msg = Buffer.from(message.slice(2), "hex");
  const tx = Buffer.concat([Buffer.from([signatures.length]), ...signatures.map((s) => Buffer.from(s)), msg]);
  return sol("sendTransaction", [tx.toString("base64"), { encoding: "base64" }]);
};
const confirm = async (sig) => {
  for (let i = 0; i < 40; i++) {
    const st = await sol("getSignatureStatuses", [[sig]]);
    const s = st.value[0];
    if (s?.err) throw new Error(`failed: ${JSON.stringify(s.err)}`);
    if (s?.confirmationStatus === "confirmed" || s?.confirmationStatus === "finalized") return;
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error("not confirmed");
};

// 1. The nonce account (once).
let info = await sol("getAccountInfo", [helpers.nonce.address, { encoding: "jsonParsed" }]);
if (!info.value) {
  const { value: { blockhash } } = await sol("getLatestBlockhash", [{ commitment: "confirmed" }]);
  const rent = await sol("getMinimumBalanceForRentExemption", [80]);
  const message = rp.solanaMessage({
    keys: [hx(authPk), hx(noncePk), hx(SYSTEM), hx(RECENT), hx(RENT)], header: [2, 0, 3], blockhash: hx(base58Decode(blockhash)),
    instructions: [
      { program: 2, accounts: [0, 1], data: `00000000${u64(rent)}${u64(80)}${hx(SYSTEM)}` },
      { program: 2, accounts: [1, 3, 4], data: `06000000${hx(authPk)}` },
    ],
  });
  const m = Buffer.from(message.slice(2), "hex");
  const sig = await send([ed25519.sign(m, authSk), ed25519.sign(m, nonceSk)], message);
  await confirm(sig);
  console.log("nonce account created", helpers.nonce.address, sig);
  info = await sol("getAccountInfo", [helpers.nonce.address, { encoding: "jsonParsed" }]);
}
const nonceValue = info.value.data.parsed.info.blockhash;
console.log("durable nonce", nonceValue);

// 2. The role: two Solana permissions (advance the nonce, transfer to one recipient).
const walletSecret = BigInt(state.solanaWalletSecret ?? process.env.WALLET_SECRET);
const walletPathSol = v.walletPath({ vault: b3.vault, walletSecret, domain: 1n, chain: "solana-devnet" });
const solWallet = await adapters.near.wallet(walletPathSol, 1n);
const solKey = base58Decode(solWallet.address);
const recipient = base58Decode("9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM");
const permissions = [
  { kind: "solana", cluster: "solana-devnet", program: 0n, dataPrefix: "04000000", selfKey: BigInt(`0x${hx(solKey)}`), conditions: [] },
  { kind: "solana", cluster: "solana-devnet", program: 0n, dataPrefix: "02000000", selfKey: BigInt(`0x${hx(solKey)}`), conditions: [{ parent: 0, op: g.OP.AND }, { parent: 0, op: g.OP.EQ_SELF, param: g.SOLANA_ACCOUNT }, { parent: 0, op: g.OP.EQ, param: g.SOLANA_ACCOUNT + 1, value: BigInt(`0x${hx(recipient)}`) }, { parent: 0, op: g.OP.LT, param: 4, value: 10_000_001n }] },
];
const ptree = g.permissionTree(permissions);
const now = BigInt(Math.floor(Date.now() / 1000));
const policy = { expiresAt: now + 86400n, chainIds: [], maxValue: 0n, maxGasCost: 0n, allowedTargets: [], erc20Limits: [], erc20Recipients: [], budget: { period: 0n, limit: 0n }, conditions: [], permissionsRoot: ptree.root, permissionsDepth: ptree.depth, salt: g.randomSalt() };
const role = g.newRole({ gate: b3.gate, vault: b3.vault, roleKey: `0x${hx(crypto.getRandomValues(new Uint8Array(31)))}`, policy, walletSecret });
const action = { Call: [{ to: BigInt(b3.gate), selector: BigInt(hash.getSelectorFromName("register_role")), calldata: [role.inner, role.firstNoteCommitment] }] };
const { receipt: r1 } = await invoke([{ contractAddress: b3.vault, entrypoint: "propose", calldata: [v.actionHash(action)] }]);
const pid = BigInt(r1.events.find((e) => BigInt(e.from_address) === BigInt(b3.vault)).keys[1]);
const { receipt: r2 } = await invoke([{ contractAddress: b3.vault, entrypoint: "execute", calldata: v.executeCalldata(pid, action) }], 300_000_000n);
role.index = roleLeavesIn(r2, b3.gate).find((l) => l.leaf === role.leaf).index;
console.log("role registered, leaf", role.index);
while ((await provider.getBlockNumber()) - 5 < r2.block_number) await new Promise((r) => setTimeout(r, 5000));

// 3. The transaction: [AdvanceNonce(nonce, recent blockhashes, authority), Transfer(role -> recipient)].
const message = rp.solanaMessage({
  keys: [hx(solKey), hx(authPk), hx(noncePk), hx(recipient), hx(SYSTEM), hx(RECENT)], header: [2, 1, 2], blockhash: hx(base58Decode(nonceValue)),
  instructions: [
    { program: 4, accounts: [2, 5, 1], data: "04000000" },
    { program: 4, accounts: [0, 3], data: `02000000${u64(1_000_000)}` },
  ],
});
const payload = { solana: { cluster: "solana-devnet", message } };
const q = g.roleRequest({ chainId: await provider.getChainId(), gate: b3.gate, role, index: role.index, tree: await loadRoleTree(provider, b3.gate), payload, note: role.note, newSalt: g.randomSalt(), permission: [ptree.witness(0), ptree.witness(1)] });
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
    if (out.error) throw new Error(`prover: ${JSON.stringify(out.error).slice(0, 3000)}`);
    return { proof: out.result.proof, proofFacts: out.result.proof_facts, messages: out.result.l2_to_l1_messages };
  },
};
const starknet = {
  isKnownRoot: async (root) => BigInt((await provider.callContract({ contractAddress: b3.gate, entrypoint: "is_known_root", calldata: [num.toHex(root)] }))[0]) === 1n,
  currentRoot: async () => BigInt((await provider.callContract({ contractAddress: b3.gate, entrypoint: "get_root", calldata: [] }))[0]),
  provingBlock: async () => (await provider.getBlockNumber()) - 5,
  blockTimestamp: async (block) => (await provider.getBlockWithTxHashes(block)).timestamp,
  async publish(calldata, { proof, proofFacts }) {
    const { transaction_hash } = await account.execute({ contractAddress: b3.gate, entrypoint: "publish_batch", calldata: calldata.map((x) => num.toHex(x)) }, { tip: 0n, proof, proofFacts, ...(await bounds(1_200_000_000n)) });
    const receipt = await provider.waitForTransaction(transaction_hash);
    if (receipt.execution_status !== "SUCCEEDED") throw new Error(`publish reverted: ${receipt.revert_reason}`);
    return { transactionHash: transaction_hash, receipt };
  },
};
const bundler = new Bundler({ prover, starknet, gate: b3.gate, maxBatch: 1, windowMs: 1000 });
await bundler.submit(q);
const stat = bundler.stats[0];
console.log(`proof ${(stat.provingMs / 1000).toFixed(0)} s, published ${stat.transactionHash}`);
const relayer = new Relayer({ ...adapters, hub: b3.hub, log: (m) => console.log("  relayer:", m) });
const { key: k } = relayer.expect({ path: walletPathSol, domain: 1n, foreign: { solanaMessage: Buffer.from(message.slice(2), "hex") } });
relayer.cursor = stat.receipt.block_number;
for (let i = 0; i < 60 && !relayer.done.has(k); i++) {
  await relayer.poll();
  if (!relayer.done.has(k)) await new Promise((r) => setTimeout(r, 2000));
}
const roleSig = Buffer.from(relayer.done.get(k).signature, "hex");
const m = Buffer.from(message.slice(2), "hex");
const sig = await send([roleSig, ed25519.sign(m, authSk)], message);
await confirm(sig);
console.log("Solana devnet transfer from the role's wallet", solWallet.address, ":", sig);

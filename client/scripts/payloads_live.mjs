// Live: one role signs on four kinds of payloads in ONE proof: a Solana devnet transfer (ed25519),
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
// WALLET_SECRET: reuse a wallet set (e.g. one funded on Solana devnet); default: a fresh one.
const walletSecret = process.env.WALLET_SECRET ? BigInt(process.env.WALLET_SECRET) : g.randomSalt();
console.log("wallet secret", `0x${walletSecret.toString(16)}`);
const pathOf = (domain, chain) => v.walletPath({ vault: b3.vault, walletSecret, domain, chain });
const evm = await adapters.near.wallet(pathOf(0n, 84532), 0n);
const solWallet = await adapters.near.wallet(pathOf(1n, "solana-devnet"), 1n);
const btcWallet = await adapters.near.wallet(pathOf(0n, "bitcoin-testnet"), 0n);
const solKey = base58Decode(solWallet.address);
const btc = rp.p2wpkh(btcWallet.publicKey, "bitcoin-testnet");
console.log("wallets:", evm.address, solWallet.address, btc.address);

// --- the role: four permissions, no budget (each request names its own fresh nullifier)
const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const SPENDER = "0x2222222222222222222222222222222222222222";
const permitDomain = { name: "USDC", version: "2", chainId: 84532, verifyingContract: USDC };
const domainSeparator = BigInt(hashDomain({ domain: permitDomain, types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "chainId", type: "uint256" }, { name: "verifyingContract", type: "address" }] } }));
const typeHash = BigInt(keccak256(toHex("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")));
const SESSION = "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b";
const solRecipient = base58Decode("9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM");
const permissions = [
  { kind: "typed", chainId: 84532, domainSeparator, typeHash, conditions: [{ parent: 0, op: g.OP.AND }, { parent: 0, op: g.OP.EQ_SELF, param: 0 }, { parent: 0, op: g.OP.EQ, param: 1, value: BigInt(SPENDER) }, { parent: 0, op: g.OP.LT, param: 2, value: 10_000_001n }] },
  { kind: "solana", cluster: "solana-devnet", program: 0n, dataPrefix: "02000000", selfKey: BigInt(`0x${bytesToHex(solKey)}`), conditions: [{ parent: 0, op: g.OP.AND }, { parent: 0, op: g.OP.EQ_SELF, param: g.SOLANA_ACCOUNT }, { parent: 0, op: g.OP.EQ, param: g.SOLANA_ACCOUNT + 1, value: BigInt(`0x${bytesToHex(solRecipient)}`) }, { parent: 0, op: g.OP.LT, param: 4, value: 10_000_001n }] },
  { kind: "bitcoin", network: "bitcoin-testnet", selfPubkeyHash: BigInt(`0x${btc.pubkeyHash}`), recipients: [], maxAmount: 100_000n, maxFee: 5_000n, price: 0n },
  { kind: "delegation", chainId: 84532, address: SESSION },
];
const tree = g.permissionTree(permissions);
const now = BigInt(Math.floor(Date.now() / 1000));
const policy = { expiresAt: now + 7n * 86400n, chainIds: [84532], maxValue: 0n, maxGasCost: 0n, allowedTargets: [], erc20Limits: [], erc20Recipients: [], budget: { period: 0n, limit: 0n }, conditions: [], permissionsRoot: tree.root, permissionsDepth: tree.depth, selfAddress: BigInt(evm.address), salt: g.randomSalt() };
const roleKey = `0x${bytesToHex(crypto.getRandomValues(new Uint8Array(31)))}`;
const role = g.newRole({ gate: b3.gate, vault: b3.vault, roleKey, policy, walletSecret });
{
  const action = { Call: [{ to: BigInt(b3.gate), selector: BigInt(hash.getSelectorFromName("register_role")), calldata: [role.inner, role.firstNoteCommitment] }] };
  const { receipt } = await invoke([{ contractAddress: b3.vault, entrypoint: "propose", calldata: [v.actionHash(action)] }]);
  const id = BigInt(receipt.events.find((e) => BigInt(e.from_address) === BigInt(b3.vault)).keys[1]);
  const { transaction_hash, receipt: r2 } = await invoke([{ contractAddress: b3.vault, entrypoint: "execute", calldata: v.executeCalldata(id, action) }], 300_000_000n);
  role.index = roleLeavesIn(r2, b3.gate).find((l) => l.leaf === role.leaf).index;
  console.log("role registered", transaction_hash, "leaf index", role.index);
}

// --- the four payloads
const encoded = encodeAbiParameters([{ type: "bytes32" }, { type: "address" }, { type: "address" }, { type: "uint256" }, { type: "uint256" }, { type: "uint256" }], [toHex(typeHash, { size: 32 }), evm.address, SPENDER, 5_000_000n, 0n, now + 3600n]);
const typed = { typed: { chainId: 84532, domainSeparator, encoded } };
// Solana: airdrop to the role's wallet, then a 0.001 SOL transfer.
try {
  const sig = await sol("requestAirdrop", [solWallet.address, 1_000_000_000]);
  console.log("devnet airdrop", sig);
  for (let i = 0; i < 30; i++) {
    const st = await sol("getSignatureStatuses", [[sig]]);
    if (st.value[0]?.confirmationStatus === "confirmed" || st.value[0]?.confirmationStatus === "finalized") break;
    await new Promise((r) => setTimeout(r, 2000));
  }
} catch (e) {
  console.log("airdrop refused:", String(e.message).slice(0, 160));
}
// Wait until the registration's block can be proved against.
const registeredAt = await provider.getBlockNumber();
while ((await provider.getBlockNumber()) - 5 < registeredAt) await new Promise((r) => setTimeout(r, 5000));
// The blockhash is valid ~60 s: fetched as late as possible.
const { value: { blockhash } } = await sol("getLatestBlockhash", [{ commitment: "confirmed" }]);
const blockhashAt = Date.now();
const lamports = new Uint8Array(8);
new DataView(lamports.buffer).setBigUint64(0, 1_000_000n, true);
const message = rp.solanaMessage({ keys: [bytesToHex(solKey), bytesToHex(solRecipient), "00".repeat(32)], header: [1, 0, 1], blockhash: bytesToHex(base58Decode(blockhash)), instructions: [{ program: 2, accounts: [0, 1], data: `02000000${bytesToHex(lamports)}` }] });
const solana = { solana: { cluster: "solana-devnet", message } };
const bitcoin = { bitcoin: { network: "bitcoin-testnet", version: 2, locktime: 0, pubkeyHash: btc.pubkeyHash, inputs: [{ txid: "11".repeat(32), vout: 0, amount: 60_000, sequence: 0xfffffffd }, { txid: "22".repeat(32), vout: 1, amount: 30_000, sequence: 0xfffffffd }], outputs: [{ amount: 50_000, script: `0014${"33".repeat(20)}` }, { amount: 38_000, script: btc.script }] } };
const delegation = { delegation: { chainId: 84532, address: SESSION, nonce: 0 } };
const ONLY = process.env.ONLY;
const payloads = [typed, solana, bitcoin, delegation];

// --- one proof, one publication
const chainId = await provider.getChainId();
const roleTree = await loadRoleTree(provider, b3.gate);
const chosen = payloads.map((p, k) => [p, k]).filter(([, k]) => !ONLY || ["typed", "solana", "bitcoin", "delegation"][k] === ONLY);
const requests = chosen.map(([payload, k]) => g.roleRequest({ chainId, gate: b3.gate, role, index: role.index, tree: roleTree, payload, note: role.note, newSalt: g.randomSalt(), permission: tree.witness(k) }));
const reqOf = (name) => requests[chosen.findIndex(([, k]) => ["typed", "solana", "bitcoin", "delegation"][k] === name)];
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
  async isKnownRoot(root) {
    return BigInt((await provider.callContract({ contractAddress: b3.gate, entrypoint: "is_known_root", calldata: [num.toHex(root)] }))[0]) === 1n;
  },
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
// MAX_BATCH=1: one proof per payload (a proof of all four needs more than 24 GB of memory).
const bundler = new Bundler({ prover, starknet, gate: b3.gate, maxBatch: Number(process.env.MAX_BATCH ?? 4), windowMs: 30_000, log: (m) => console.log("  bundler:", m) });
const entries = [];
for (const q of requests) entries.push(bundler.submit(q));
await Promise.all(entries);
for (const stat of bundler.stats) console.log(`proof ${(stat.provingMs / 1000).toFixed(0)} s, publish ${stat.transactionHash}: ${stat.size} request(s), L2 gas ${stat.receipt.execution_resources.l2_gas}, fee ${Number(BigInt(stat.receipt.actual_fee.amount)) / 1e18} STRK`);
const stat = bundler.stats[0];

// --- NEAR signatures
const relayer = new Relayer({ ...adapters, hub: b3.hub, log: (m) => console.log("  relayer:", m) });
const has = (name) => !!reqOf(name);
const kTyped = has("typed") && relayer.expectSignature({ path: pathOf(0n, 84532), hash: reqOf("typed").digest }).key;
const kSol = has("solana") && relayer.expect({ path: pathOf(1n, "solana-devnet"), domain: 1n, foreign: { solanaMessage: Buffer.from(message.slice(2), "hex") } }).key;
const btcExp = has("bitcoin") && relayer.expectBitcoin({ path: pathOf(0n, "bitcoin-testnet"), payload: bitcoin.bitcoin });
const kAuth = has("delegation") && relayer.expectSignature({ path: pathOf(0n, 84532), hash: reqOf("delegation").digest }).key;
const expected = relayer.pending.size;
relayer.cursor = Math.min(...bundler.stats.map((x) => x.receipt.block_number));
for (let i = 0; i < 60 && relayer.pending.size; i++) {
  await relayer.poll();
  if (relayer.pending.size) await new Promise((r) => setTimeout(r, 1000));
}
console.log(`NEAR signed ${relayer.done.size}/${expected}`);
if (kSol) {
  // Broadcast first: the blockhash is about to expire.
  const solOut = relayer.done.get(kSol);
  const signed = new Uint8Array([1, ...Buffer.from(solOut.signature, "hex"), ...Buffer.from(message.slice(2), "hex")]);
  try {
    const txSig = await sol("sendTransaction", [Buffer.from(signed).toString("base64"), { encoding: "base64" }]);
    console.log("Solana devnet tx", txSig, `(${((Date.now() - blockhashAt) / 1000).toFixed(0)} s after the blockhash)`);
  } catch (e) {
    console.log("Solana broadcast:", String(e.message).slice(0, 200), `(${((Date.now() - blockhashAt) / 1000).toFixed(0)} s after the blockhash)`);
  }
  const { ed25519 } = await import("@noble/curves/ed25519.js");
  console.log("Solana signature verifies for the role's wallet:", ed25519.verify(Buffer.from(solOut.signature, "hex"), Buffer.from(message.slice(2), "hex"), solKey));
}
if (kTyped) console.log("EIP-712 Permit signed by", await recoverAddress({ hash: v.hex32(reqOf("typed").digest), signature: relayer.done.get(kTyped).signature }), "(role wallet", evm.address + ")");
if (kAuth) {
  const authSig = relayer.done.get(kAuth).signature;
  const sigObj = { r: authSig.slice(0, 66), s: `0x${authSig.slice(66, 130)}`, yParity: parseInt(authSig.slice(130), 16) - 27 };
  console.log("EIP-7702 authorization signed by", await recoverAuthorizationAddress({ authorization: { chainId: 84532, address: SESSION, nonce: 0, ...sigObj } }));
}
if (btcExp) {
  const btcOut = relayer.done.get(btcExp.keys[btcExp.keys.length - 1]);
  console.log("Bitcoin testnet tx", btcExp.txid, "assembled:", btcOut.signedTransaction?.length / 2, "bytes (inputs are not real UTXOs: not broadcast)");
}
state.payloads = { role: { leaf: String(role.leaf), index: String(role.index) }, publish: bundler.stats.map((x) => x.transactionHash), wallets: { evm: evm.address, solana: solWallet.address, bitcoin: btc.address } };
fs.writeFileSync(stateFile, JSON.stringify({ ...JSON.parse(fs.readFileSync(stateFile, "utf8")), payloads: state.payloads }, null, 2), { mode: 0o600 });
void secp256k1;

// Live: a shielded vault on Sepolia (a multisig that is only a commitment), with real STARK proofs.
// Needs the hub deployed by `bundler_live.mjs deploy` (it deploys the shielded vaults too), a funded
// Sepolia deployer (it relays: creation and publications), the NEAR relayer account, and a prover.
//   node scripts/shielded_live.mjs create         (two Ethereum owner keys, threshold 2; first state)
//   node scripts/shielded_live.mjs sign [value]   (both owners approve a Base Sepolia transfer from the
//                                                  vault's wallet; proof, publish, NEAR signature, broadcast)
// Run on Sepolia 2026-12-18 (see README).
import fs from "node:fs";
import nodeHttp from "node:http";
import os from "node:os";
import path from "node:path";
import { Account, RpcProvider, hash, num } from "starknet";
import { createPublicClient, http as viemHttp, keccak256 } from "viem";
import * as box from "../state_box.mjs";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import * as v from "../vault.mjs";
import * as sh from "../shielded.mjs";
import { Relayer, evmTxHash } from "../relayer/core.mjs";
import { makeAdapters } from "../relayer/adapters.mjs";

const DIR = path.join(os.homedir(), ".starknet-credentials");
const stateFile = path.join(DIR, "sepolia-euthyna.json");
const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, (_, x) => (typeof x === "bigint" ? `${x}n` : x), 2), { mode: 0o600 });
const big = (o) => JSON.parse(JSON.stringify(o), (_, x) => (typeof x === "string" && /^-?\d+n$/.test(x) ? BigInt(x.slice(0, -1)) : x));
const RPC = process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia";
const PROVER = process.env.PROVER_URL ?? "http://127.0.0.1:3000";
const SIGNER = process.env.NEAR_SIGNER ?? "signer-v6.euthyna-sn-relay-470256.testnet";
const CHAIN = 84532;
const provider = new RpcProvider({ nodeUrl: RPC });
const key = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-deployer.json"), "utf8"));
const account = new Account({ provider, address: key.address, signer: key.private_key });
const b3 = big(state.bundler ?? {});
if (!b3.shielded) throw new Error("no shielded vaults: run `bundler_live.mjs deploy` with the current contracts");
const sv = big(state.shielded ?? {});
const price = async () => (BigInt((await provider.getBlockWithTxHashes("latest")).l2_gas_price.price_in_fri) * 105n) / 100n;
const bounds = async (l2) => ({ resourceBounds: { l1_gas: { max_amount: 0n, max_price_per_unit: 70_000_000_000_000n }, l2_gas: { max_amount: l2, max_price_per_unit: await price() }, l1_data_gas: { max_amount: 60_000n, max_price_per_unit: 2_000_000_000n } } });
// The state sealed for the owners (state_box.mjs); each owner's box key comes from its signature of
// BOX_KEY_MESSAGE, so it has nothing new to keep.
const boxKeyOf = async (k) => box.boxKeyFromSeed(Buffer.from(keccak256(await privateKeyToAccount(k).signMessage({ message: box.BOX_KEY_MESSAGE })).slice(2), "hex"));
const blobOf = async (st) => box.sealState({ state: st, recipients: await Promise.all(sv.keys.map(async (k) => (await boxKeyOf(k)).publicKey)) });

const [cmd, arg] = process.argv.slice(2);

if (cmd === "create") {
  const keys = [generatePrivateKey(), generatePrivateKey()];
  const owners = keys.map((k) => v.owner(v.OWNER_ETHEREUM, privateKeyToAccount(k).address));
  const first = { idSeed: v.randomSecret(), config: { owners, threshold: 2, guardians: [], guardianThreshold: 0, adminDelay: 3600, recoveryDelay: 0 }, nonce: 0n, pendingKind: 0n, pendingHash: 0n, pendingAfter: 0n, salt: v.randomSecret() };
  sv.keys = keys;
  const blob = await blobOf(first);
  const { transaction_hash } = await account.execute({ contractAddress: b3.shielded, entrypoint: "create", calldata: [sh.stateCommitment(first), BigInt(blob.length), ...blob].map((x) => num.toHex(x)) }, await bounds(50_000_000n));
  const created = await provider.waitForTransaction(transaction_hash);
  sv.publishedBlock = created.block_number;
  const walletSecret = v.walletSecret({ seed: first.idSeed, chain: CHAIN });
  const wallet = v.walletPath({ vault: sh.vaultId(first.idSeed), walletSecret, domain: 0n, chain: CHAIN });
  Object.assign(sv, { keys, state: first, walletSecret, wallet });
  state.shielded = sv;
  save();
  console.log("shielded vault created:", transaction_hash, "wallet path", num.toHex(wallet));
}

if (cmd === "sign") {
  const adapters = await makeAdapters({ ...process.env, NEAR_ACCOUNT: process.env.NEAR_ACCOUNT ?? "euthyna-sn-relay-470256.testnet", NEAR_SIGNER: SIGNER, EVM_RPC_84532: "https://sepolia.base.org", STARKNET_RPC: RPC });
  const base = createPublicClient({ transport: viemHttp("https://sepolia.base.org") });
  // The state from the chain alone (what an owner on a new device does).
  const { events } = await provider.getEvents({ address: b3.shielded, keys: [[num.toHex(BigInt(hash.getSelectorFromName("StatePublished")))]], from_block: { block_number: Math.max((await provider.getBlockNumber()) - 50_000, 0) }, chunk_size: 1000 });
  const parsed = events.map((e) => ({ commitment: BigInt(e.keys[1]), blob: e.data.slice(1).map(BigInt) }));
  const isSpent = async (nf) => BigInt((await provider.callContract({ contractAddress: b3.shielded, entrypoint: "is_spent", calldata: [num.toHex(nf)] }))[0]) === 1n;
  const [synced] = await box.syncVault({ events: parsed, boxKey: await boxKeyOf(sv.keys[0]), isSpent });
  if (!synced || sh.stateCommitment(synced.state) !== sh.stateCommitment(sv.state)) throw new Error("the state read from the chain is not the local one");
  console.log("state synced from the chain, nonce", synced.state.nonce);
  const { address: from } = await adapters.near.wallet(sv.wallet);
  const [nonce, block, tip] = await Promise.all([base.getTransactionCount({ address: from }), base.getBlock(), base.request({ method: "eth_maxPriorityFeePerGas" }).then(BigInt)]);
  const tx = { chainId: CHAIN, nonce, to: from, value: BigInt(arg ?? 1000), data: "0x", gas: 21000n, maxFeePerGas: block.baseFeePerGas * 2n + tip, maxPriorityFeePerGas: tip };
  const action = { SignForeign: { walletSecret: sv.walletSecret, domain: 0n, chain: CHAIN, payload: v.hex32(evmTxHash(tx)).slice(2) } };
  const chainId = BigInt(await provider.getChainId());
  const digest = sh.approvalDigest({ chainId, contract: b3.shielded, commitment: sh.stateCommitment(sv.state), actionHash: sh.actionHash(action) });
  const approvals = [];
  for (const k of sv.keys) {
    const owner = privateKeyToAccount(k);
    approvals.push({ signer: v.owner(v.OWNER_ETHEREUM, owner.address), signature: v.ethSignatureFelts(await v.ethApproval({ account: owner, digest })) });
  }
  const newSalt = v.randomSecret();
  // Prove against a block that already holds the current state (a just-published state is not
  // in older blocks).
  while ((await provider.getBlockNumber()) - 5 < Number(sv.publishedBlock ?? 0)) await new Promise((res) => setTimeout(res, 5000));
  const provingBlock = (await provider.getBlockNumber()) - 5;
  const now = BigInt((await provider.getBlockWithTxHashes(provingBlock)).timestamp);
  const next = sh.nextState(sv.state, action, { newSalt, now });
  const blob = await blobOf(next);
  const request = { state: sv.state, action, approvals, newSalt, blobHash: sh.blobHash(blob) };
  const virtualTx = {
    type: "INVOKE", version: "0x3", sender_address: num.toHex(b3.shielded), calldata: sh.authorizeActionsCalldata(b3.shielded, [request]).map((x) => num.toHex(x)), signature: [], nonce: "0x0",
    resource_bounds: { l1_gas: { max_amount: "0x0", max_price_per_unit: "0x0" }, l2_gas: { max_amount: "0x3b9aca00", max_price_per_unit: "0x0" }, l1_data_gas: { max_amount: "0x0", max_price_per_unit: "0x0" } },
    tip: "0x0", paymaster_data: [], account_deployment_data: [], nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
  };
  const t0 = Date.now();
  const proved = await new Promise((resolve, reject) => {
    const url = new URL(PROVER);
    const req = nodeHttp.request({ hostname: url.hostname, port: url.port, method: "POST", headers: { "Content-Type": "application/json" }, timeout: 0 }, (res) => {
      let d = "";
      res.on("data", (c) => (d += c));
      res.on("end", () => resolve(JSON.parse(d)));
    });
    req.on("error", reject);
    req.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "starknet_proveTransaction", params: { block_id: { block_number: provingBlock }, transaction: virtualTx } }));
  });
  if (proved.error) throw new Error(`prover: ${JSON.stringify(proved.error).slice(0, 3000)}`);
  console.log(`proved in ${((Date.now() - t0) / 1000).toFixed(0)} s`);
  const entries = sh.decodeBatchMessage(proved.result.l2_to_l1_messages[0].payload);
  const { transaction_hash } = await account.execute(
    { contractAddress: b3.shielded, entrypoint: "publish_batch", calldata: sh.publishBatchCalldata(entries, [blob]).map((x) => num.toHex(x)) },
    { tip: 0n, proof: proved.result.proof, proofFacts: proved.result.proof_facts, ...(await bounds(BigInt(process.env.PUBLISH_GAS ?? 1_200_000_000))) },
  );
  const receipt = await provider.waitForTransaction(transaction_hash);
  if (receipt.execution_status !== "SUCCEEDED") throw new Error(`publish reverted: ${receipt.revert_reason}`);
  console.log("published", transaction_hash);
  sv.state = next;
  sv.publishedBlock = receipt.block_number;
  state.shielded = sv;
  save();
  const relayer = new Relayer({ ...adapters, hub: b3.hub, log: (m) => console.log("  relayer:", m) });
  const { key: requestKey } = relayer.expect({ path: sv.wallet, foreign: { evmTx: tx } });
  relayer.cursor = receipt.block_number;
  for (let i = 0; i < 40 && relayer.pending.size; i++) {
    await relayer.poll();
    if (relayer.pending.size) await new Promise((res) => setTimeout(res, 3000));
  }
  const out = relayer.done.get(requestKey);
  console.log("signed by the NEAR arm, from", from, "broadcast:", JSON.stringify(out?.broadcast));
}

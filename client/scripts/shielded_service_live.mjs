// Live: the shielded-vault service end to end on Sepolia. A vault with three Ethereum owners
// (threshold 2) is created with its state sealed for them; a transfer from its Base Sepolia wallet
// is proposed; two owners approve (signatures checked by the service, then in the proof); the
// service proves, publishes, has the NEAR arm sign and broadcasts.
//   BASE_FUNDER_KEY=0x... node scripts/shielded_service_live.mjs
import fs from "node:fs";
import nodeHttp from "node:http";
import os from "node:os";
import path from "node:path";
import { Account, RpcProvider, num } from "starknet";
import { createPublicClient, createWalletClient, http, keccak256, parseEther } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import * as v from "../vault.mjs";
import * as sh from "../shielded.mjs";
import * as box from "../state_box.mjs";
import { Relayer, evmTxHash } from "../relayer/core.mjs";
import { makeAdapters } from "../relayer/adapters.mjs";
import { ShieldedService } from "../relayer/shielded_service.mjs";

const DIR = path.join(os.homedir(), ".starknet-credentials");
const state0 = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-euthyna.json"), "utf8"));
const RPC = process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia/rpc/v0_10";
const provider = new RpcProvider({ nodeUrl: RPC });
const key = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-deployer.json"), "utf8"));
const account = new Account({ provider, address: key.address, signer: key.private_key });
const contract = state0.bundler.shielded;
const price = async () => (BigInt((await provider.getBlockWithTxHashes("latest")).l2_gas_price.price_in_fri) * 105n) / 100n;
const bounds = async (l2) => ({ resourceBounds: { l1_gas: { max_amount: 0n, max_price_per_unit: 70_000_000_000_000n }, l2_gas: { max_amount: l2, max_price_per_unit: await price() }, l1_data_gas: { max_amount: 60_000n, max_price_per_unit: 2_000_000_000n } } });
let lastBlock = 0;
const starknet = {
  chainId: async () => BigInt(await provider.getChainId()),
  async provingBlock() {
    while ((await provider.getBlockNumber()) - 5 < lastBlock) await new Promise((r) => setTimeout(r, 5000));
    return (await provider.getBlockNumber()) - 5;
  },
  blockTimestamp: async (b) => (await provider.getBlockWithTxHashes(b)).timestamp,
  async publish(calldata, { proof, proofFacts }) {
    const { transaction_hash } = await account.execute({ contractAddress: contract, entrypoint: "publish_batch", calldata: calldata.map((x) => num.toHex(x)) }, { tip: 0n, proof, proofFacts, ...(await bounds(1_200_000_000n)) });
    const r = await provider.waitForTransaction(transaction_hash);
    if (r.execution_status !== "SUCCEEDED") throw new Error(`publish reverted: ${r.revert_reason}`);
    lastBlock = r.block_number;
    return { transactionHash: transaction_hash, blockNumber: r.block_number };
  },
  async create(commitment, blob) {
    const { transaction_hash } = await account.execute({ contractAddress: contract, entrypoint: "create", calldata: [commitment, BigInt(blob.length), ...blob].map((x) => num.toHex(x)) }, await bounds(50_000_000n));
    lastBlock = (await provider.waitForTransaction(transaction_hash)).block_number;
    return { transactionHash: transaction_hash };
  },
};
const prover = {
  async prove({ block, virtualTx }) {
    const out = await new Promise((resolve, reject) => {
      const url = new URL(process.env.PROVER_URL ?? "http://127.0.0.1:3000");
      const req = nodeHttp.request({ hostname: url.hostname, port: url.port, method: "POST", headers: { "Content-Type": "application/json" }, timeout: 0 }, (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => resolve(JSON.parse(d)));
      });
      req.on("error", reject);
      req.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "starknet_proveTransaction", params: { block_id: { block_number: block }, transaction: virtualTx } }));
    });
    if (out.error) throw new Error(`prover: ${JSON.stringify(out.error).slice(0, 2000)}`);
    return { proof: out.result.proof, proofFacts: out.result.proof_facts, messages: out.result.l2_to_l1_messages };
  },
};
const adapters = await makeAdapters({ ...process.env, EVM_RPC_84532: "https://sepolia.base.org", STARKNET_RPC: RPC });
const relayer = new Relayer({ ...adapters, hub: state0.bundler.hub, log: (m) => console.log("  relayer:", m) });
const service = new ShieldedService({ starknet, prover, relayer, contract, log: (m) => console.log("  service:", m) });

// Three owners; each owner's box key comes from its signature (nothing new to keep).
const keys = [generatePrivateKey(), generatePrivateKey(), generatePrivateKey()];
const boxOf = async (k) => box.boxKeyFromSeed(Buffer.from(keccak256(await privateKeyToAccount(k).signMessage({ message: box.BOX_KEY_MESSAGE })).slice(2), "hex"));
const recipients = await Promise.all(keys.map(async (k) => (await boxOf(k)).publicKey));
const state = { idSeed: v.randomSecret(), config: { owners: keys.map((k) => v.owner(v.OWNER_ETHEREUM, privateKeyToAccount(k).address)), threshold: 2, guardians: [], guardianThreshold: 0, adminDelay: 0, recoveryDelay: 0 }, nonce: 0n, pendingKind: 0n, pendingHash: 0n, pendingAfter: 0n, salt: v.randomSecret() };
console.log("vault created:", (await service.create({ state, recipients })).transactionHash);

// Its Base Sepolia wallet, funded for the test.
const walletSecret = v.walletSecret({ seed: state.idSeed, chain: 84532 });
const walletPath = v.walletPath({ vault: sh.vaultId(state.idSeed), walletSecret, domain: 0n, chain: 84532 });
const { address: wallet } = await adapters.near.wallet(walletPath, 0n);
const base = createPublicClient({ chain: baseSepolia, transport: http("https://sepolia.base.org") });
const funder = createWalletClient({ account: privateKeyToAccount(process.env.BASE_FUNDER_KEY.startsWith("0x") ? process.env.BASE_FUNDER_KEY : `0x${process.env.BASE_FUNDER_KEY}`), chain: baseSepolia, transport: http("https://sepolia.base.org") });
await base.waitForTransactionReceipt({ hash: await funder.sendTransaction({ to: wallet, value: parseEther("0.0005") }) });
const [block, tip] = await Promise.all([base.getBlock(), base.request({ method: "eth_maxPriorityFeePerGas" }).then(BigInt)]);
const tx = { chainId: 84532, nonce: 0, to: privateKeyToAccount(keys[0]).address, value: 1234n, data: "0x", gas: 21000n, maxFeePerGas: block.baseFeePerGas * 2n + tip, maxPriorityFeePerGas: tip };
const action = { SignForeign: { walletSecret, domain: 0n, chain: 84532, payload: v.hex32(evmTxHash(tx)).slice(2) } };

const { id, digest } = await service.propose({ state, action, recipients, foreign: { evmTx: tx } });
console.log("proposal", id, "digest", digest);
for (const k of [keys[0], keys[2]]) {
  const acct = privateKeyToAccount(k);
  const r = await service.approve(id, { signer: { kind: v.OWNER_ETHEREUM, id: acct.address }, signature: v.ethSignatureFelts(await v.ethApproval({ account: acct, digest: BigInt(digest) })) });
  console.log("approval", r);
}
for (let i = 0; i < 60; i++) {
  await relayer.poll();
  const out = service.result(id);
  if (out.signedTransaction) {
    console.log("signed by the arm from", out.wallet, "broadcast", JSON.stringify(out.broadcast));
    if (typeof out.broadcast === "string") console.log("Base tx mined:", (await base.waitForTransactionReceipt({ hash: out.broadcast })).status);
    break;
  }
  await new Promise((r) => setTimeout(r, 3000));
}

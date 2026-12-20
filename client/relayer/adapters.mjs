// Real adapters of the relayer: Starknet (starknet.js), NEAR signer arm (near-api-js), EVM (viem).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, RpcProvider, num } from "starknet";
import { Account as NearAccount, JsonRpcProvider, KeyPair, KeyPairSigner } from "near-api-js";
import { createPublicClient, http } from "viem";
import { vaultWallet } from "../vault.mjs";
import { RoleTree } from "../gate.mjs";
import { ROLE_LEAF_SELECTOR, roleLeavesIn } from "../roles.mjs";

const expand = (p) => p.replace(/^~/, os.homedir());

/** Fee caps: Sepolia public nodes cannot always estimate fees for Sierra 1.10 classes
 *  (see README), so the relayer bounds them from the current L2 gas price. */
async function bounds(rpcUrl, l2 = 80_000_000n) {
  const latest = await fetch(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "starknet_getBlockWithTxHashes", params: ["latest"] }),
  }).then((r) => r.json());
  // L1 prices move a lot on Sepolia (data gas from 2e9 to 9e10 fri): twice the current one.
  const atLeast = (floor, price) => {
    const twice = BigInt(price ?? 0) * 2n;
    return twice > floor ? twice : floor;
  };
  return {
    resourceBounds: {
      l1_gas: { max_amount: 0n, max_price_per_unit: atLeast(70_000_000_000_000n, latest.result.l1_gas_price?.price_in_fri) },
      l2_gas: { max_amount: l2, max_price_per_unit: (BigInt(latest.result.l2_gas_price.price_in_fri) * 105n) / 100n },
      l1_data_gas: { max_amount: 20_000n, max_price_per_unit: atLeast(2_000_000_000n, latest.result.l1_data_gas_price?.price_in_fri) },
    },
  };
}

export async function makeAdapters(env) {
  const rpcUrl = env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia";
  const provider = new RpcProvider({ nodeUrl: rpcUrl });
  const key = JSON.parse(fs.readFileSync(expand(env.STARKNET_KEY_FILE ?? "~/.starknet-credentials/sepolia-deployer.json"), "utf8"));
  const account = new Account({ provider, address: key.address, signer: key.private_key });

  const starknet = {
    rpcUrl,
    async invoke(calls) {
      const { transaction_hash } = await account.execute(
        calls.map((c) => ({ ...c, calldata: c.calldata.map((x) => num.toHex(x)) })),
        await bounds(rpcUrl, BigInt(env.INVOKE_GAS ?? 80_000_000)),
      );
      const receipt = await provider.waitForTransaction(transaction_hash);
      if (receipt.execution_status && receipt.execution_status !== "SUCCEEDED") throw new Error(`reverted: ${receipt.revert_reason ?? transaction_hash}`);
      return { transactionHash: transaction_hash, receipt };
    },
    async finality(txHash) {
      return (await provider.getTransactionStatus(txHash)).finality_status;
    },
    async call(contractAddress, entrypoint, calldata) {
      return (await provider.callContract({ contractAddress, entrypoint, calldata: calldata.map((x) => num.toHex(x)) }))[0];
    },
    async events({ address, keys, fromBlock }) {
      const latest = await provider.getBlockNumber();
      const from = fromBlock ?? latest;
      if (from > latest) return { events: [], lastBlock: latest };
      const events = [];
      let token;
      do {
        const page = await provider.getEvents({ address: num.toHex(address), keys, from_block: { block_number: from }, to_block: { block_number: latest }, chunk_size: 100, continuation_token: token });
        events.push(...page.events);
        token = page.continuation_token;
      } while (token);
      return { events, lastBlock: latest };
    },
  };

  const nearRpc = new JsonRpcProvider({ url: env.NEAR_RPC ?? "https://test.rpc.fastnear.com" });
  const creds = JSON.parse(fs.readFileSync(path.join(os.homedir(), ".near-credentials", "testnet", `${env.NEAR_ACCOUNT}.json`), "utf8"));
  const nearAccount = new NearAccount(env.NEAR_ACCOUNT, nearRpc, new KeyPairSigner(KeyPair.fromString(creds.private_key)));
  const mpc = env.NEAR_MPC ?? "v1.signer-prod.testnet";
  const near = {
    async sign(signPayload, message) {
      const out = await nearAccount.callFunctionRaw({ contractId: env.NEAR_SIGNER, methodName: "sign", args: { sign_payload: signPayload, message }, gas: 300_000_000_000_000n });
      if (out.status.SuccessValue === undefined) throw new Error(`NEAR sign failed: ${JSON.stringify(out.status).slice(0, 300)}`);
      return JSON.parse(Buffer.from(out.status.SuccessValue, "base64").toString());
    },
    wallet: (path, domain = 0n) => vaultWallet({ provider: nearRpc, mpc, signer: env.NEAR_SIGNER, path, domain }),
  };

  const evm = {
    async broadcast(chainId, raw) {
      const url = env[`EVM_RPC_${chainId}`];
      if (!url) return null;
      return createPublicClient({ transport: http(url) }).request({ method: "eth_sendRawTransaction", params: [raw] });
    },
  };
  // Shielded vaults: publication with the proof attached, creation, proving-block timing.
  let lastBlock = 0;
  // A pre-confirmed receipt has no block number yet: wait for the block (the next proof must see it).
  const minedIn = async (hash) => {
    for (;;) {
      const r = await provider.getTransactionReceipt(hash);
      if (r.block_number !== undefined) return r;
      await new Promise((res) => setTimeout(res, 2000));
    }
  };
  const shielded = env.SHIELDED_VAULTS && {
    chainId: async () => BigInt(await provider.getChainId()),
    async provingBlock() {
      // One read: public RPCs balance between nodes that may lag behind each other.
      for (;;) {
        const block = (await provider.getBlockNumber()) - 5;
        if (block >= lastBlock) return block;
        await new Promise((r) => setTimeout(r, 5000));
      }
    },
    blockTimestamp: async (b) => (await provider.getBlockWithTxHashes(b)).timestamp,
    async publish(calldata, { proof, proofFacts }) {
      const { transaction_hash } = await account.execute({ contractAddress: env.SHIELDED_VAULTS, entrypoint: "publish_batch", calldata: calldata.map((x) => num.toHex(x)) }, { tip: 0n, proof, proofFacts, ...(await bounds(rpcUrl, BigInt(env.PUBLISH_GAS ?? 1_200_000_000))) });
      const r = await provider.waitForTransaction(transaction_hash);
      if (r.execution_status !== "SUCCEEDED") throw new Error(`publish reverted: ${r.revert_reason}`);
      lastBlock = (await minedIn(transaction_hash)).block_number;
      return { transactionHash: transaction_hash, blockNumber: lastBlock };
    },
    async create(commitment, blob) {
      const { transaction_hash } = await account.execute({ contractAddress: env.SHIELDED_VAULTS, entrypoint: "create", calldata: [commitment, BigInt(blob.length), ...blob].map((x) => num.toHex(x)) }, await bounds(rpcUrl, 50_000_000n));
      await provider.waitForTransaction(transaction_hash);
      lastBlock = (await minedIn(transaction_hash)).block_number;
      return { transactionHash: transaction_hash, blockNumber: lastBlock };
    },
  };
  const prover = {
    async prove({ block, virtualTx }) {
      const res = await fetch(env.PROVER_URL ?? "http://127.0.0.1:3000", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "starknet_proveTransaction", params: { block_id: { block_number: block }, transaction: virtualTx } }), signal: AbortSignal.timeout(900_000) });
      const out = await res.json();
      if (out.error) throw new Error(`prover: ${JSON.stringify(out.error).slice(0, 2000)}`);
      return { proof: out.result.proof, proofFacts: out.result.proof_facts, messages: out.result.l2_to_l1_messages };
    },
  };
  // The shared gate (members' requests): roots, its role tree (kept up to date from `RoleLeaf`
  // events), publication of proved batches, and the leaf index a vault's proposal inserted.
  const GATE = env.SHARED_GATE;
  const tree = { leaves: [], block: Number(env.GATE_FROM_BLOCK ?? 0) };
  const gate = GATE && {
    address: BigInt(GATE),
    chainId: async () => BigInt(await provider.getChainId()),
    isKnownRoot: async (root) => BigInt((await provider.callContract({ contractAddress: GATE, entrypoint: "is_known_root", calldata: [num.toHex(root)] }))[0]) === 1n,
    currentRoot: async () => BigInt((await provider.callContract({ contractAddress: GATE, entrypoint: "get_root", calldata: [] }))[0]),
    provingBlock: () => shielded.provingBlock(),
    blockTimestamp: async (b) => (await provider.getBlockWithTxHashes(b)).timestamp,
    async publish(calldata, { proof, proofFacts }) {
      const { transaction_hash } = await account.execute({ contractAddress: GATE, entrypoint: "publish_batch", calldata: calldata.map((x) => num.toHex(x)) }, { tip: 0n, proof, proofFacts, ...(await bounds(rpcUrl, BigInt(env.PUBLISH_GAS ?? 1_200_000_000))) });
      const r = await provider.waitForTransaction(transaction_hash);
      if (r.execution_status !== "SUCCEEDED") throw new Error(`publish reverted: ${r.revert_reason}`);
      lastBlock = (await minedIn(transaction_hash)).block_number;
      return { transactionHash: transaction_hash, receipt: r };
    },
    async roleTree() {
      const latest = await provider.getBlockNumber();
      let token;
      do {
        const page = await provider.getEvents({ address: GATE, keys: [[num.toHex(ROLE_LEAF_SELECTOR)]], from_block: { block_number: tree.block }, to_block: { block_number: latest }, chunk_size: 1000, continuation_token: token });
        for (const e of page.events) {
          const leaf = { index: BigInt(e.keys[1]), leaf: BigInt(e.data[0]), root: BigInt(e.data[1]), at: `${e.block_number}:${e.transaction_hash}` };
          if (!tree.leaves.some((l) => l.at === leaf.at && l.index === leaf.index)) tree.leaves.push(leaf);
        }
        token = page.continuation_token;
      } while (token);
      tree.block = latest;
      const t = RoleTree.fromEvents(tree.leaves);
      const [root] = await provider.callContract({ contractAddress: GATE, entrypoint: "get_root", calldata: [] });
      if (BigInt(root) !== t.root) throw new Error("role tree does not match the gate's root");
      return t;
    },
    blockOf: async (transactionHash) => (await minedIn(transactionHash)).block_number,
    async leafIndex(transactionHash, leaf) {
      const found = roleLeavesIn(await minedIn(transactionHash), GATE).find((l) => l.leaf === BigInt(leaf));
      if (!found) throw new Error("no RoleLeaf for this leaf in the transaction");
      return found.index;
    },
  };
  return { starknet, near, evm, shielded, prover, gate };
}

// Real adapters of the relayer: Starknet (starknet.js), NEAR signer arm (near-api-js), EVM (viem).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, RpcProvider, hash, num, shortString } from "starknet";
import { Account as NearAccount, JsonRpcProvider, KeyPair, KeyPairSigner } from "near-api-js";
import { createPublicClient, http } from "viem";
import { vaultWallet } from "../vault.mjs";
import { RoleTree } from "../gate.mjs";
import { ROLE_LEAF_SELECTOR, roleLeavesIn } from "../roles.mjs";
import { gasPlanner } from "./gas.mjs";

const expand = (p) => p.replace(/^~/, os.homedir());

export async function makeAdapters(env) {
  const rpcUrl = env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia";
  const provider = new RpcProvider({ nodeUrl: rpcUrl });
  const key = JSON.parse(fs.readFileSync(expand(env.STARKNET_KEY_FILE ?? "~/.starknet-credentials/sepolia-deployer.json"), "utf8"));
  const account = new Account({ provider, address: key.address, signer: key.private_key });
  const gas = gasPlanner({
    fetchBlock: () => provider.getBlockWithTxHashes("latest"),
    estimate: async (calls, extra) => {
      const e = await account.estimateInvokeFee(calls, { ...extra, skipValidate: true });
      return { l2Gas: e.resourceBounds.l2_gas.max_amount, l1DataGas: e.resourceBounds.l1_data_gas.max_amount };
    },
    log: (m) => console.log(new Date().toISOString(), m),
  });
  /** Executes and waits; a revert is an error (so running out of gas is retried with more). */
  const execute = (key, calls, extra = {}) => gas.send(key, calls, extra, async (resourceBounds) => {
    const { transaction_hash } = await account.execute(calls, { ...extra, resourceBounds });
    const receipt = await provider.waitForTransaction(transaction_hash, { retryInterval: 700 });
    if (receipt.execution_status && receipt.execution_status !== "SUCCEEDED") throw new Error(`reverted: ${receipt.revert_reason ?? transaction_hash}`);
    return { transactionHash: transaction_hash, receipt };
  });

  const starknet = {
    rpcUrl,
    async invoke(calls) {
      return execute(`invoke:${calls.map((c) => c.entrypoint).join(",")}`, calls.map((c) => ({ ...c, calldata: c.calldata.map((x) => num.toHex(x)) })));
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
      await new Promise((res) => setTimeout(res, 500));
    }
  };
  const shielded = env.SHIELDED_VAULTS && {
    chainId: async () => BigInt(await provider.getChainId()),
    async provingBlock() {
      // One read: public RPCs balance between nodes that may lag behind each other.
      for (;;) {
        const block = (await provider.getBlockNumber()) - 5;
        if (block >= lastBlock) return block;
        await new Promise((r) => setTimeout(r, 1000));
      }
    },
    blockTimestamp: async (b) => (await provider.getBlockWithTxHashes(b)).timestamp,
    /** A state out of a proven action, on chain (an answer lost on the way is checked here). */
    isState: async (commitment) => BigInt((await provider.callContract({ contractAddress: env.SHIELDED_VAULTS, entrypoint: "is_state", calldata: [num.toHex(commitment)] }))[0]) === 1n,
    /** A state used up: the vault moved on (here, or by an owner acting alone). */
    isSpent: async (nullifier) => BigInt((await provider.callContract({ contractAddress: env.SHIELDED_VAULTS, entrypoint: "is_spent", calldata: [num.toHex(nullifier)] }))[0]) === 1n,
    /** Every sealed state published since the contracts were deployed (`StatePublished`). */
    async stateEvents() {
      const key = num.toHex(hash.getSelectorFromName("StatePublished"));
      const events = [];
      let token;
      do {
        const page = await provider.getEvents({ address: env.SHIELDED_VAULTS, keys: [[key]], from_block: { block_number: Number(env.SHIELDED_FROM_BLOCK ?? env.GATE_FROM_BLOCK ?? 0) }, to_block: "latest", chunk_size: 1000, ...(token ? { continuation_token: token } : {}) });
        for (const e of page.events) events.push({ commitment: BigInt(e.keys[1]), blob: e.data.slice(1).map(BigInt) });
        token = page.continuation_token;
      } while (token);
      return { events };
    },
    async publish(calldata, { proof, proofFacts }) {
      const { transactionHash } = await execute("shielded:publish_batch", { contractAddress: env.SHIELDED_VAULTS, entrypoint: "publish_batch", calldata: calldata.map((x) => num.toHex(x)) }, { tip: 0n, proof, proofFacts });
      lastBlock = (await minedIn(transactionHash)).block_number;
      return { transactionHash, blockNumber: lastBlock };
    },
    async create(commitment, blob) {
      const { transactionHash } = await execute("shielded:create", { contractAddress: env.SHIELDED_VAULTS, entrypoint: "create", calldata: [commitment, BigInt(blob.length), ...blob].map((x) => num.toHex(x)) });
      lastBlock = (await minedIn(transactionHash)).block_number;
      return { transactionHash, blockNumber: lastBlock };
    },
  };
  const prover = {
    gas,
    async prove({ block, virtualTx }) {
      const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "starknet_proveTransaction", params: { block_id: { block_number: block }, transaction: virtualTx } });
      const ask = () => fetch(env.PROVER_URL ?? "http://127.0.0.1:3000", { method: "POST", headers: { "content-type": "application/json" }, body, signal: AbortSignal.timeout(900_000) });
      // A prover that is waking up or restarting drops the connection: a proof has no side effect,
      // so ask again (a timeout, or an answer that says no, is final).
      const again = async (left) => {
        try {
          return await ask();
        } catch (e) {
          if (left <= 0 || e.name === "TimeoutError") throw new Error(`prover unreachable: ${e.cause?.code ?? e.message}`, { cause: e });
          await new Promise((r) => setTimeout(r, 15_000));
          return again(left - 1);
        }
      };
      const res = await again(3);
      const out = await res.json();
      if (out.error) throw new Error(`prover: ${JSON.stringify(out.error).slice(0, 2000)}`);
      return { proof: out.result.proof, proofFacts: out.result.proof_facts, messages: out.result.l2_to_l1_messages };
    },
  };
  // The shared gate (members' requests): roots, its role tree (kept up to date from `RoleLeaf`
  // events), publication of proved batches, and the leaf index a vault's proposal inserted.
  const GATE = env.SHARED_GATE;
  const view = (contractAddress, entrypoint, calldata = [], block) => provider.callContract({ contractAddress, entrypoint, calldata: calldata.map((x) => num.toHex(x)) }, ...(block === undefined ? [] : [block]));
  const pairFelt = (pair) => (pair ? BigInt(shortString.encodeShortString(pair)) : 0n);
  // Live prices: the board's copy is renewed when a role that uses it is active and the oracle has
  // something newer; without an oracle that lives (test networks), the owners' prices serve.
  const live = { board: null, oracle: null, asked: new Map() };
  const HOUR = 3600;
  const tree = { leaves: [], block: Number(env.GATE_FROM_BLOCK ?? 0) };
  const gate = GATE && {
    address: BigInt(GATE),
    chainId: async () => BigInt(await provider.getChainId()),
    isKnownRoot: async (root) => BigInt((await provider.callContract({ contractAddress: GATE, entrypoint: "is_known_root", calldata: [num.toHex(root)] }))[0]) === 1n,
    currentRoot: async () => BigInt((await provider.callContract({ contractAddress: GATE, entrypoint: "get_root", calldata: [] }))[0]),
    isBudgetNote: async (commitment) => BigInt((await view(GATE, "is_budget_note", [commitment]))[0]) === 1n,
    /** What a policy's prices count for on `block` (USD, 18 decimals): asked to the gate itself. */
    async prices(rules, block) {
      const out = await view(GATE, "get_prices", [BigInt(rules.length), ...rules.flatMap((r) => [pairFelt(r.pair), BigInt(r.reference)])], block);
      return Array.from({ length: Number(BigInt(out[0])) }, (_, i) => BigInt(out[1 + 2 * i]) | (BigInt(out[2 + 2 * i]) << 128n));
    },
    async refreshPrices(rules) {
      live.board ??= num.toHex((await view(GATE, "get_price_board"))[0]);
      if (BigInt(live.board) === 0n) return;
      live.oracle ??= num.toHex((await view(live.board, "get_oracle"))[0]);
      const now = Math.floor(Date.now() / 1000);
      for (const pair of new Set(rules.map((r) => r.pair).filter(Boolean))) {
        if (now < (live.asked.get(pair) ?? 0)) continue;
        live.asked.set(pair, now + 600);
        const [, at] = await view(live.board, "get_price", [pairFelt(pair)]);
        if (now - Number(BigInt(at)) < HOUR) continue;
        const answer = await view(live.oracle, "get_data_median", [0n, pairFelt(pair)]).catch(() => null);
        if (!answer || BigInt(answer[0]) === 0n || now - Number(BigInt(answer[2])) > HOUR) continue;
        await execute("board:refresh", { contractAddress: live.board, entrypoint: "refresh", calldata: [num.toHex(pairFelt(pair))] });
      }
    },
    provingBlock: () => shielded.provingBlock(),
    blockTimestamp: async (b) => (await provider.getBlockWithTxHashes(b)).timestamp,
    async publish(calldata, { proof, proofFacts }) {
      const { transactionHash, receipt } = await execute(`gate:publish_batch:${calldata[0]}`, { contractAddress: GATE, entrypoint: "publish_batch", calldata: calldata.map((x) => num.toHex(x)) }, { tip: 0n, proof, proofFacts });
      lastBlock = (await minedIn(transactionHash)).block_number;
      return { transactionHash, receipt };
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

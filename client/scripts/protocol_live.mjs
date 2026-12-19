// Live, hidden by default end to end: a shielded vault (owners and threshold hidden) registers a
// role whose rules are built from the protocol catalog's engine (WETH wrap, approve, Uniswap swap
// whose output must come back to the role's wallet, charged to a 100 USD daily budget); the role
// then wraps ETH and swaps on Base Sepolia's Uniswap: three proofs, three NEAR signatures, three
// transactions mined. Hub v5 (no public vaults), NEAR arm signer-v7.
//   BASE_FUNDER_KEY=0x... NEAR_ACCOUNT=... NEAR_SIGNER=signer-v7.... node scripts/protocol_live.mjs
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, RpcProvider, num } from "starknet";
import { createPublicClient, createWalletClient, encodeFunctionData, http, parseAbiItem, parseEther } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import * as g from "../gate.mjs";
import * as v from "../vault.mjs";
import * as sh from "../shielded.mjs";
import * as box from "../state_box.mjs";
import { allowCall, oneOf, self, spend } from "../permissions/builder.mjs";
import { checkCall } from "../permissions/evaluate.mjs";
import { Bundler } from "../relayer/bundler.mjs";
import { Relayer } from "../relayer/core.mjs";
import { makeAdapters } from "../relayer/adapters.mjs";
import { ShieldedService } from "../relayer/shielded_service.mjs";
import { loadRoleTree, roleLeavesIn } from "../roles.mjs";

const DIR = path.join(os.homedir(), ".starknet-credentials");
const v5 = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-euthyna.json"), "utf8"))[process.env.STATE_KEY ?? "v6"];
const RPC = process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia/rpc/v0_10";
const provider = new RpcProvider({ nodeUrl: RPC });
const key = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-deployer.json"), "utf8"));
const account = new Account({ provider, address: key.address, signer: key.private_key });
const adapters = await makeAdapters({ ...process.env, STARKNET_RPC: RPC, SHIELDED_VAULTS: v5.shielded, EVM_RPC_84532: "https://sepolia.base.org" });
const relayer = new Relayer({ ...adapters, hub: v5.hub, log: (m) => console.log("  relayer:", m) });
const service = new ShieldedService({ starknet: adapters.shielded, prover: adapters.prover, relayer, contract: v5.shielded, log: (m) => console.log("  service:", m) });
const base = createPublicClient({ chain: baseSepolia, transport: http("https://sepolia.base.org") });

const WETH = "0x4200000000000000000000000000000000000006";
const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const ROUTER = "0x94cC0AaC535CCDB3C01d6787D6413C739ae12bc4"; // Uniswap SwapRouter02, Base Sepolia
const CHAIN = 84532;

// 1. The vault: one owner (threshold 1 for the demo), its state sealed for them.
const ownerKey = generatePrivateKey();
const owner = privateKeyToAccount(ownerKey);
const ownerBox = await box.randomBoxKey();
let state = { idSeed: v.randomSecret(), config: { owners: [v.owner(v.OWNER_ETHEREUM, owner.address)], threshold: 1, guardians: [], guardianThreshold: 0, adminDelay: 0, recoveryDelay: 0 }, nonce: 0n, pendingKind: 0n, pendingHash: 0n, pendingAfter: 0n, salt: v.randomSecret() };
console.log("vault created", (await service.create({ state, recipients: [ownerBox.publicKey] })).transactionHash);
const vaultId = sh.vaultId(state.idSeed);

// 2. The role: its wallet on Base Sepolia, its rules from the builder.
const walletSecret = v.randomSecret();
const walletPath = v.walletPath({ vault: vaultId, walletSecret, domain: 0n, chain: CHAIN });
const { address: wallet } = await adapters.near.wallet(walletPath, 0n);
const weth = [{ symbol: "WETH", address: WETH, decimals: 18, priceMicroUsd: 3_000_000_000n }];
const permissions = [
  allowCall({ chainId: CHAIN, target: WETH, fn: "deposit()", maxValue: 10n ** 15n, chargeValue: 3_000_000_000n, label: "wrap ETH" }),
  allowCall({ chainId: CHAIN, target: WETH, fn: "approve(address spender,uint256 amount)", where: { spender: oneOf([ROUTER]) }, label: "approve WETH to Uniswap" }),
  allowCall({ chainId: CHAIN, target: ROUTER, label: "Uniswap swap", fn: "exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params)", where: { params: { ...spend("tokenIn", "amountIn", weth), tokenOut: oneOf([USDC]), recipient: self() } } }),
];
const tree = g.permissionTree(permissions);
const now = BigInt(Math.floor(Date.now() / 1000));
const policy = { expiresAt: now + 86400n, chainIds: [CHAIN], maxValue: 10n ** 15n, maxGasCost: 10n ** 16n, allowedTargets: [], erc20Limits: [], erc20Recipients: [], budget: { period: 86400n, limit: 100_000_000n }, conditions: [], permissionsRoot: tree.root, permissionsDepth: tree.depth, selfAddress: BigInt(wallet), finalAbove: 0n, salt: g.randomSalt() };
const role = g.newRole({ gate: v5.gate, vault: vaultId, roleKey: `0x${g.randomSalt().toString(16)}`, policy, walletSecret });

// 3. The owners register it: one proposal, one approval, proved inside the vault's proof.
const { id, digest } = await service.propose({ state, action: { RegisterRole: { inner: role.inner, budgetNote: role.firstNoteCommitment, ownerSalt: v.randomSecret() } }, recipients: [ownerBox.publicKey] });
await service.approve(id, { signer: { kind: v.OWNER_ETHEREUM, id: owner.address }, signature: v.ethSignatureFelts(await v.ethApproval({ account: owner, digest: BigInt(digest) })) });
const published = service.get(id);
const receipt = await provider.getTransactionReceipt(published.transactionHash);
role.index = roleLeavesIn(receipt, v5.gate).find((l) => l.leaf === role.leaf).index;
console.log("role registered by the shielded vault:", published.transactionHash, "leaf", role.index);

// 4. Gas for the role's wallet (a solver would fund it in production).
const funder = createWalletClient({ account: privateKeyToAccount(process.env.BASE_FUNDER_KEY.startsWith("0x") ? process.env.BASE_FUNDER_KEY : `0x${process.env.BASE_FUNDER_KEY}`), chain: baseSepolia, transport: http("https://sepolia.base.org") });
await base.waitForTransactionReceipt({ hash: await funder.sendTransaction({ to: wallet, value: parseEther("0.0006") }) });
console.log("role wallet", wallet, "funded");

// 5. The role acts: wrap, approve, swap; one proof each (the budget note chains).
const starknet = {
  isKnownRoot: async (root) => BigInt((await provider.callContract({ contractAddress: v5.gate, entrypoint: "is_known_root", calldata: [num.toHex(root)] }))[0]) === 1n,
  currentRoot: async () => BigInt((await provider.callContract({ contractAddress: v5.gate, entrypoint: "get_root", calldata: [] }))[0]),
  provingBlock: async () => (await provider.getBlockNumber()) - 5,
  blockTimestamp: async (b) => (await provider.getBlockWithTxHashes(b)).timestamp,
  async publish(calldata, { proof, proofFacts }) {
    const price = (BigInt((await provider.getBlockWithTxHashes("latest")).l2_gas_price.price_in_fri) * 105n) / 100n;
    const { transaction_hash } = await account.execute({ contractAddress: v5.gate, entrypoint: "publish_batch", calldata: calldata.map((x) => num.toHex(x)) }, { tip: 0n, proof, proofFacts, resourceBounds: { l1_gas: { max_amount: 0n, max_price_per_unit: 70_000_000_000_000n }, l2_gas: { max_amount: 1_200_000_000n, max_price_per_unit: price }, l1_data_gas: { max_amount: 60_000n, max_price_per_unit: 2_000_000_000n } } });
    const r = await provider.waitForTransaction(transaction_hash);
    if (r.execution_status !== "SUCCEEDED") throw new Error(`publish reverted: ${r.revert_reason}`);
    return { transactionHash: transaction_hash, receipt: r };
  },
};
while ((await provider.getBlockNumber()) - 5 < receipt.block_number) await new Promise((r) => setTimeout(r, 5000));
const bundler = new Bundler({ prover: adapters.prover, starknet, gate: v5.gate, maxBatch: 1, windowMs: 500 });
const chainId = await provider.getChainId();
const [block, tip] = await Promise.all([base.getBlock(), base.request({ method: "eth_maxPriorityFeePerGas" }).then(BigInt)]);
const fees = { maxFeePerGas: block.baseFeePerGas * 3n + tip, maxPriorityFeePerGas: tip };
const AMOUNT = 10n ** 14n; // 0.0001 WETH
const calls = [
  { to: WETH, value: AMOUNT, data: encodeFunctionData({ abi: [parseAbiItem("function deposit()")] }), gas: 65_000n, k: 0 },
  { to: WETH, value: 0n, data: encodeFunctionData({ abi: [parseAbiItem("function approve(address,uint256)")], args: [ROUTER, AMOUNT] }), gas: 65_000n, k: 1 },
  { to: ROUTER, value: 0n, data: encodeFunctionData({ abi: [parseAbiItem("function exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params)")], args: [{ tokenIn: WETH, tokenOut: USDC, fee: 3000, recipient: wallet, amountIn: AMOUNT, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }] }), gas: 250_000n, k: 2 },
];
let note = role.note;
for (const [n, c] of calls.entries()) {
  const tx = { chainId: CHAIN, nonce: n, to: c.to, value: c.value, data: c.data, gas: c.gas, ...fees };
  const { charged } = checkCall(permissions[c.k], tx, wallet);
  const newSalt = g.randomSalt();
  const q = g.roleRequest({ chainId, gate: v5.gate, role, index: role.index, tree: await loadRoleTree(provider, v5.gate), tx, note, newSalt, permission: tree.witness(c.k) });
  const entry = await bundler.submit(q);
  note = g.nextBudgetNote({ note, period: policy.budget.period, limit: policy.budget.limit, amount: charged, now: entry.provedAt, newSalt });
  const { key: rk } = relayer.expect({ path: walletPath, foreign: { evmTx: tx } });
  relayer.cursor = bundler.stats.at(-1).receipt.block_number;
  for (let i = 0; i < 60 && !relayer.done.has(rk); i++) {
    await relayer.poll();
    if (!relayer.done.has(rk)) await new Promise((r) => setTimeout(r, 2000));
  }
  const out = relayer.done.get(rk);
  const rc = await base.waitForTransactionReceipt({ hash: out.broadcast });
  console.log(`${permissions[c.k].label}: proof ${(bundler.stats.at(-1).provingMs / 1000).toFixed(0)} s, Starknet ${bundler.stats.at(-1).transactionHash}, charged ${Number(charged) / 1e6} USD, Base ${out.broadcast} (${rc.status})`);
}
const usdc = await base.readContract({ address: USDC, abi: [parseAbiItem("function balanceOf(address) view returns (uint256)")], functionName: "balanceOf", args: [wallet] });
console.log(`the role's wallet now holds ${Number(usdc) / 1e6} USDC (the swap paid it, as its rules require)`);

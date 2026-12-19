// Live: a role bridges with Across (Base Sepolia -> Arbitrum Sepolia) under the catalog's preset:
// the deposit may only deliver to the role's own wallet on Arbitrum Sepolia. A deposit to another
// address is refused by the proof; the allowed one is filled on Arbitrum Sepolia.
//   BASE_FUNDER_KEY=0x... NEAR_ACCOUNT=... NEAR_SIGNER=signer-v7.... node scripts/bridge_live.mjs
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
import { allowCall } from "../permissions/builder.mjs";
import * as P from "../protocols/index.mjs";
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
const SPOKE = P.evm.ACROSS_SPOKE[84532];
const ARB_WETH = "0x980B62Da83eFf3D4576C647993b0c1D7faf17c73";
const ARB = 421614;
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
const { address: arbWallet } = await adapters.near.wallet(v.walletPath({ vault: vaultId, walletSecret, domain: 0n, chain: ARB }), 0n);
console.log(`role wallet on Base Sepolia ${wallet}, on Arbitrum Sepolia ${arbWallet}: ${wallet.toLowerCase() === arbWallet.toLowerCase() ? "the same address" : "DIFFERENT"}`);
const across = P.evm.across({ chainId: CHAIN, tokens: weth, destinations: [{ chainId: ARB, wallet: arbWallet }] });
const permissions = [
  allowCall({ chainId: CHAIN, target: WETH, fn: "deposit()", maxValue: 10n ** 15n, chargeValue: 3_000_000_000n, label: "wrap ETH" }),
  across.find((p) => p.label === "approve WETH"),
  across.find((p) => p.label === "Across depositV3"),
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
const AMOUNT = 5n * 10n ** 14n; // 0.0005 WETH
const quote = await fetch(`https://testnet.across.to/api/suggested-fees?inputToken=${WETH}&outputToken=${ARB_WETH}&originChainId=${CHAIN}&destinationChainId=${ARB}&amount=${AMOUNT}`).then((r) => r.json());
const deposit = (recipient) => encodeFunctionData({ abi: [parseAbiItem("function depositV3(address depositor,address recipient,address inputToken,address outputToken,uint256 inputAmount,uint256 outputAmount,uint256 destinationChainId,address exclusiveRelayer,uint32 quoteTimestamp,uint32 fillDeadline,uint32 exclusivityParameter,bytes message)")], args: [wallet, recipient, WETH, ARB_WETH, AMOUNT, AMOUNT - BigInt(quote.totalRelayFee.total), BigInt(ARB), "0x0000000000000000000000000000000000000000", Number(quote.timestamp), Number(quote.timestamp) + 18000, 0, "0x"] });
const calls = [
  { to: WETH, value: AMOUNT, data: encodeFunctionData({ abi: [parseAbiItem("function deposit()")] }), gas: 65_000n, k: 0 },
  { to: WETH, value: 0n, data: encodeFunctionData({ abi: [parseAbiItem("function approve(address,uint256)")], args: [SPOKE, AMOUNT] }), gas: 65_000n, k: 1 },
  { to: SPOKE, value: 0n, data: deposit(arbWallet), gas: 250_000n, k: 2 },
];
// First, the attack: the same deposit to someone else's address on Arbitrum Sepolia.
{
  const tx = { chainId: CHAIN, nonce: 2, to: SPOKE, value: 0n, data: deposit("0x6666666666666666666666666666666666666666"), gas: 250_000n, ...fees };
  const q = g.roleRequest({ chainId, gate: v5.gate, role, index: role.index, tree: await loadRoleTree(provider, v5.gate), tx, note: role.note, newSalt: g.randomSalt(), permission: tree.witness(2) });
  await bundler.submit(q).then(() => { throw new Error("a deposit to another address was accepted"); }, (e) => console.log("deposit to another address: refused by the proof:", String(e.message).match(/PARAMETER_NOT_ALLOWED|RECIPIENT|reverted/)?.[0] ?? String(e.message).slice(0, 120)));
}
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
const arb = createPublicClient({ transport: http("https://sepolia-rollup.arbitrum.io/rpc") });
for (let i = 0; i < 60; i++) {
  const bal = await arb.getBalance({ address: arbWallet });
  const wbal = await arb.readContract({ address: ARB_WETH, abi: [parseAbiItem("function balanceOf(address) view returns (uint256)")], functionName: "balanceOf", args: [arbWallet] }).catch(() => 0n);
  if (bal > 0n || wbal > 0n) {
    console.log(`filled on Arbitrum Sepolia: the role's own wallet ${arbWallet} received ${Number(bal + wbal) / 1e18} ETH`);
    break;
  }
  await new Promise((r) => setTimeout(r, 10_000));
}

// Starknet Sepolia: deploy the Euthyna vault stack and run the full loop
// vault decision on Starknet -> NEAR signer arm -> MPC signature of the vault's EVM wallet.
//   node scripts/starknet_testnet.mjs status
//   node scripts/starknet_testnet.mjs predict        (VaultHub address, known before deployment)
//   node scripts/starknet_testnet.mjs deploy         (deployer account, classes, hub, vault, gate)
//   node scripts/starknet_testnet.mjs loop <signer> <relayer>      (vault SignForeign(H) -> NEAR sign -> recover)
//   node scripts/starknet_testnet.mjs loop-sol <signer> <relayer>  (same with a Solana message, ed25519)
// Deployer key: ~/.starknet-credentials/sepolia-deployer.json (fund its address with STRK first).
// The hub is deployed through the UDC without the deployer in the address (not unique): its address
// depends only on code and salt, so the NEAR signer arm can be deployed and locked beforehand.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, CallData, RpcProvider, hash, num, shortString } from "starknet";
import { Account as NearAccount, JsonRpcProvider, KeyPair, KeyPairSigner } from "near-api-js";
import { keccak256, recoverAddress, serializeTransaction } from "viem";
import { buildSignPayload } from "../payload.mjs";
import { SATELLITE } from "../satellite.mjs";
import * as v from "../vault.mjs";
import { tx as sampleTx } from "./vectors.mjs";

// Sepolia only accepts Sierra 1.10.0 (Cairo 2.22) since Starknet 0.14.4; some public nodes cannot
// compile it yet (fee estimation fails), so fees are bounded explicitly and ZAN's node is used.
const RPC = process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia";
// The account must hold max_amount x max_price for each resource: keep caps close to need.
const bounds = (l2) => ({
  resourceBounds: {
    l1_gas: { max_amount: 0n, max_price_per_unit: 70_000_000_000_000n },
    l2_gas: { max_amount: l2, max_price_per_unit: 25_000_000_000n },
    l1_data_gas: { max_amount: 20_000n, max_price_per_unit: 400_000_000n },
  },
});
const BOUNDS = bounds(150_000_000n);
// Declare gas grows with class size (EuthynaVault ~1.9e9 L2 gas on Sepolia, 2026-12-05).
const declareBounds = (contract) => bounds(BigInt(contract.sierra_program.length) * 160_000n);
const STRK = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const HUB_SALT = shortString.encodeShortString("euthyna-hub-v1");
const HOME = os.homedir();
const keyFile = path.join(HOME, ".starknet-credentials", "sepolia-deployer.json");
const stateFile = path.join(HOME, ".starknet-credentials", "sepolia-euthyna.json");
const ARTIFACTS = process.env.EUTHYNA_ARTIFACTS ?? new URL("../../cairo/target/dev/", import.meta.url).pathname;
const provider = new RpcProvider({ nodeUrl: RPC });
const key = JSON.parse(fs.readFileSync(keyFile, "utf8"));
const account = new Account({ provider, address: key.address, signer: key.private_key });
const state = fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, "utf8")) : {};
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, null, 2), { mode: 0o600 });
const artifact = (name) => ({
  contract: JSON.parse(fs.readFileSync(`${ARTIFACTS}euthyna_starknet_${name}.contract_class.json`, "utf8")),
  casm: JSON.parse(fs.readFileSync(`${ARTIFACTS}euthyna_starknet_${name}.compiled_contract_class.json`, "utf8")),
});
const classHash = (name) => hash.computeContractClassHash(artifact(name).contract);

async function strkBalance(address) {
  const [low, high] = await provider.callContract({ contractAddress: STRK, entrypoint: "balance_of", calldata: [address] });
  return BigInt(low) + (BigInt(high) << 128n);
}

function predictHub() {
  const vaultClass = classHash("EuthynaVault");
  const hubClass = classHash("VaultHub");
  const address = hash.calculateContractAddressFromHash(HUB_SALT, hubClass, [vaultClass], 0);
  return { vaultClass, hubClass, hub: num.toHex64(address) };
}

const [cmd, nearSigner, nearRelayer] = process.argv.slice(2);

if (cmd === "status") {
  console.log("deployer", key.address, "STRK", Number(await strkBalance(key.address)) / 1e18);
  console.log("state", JSON.stringify(state));
}

if (cmd === "predict") console.log(JSON.stringify(predictHub()));

async function declare(name) {
  const { contract, casm } = artifact(name);
  const res = await account.declareIfNot({ contract, casm, compiledClassHash: hash.computeCompiledClassHashBlake(casm) }, declareBounds(contract));
  if (res.transaction_hash) await provider.waitForTransaction(res.transaction_hash);
  return res.class_hash;
}

async function invoke(calls) {
  const { transaction_hash } = await account.execute(calls, BOUNDS);
  const receipt = await provider.waitForTransaction(transaction_hash);
  if (receipt.execution_status && receipt.execution_status !== "SUCCEEDED") throw new Error(JSON.stringify(receipt).slice(0, 400));
  return { transaction_hash, receipt };
}

/** Threshold 1 vault: propose + execute in one Starknet transaction. */
async function vaultDo(action) {
  const next = await nextProposalId();
  return invoke([
    { contractAddress: state.vault, entrypoint: "propose", calldata: [num.toHex(v.actionHash(action))] },
    { contractAddress: state.vault, entrypoint: "execute", calldata: v.executeCalldata(next, action).map((x) => num.toHex(x)) },
  ]);
}

async function nextProposalId() {
  // Proposals are numbered from 1; find the first id with an empty action hash.
  for (let id = 1n; ; id++) {
    const [actionHash] = await provider.callContract({ contractAddress: state.vault, entrypoint: "get_proposal", calldata: [num.toHex(id)] });
    if (BigInt(actionHash) === 0n) return id;
  }
}

if (cmd === "deploy") {
  const deployed = await provider.getClassHashAt(key.address).catch(() => null);
  if (!deployed) {
    const { transaction_hash, contract_address } = await account.deployAccount({
      classHash: key.class_hash,
      constructorCalldata: CallData.compile({ publicKey: key.public_key }),
      addressSalt: key.public_key,
    });
    await provider.waitForTransaction(transaction_hash);
    console.log("deployer account deployed", contract_address);
  }
  const predicted = predictHub();
  // RoleGate / PrivateRoleAccount: only with DEPLOY_GATE=1 (declares cost ~40 STRK each on Sepolia).
  const classes = process.env.DEPLOY_GATE ? ["EuthynaVault", "VaultHub", "RoleGate"] : ["EuthynaVault", "VaultHub"];
  for (const name of classes) {
    if (!state[`${name}Class`]) {
      state[`${name}Class`] = await declare(name);
      save();
      console.log("declared", name, state[`${name}Class`]);
    }
  }
  if (!state.hub) {
    const res = await account.deploy({ classHash: predicted.hubClass, constructorCalldata: [predicted.vaultClass], salt: HUB_SALT, unique: false }, BOUNDS);
    await provider.waitForTransaction(res.transaction_hash);
    state.hub = num.toHex64(res.contract_address[0] ?? res.contract_address);
    if (BigInt(state.hub) !== BigInt(predicted.hub)) throw new Error(`hub ${state.hub} != predicted ${predicted.hub}`);
    save();
    console.log("VaultHub", state.hub);
  }
  if (!state.vault) {
    const calldata = [
      ...v.encodeConfig({ owners: [v.owner(v.OWNER_STARKNET, key.address)], threshold: 1 }),
      BigInt(shortString.encodeShortString("testnet-vault")),
    ];
    const { receipt } = await invoke([{ contractAddress: state.hub, entrypoint: "create_vault", calldata: calldata.map((x) => num.toHex(x)) }]);
    const created = receipt.events.find((e) => BigInt(e.from_address) === BigInt(state.hub));
    state.vault = num.toHex64(created.keys[1]);
    save();
    console.log("EuthynaVault", state.vault);
  }
  if (!state.gate && process.env.DEPLOY_GATE) {
    const res = await account.deploy({ classHash: state.RoleGateClass, constructorCalldata: [state.vault, 450, SATELLITE.SN_SEPOLIA, state.hub] }, BOUNDS);
    await provider.waitForTransaction(res.transaction_hash);
    state.gate = num.toHex64(res.contract_address[0] ?? res.contract_address);
    save();
    await vaultDo({ Call: [{ to: BigInt(state.hub), selector: BigInt(hash.getSelectorFromName("register_gate")), calldata: [BigInt(state.gate)] }] });
    console.log("RoleGate", state.gate, "registered by the vault");
  }
}

if (cmd === "loop") {
  const pathId = BigInt(shortString.encodeShortString("evm/testnet"));
  const nonceTx = { ...sampleTx, nonce: Number(Date.now() % 1_000_000) };
  const requestHash = BigInt(keccak256(serializeTransaction({ type: "eip1559", accessList: [], ...nonceTx })));
  const { transaction_hash } = await vaultDo({ SignForeign: { pathId, domain: 0n, payload: v.hex32(requestHash).slice(2) } });
  console.log("Starknet vault execute", transaction_hash);

  // Any NEAR account can relay: the signer arm itself has no key left (locked).
  const creds = JSON.parse(fs.readFileSync(path.join(HOME, ".near-credentials", "testnet", `${nearRelayer}.json`), "utf8"));
  const near = new JsonRpcProvider({ url: "https://rpc.testnet.near.org" });
  const relayer = new NearAccount(nearRelayer, near, new KeyPairSigner(KeyPair.fromString(creds.private_key)));
  const { payload } = await buildSignPayload({ rpcUrl: RPC, txHash: transaction_hash, match: v.isSignRequestedFrom(state.hub) });
  const t0 = Date.now();
  const out = await relayer.callFunctionRaw({ contractId: nearSigner, methodName: "sign", args: { sign_payload: payload, message: null }, gas: 300_000_000_000_000n });
  if (out.status.SuccessValue === undefined) throw new Error(JSON.stringify(out.status).slice(0, 500));
  console.log(`NEAR sign ${out.transaction.hash} (${((Date.now() - t0) / 1000).toFixed(1)} s)`);
  const sig = JSON.parse(Buffer.from(out.status.SuccessValue, "base64").toString());
  const signer = await recoverAddress({ hash: v.hex32(requestHash), signature: { r: `0x${sig.big_r.affine_point.slice(2)}`, s: `0x${sig.s.scalar}`, yParity: sig.recovery_id } });
  const wallets = await v.vaultWallets({ provider: near, mpc: "v1.signer-prod.testnet", signer: nearSigner, vault: state.vault, pathId });
  console.log("signer", signer, "vault wallet", wallets.evm, signer.toLowerCase() === wallets.evm.toLowerCase() ? "MATCH" : "MISMATCH");
}

if (cmd === "loop-sol") {
  const pathId = BigInt(shortString.encodeShortString("sol/testnet"));
  const message = Buffer.from(`euthyna vault ${state.vault} solana message ${Date.now()}`);
  const { transaction_hash } = await vaultDo({ SignForeign: { pathId, domain: 1n, payload: message } });
  console.log("Starknet vault execute", transaction_hash);
  const creds = JSON.parse(fs.readFileSync(path.join(HOME, ".near-credentials", "testnet", `${nearRelayer}.json`), "utf8"));
  const near = new JsonRpcProvider({ url: "https://rpc.testnet.near.org" });
  const relayer = new NearAccount(nearRelayer, near, new KeyPairSigner(KeyPair.fromString(creds.private_key)));
  const { payload } = await buildSignPayload({ rpcUrl: RPC, txHash: transaction_hash, match: v.isSignRequestedFrom(state.hub) });
  const t0 = Date.now();
  const out = await relayer.callFunctionRaw({ contractId: nearSigner, methodName: "sign", args: { sign_payload: payload, message: message.toString("hex") }, gas: 300_000_000_000_000n });
  if (out.status.SuccessValue === undefined) throw new Error(JSON.stringify(out.status).slice(0, 500));
  console.log(`NEAR sign ${out.transaction.hash} (${((Date.now() - t0) / 1000).toFixed(1)} s)`);
  const sig = JSON.parse(Buffer.from(out.status.SuccessValue, "base64").toString());
  const wallets = await v.vaultWallets({ provider: near, mpc: "v1.signer-prod.testnet", signer: nearSigner, vault: state.vault, pathId });
  const { base58Decode } = await import("../mpc.mjs");
  const crypto = await import("node:crypto");
  const pub = crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), base58Decode(wallets.solana)]), format: "der", type: "spki" });
  const ok = crypto.verify(null, message, pub, Buffer.from(sig.signature));
  console.log("Solana wallet", wallets.solana, "ed25519 signature", ok ? "VALID" : "INVALID");
}

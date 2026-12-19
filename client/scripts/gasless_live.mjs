// Live: a vault whose owners never pay gas nor touch Starknet / NEAR (Ethereum key + passkey),
// on Sepolia, through the relayer. Addresses are predicted before any deployment, so the vault's
// Base wallet can be funded first.
//   node scripts/gasless_live.mjs predict   (owners keys, hub v2, vault, wallet: nothing on chain)
//   node scripts/gasless_live.mjs fund <wei> (old vault pays the new vault wallet on Base Sepolia, via the relayer)
//   node scripts/gasless_live.mjs deploy    (declare vault class, hub v2, create vault)
//   node scripts/gasless_live.mjs run       (Ethereum owner proposes, passkey approves, relayer executes -> Base tx mined)
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, RpcProvider, hash, num, shortString } from "starknet";
import { JsonRpcProvider } from "near-api-js";
import { createPublicClient, http } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { Relayer, evmTxHash } from "../relayer/core.mjs";
import { makeAdapters } from "../relayer/adapters.mjs";
import * as v from "../vault.mjs";
import * as pk from "../passkey.mjs";
import { walletSeed } from "./seed.mjs";

const HOME = os.homedir();
const DIR = path.join(HOME, ".starknet-credentials");
const keysFile = path.join(DIR, "sepolia-gasless-owners.json");
const stateFile = path.join(DIR, "sepolia-euthyna.json");
const RPC = process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia";
const BASE_RPC = "https://sepolia.base.org";
const HUB_SALT = BigInt(shortString.encodeShortString("euthyna-hub-v2"));
const VAULT_SALT = BigInt(shortString.encodeShortString("gasless-demo"));
const SIGNER = process.env.NEAR_SIGNER_V3 ?? "signer-v3.euthyna-sn-relay-470256.testnet";
const NEAR_RELAYER = "euthyna-sn-relay-470256.testnet";
const ARTIFACTS = new URL("../../cairo/target/dev/", import.meta.url).pathname;
const artifact = (name) => ({
  contract: JSON.parse(fs.readFileSync(`${ARTIFACTS}euthyna_starknet_${name}.contract_class.json`, "utf8")),
  casm: JSON.parse(fs.readFileSync(`${ARTIFACTS}euthyna_starknet_${name}.compiled_contract_class.json`, "utf8")),
});
const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, null, 2), { mode: 0o600 });
// The vault's Base Sepolia wallet: a random path id, bound to that chain only.
const CHAIN = 84532;
const WALLET = v.walletSecret({ seed: walletSeed(state, save), chain: CHAIN });
const walletOf = (vault) => v.walletPath({ vault, walletSecret: WALLET, domain: 0n, chain: CHAIN });
const deployer = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-deployer.json"), "utf8"));

// Owners' keys: an Ethereum key (stands for MetaMask) and a P-256 key (stands for a passkey).
if (!fs.existsSync(keysFile)) {
  const p256 = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = p256.publicKey.export({ format: "jwk" });
  fs.writeFileSync(keysFile, JSON.stringify({
    eth: generatePrivateKey(),
    passkey: { private: p256.privateKey.export({ format: "pem", type: "pkcs8" }), x: `0x${Buffer.from(jwk.x, "base64url").toString("hex")}`, y: `0x${Buffer.from(jwk.y, "base64url").toString("hex")}` },
  }, null, 2), { mode: 0o600 });
}
const keys = JSON.parse(fs.readFileSync(keysFile, "utf8"));
const ethOwner = privateKeyToAccount(keys.eth);
const owners = [v.owner(v.OWNER_ETHEREUM, ethOwner.address), v.owner(v.OWNER_PASSKEY, pk.passkeyId(keys.passkey.x, keys.passkey.y))];
// Guardian: the deployer's Starknet account; recovery after 1 day.
const config = { owners, threshold: 2, adminDelay: 3600n, guardians: [v.owner(v.OWNER_STARKNET, deployer.address)], guardianThreshold: 1, recoveryDelay: 86400n };

function predict() {
  const vaultClass = hash.computeContractClassHash(artifact("EuthynaVault").contract);
  const hubClass = hash.computeContractClassHash(artifact("VaultHub").contract);
  const hub = hash.calculateContractAddressFromHash(HUB_SALT, hubClass, [vaultClass], 0);
  const salt = hash.computePoseidonHashOnElements([BigInt(deployer.address), VAULT_SALT]);
  const vault = hash.calculateContractAddressFromHash(salt, vaultClass, [BigInt(hub), ...v.encodeConfig(config)], hub);
  return { vaultClass, hubClass, hub: num.toHex64(hub), vault: num.toHex64(vault) };
}

const near = new JsonRpcProvider({ url: "https://test.rpc.fastnear.com" });
const base = createPublicClient({ transport: http(BASE_RPC) });
const [cmd, arg] = process.argv.slice(2);
// Once deployed, the recorded addresses win (later code changes move the predicted ones).
const p = cmd === "predict" || !state.v2?.vault ? predict() : { ...predict(), hub: state.v2.hub, vault: state.v2.vault };

if (cmd === "predict") {
  const wallets = { evm: (await v.vaultWallet({ provider: near, mpc: "v1.signer-prod.testnet", signer: SIGNER, path: walletOf(p.vault) })).address };
  console.log(JSON.stringify({ ...p, signer: SIGNER, ethOwner: ethOwner.address, passkeyId: num.toHex(pk.passkeyId(keys.passkey.x, keys.passkey.y)), wallet: wallets.evm }, null, 1));
  state.v2 = { ...p, signer: SIGNER, wallet: wallets.evm };
  save();
}

/** EIP-1559 tx from `from`, with its real nonce and current fees. */
async function baseTx(from, to, value) {
  const [nonce, block, tip] = await Promise.all([
    base.getTransactionCount({ address: from }),
    base.getBlock(),
    base.request({ method: "eth_maxPriorityFeePerGas" }).then(BigInt),
  ]);
  return { chainId: 84532, nonce, to, value, data: "0x", gas: 21000n, maxPriorityFeePerGas: tip, maxFeePerGas: block.baseFeePerGas * 2n + tip };
}

async function relayerFor(hub, signer) {
  const adapters = await makeAdapters({ ...process.env, NEAR_ACCOUNT: NEAR_RELAYER, NEAR_SIGNER: signer, EVM_RPC_84532: BASE_RPC, STARKNET_RPC: RPC });
  return { relayer: new Relayer({ ...adapters, hub, log: (m) => console.log("  relayer:", m) }), adapters };
}

const jsonTx = (tx) => ({ ...tx, value: tx.value.toString(), gas: tx.gas.toString(), maxFeePerGas: tx.maxFeePerGas.toString(), maxPriorityFeePerGas: tx.maxPriorityFeePerGas.toString() });

if (cmd === "fund") {
  // Old vault (owner: the deployer's Starknet account) pays the new vault's Base wallet.
  const { relayer, adapters } = await relayerFor(state.hub, "signer-v2.euthyna-sn-relay-470256.testnet");
  const from = (await adapters.near.wallet(walletOf(state.vault))).address;
  const tx = await baseTx(from, state.v2.wallet, BigInt(arg));
  const action = { SignForeign: { walletSecret: WALLET, domain: 0n, chain: CHAIN, payload: v.hex32(evmTxHash(tx)).slice(2) } };
  const { id } = await relayer.propose({ vault: BigInt(state.vault), action });
  const out = await relayer.execute({ vault: BigInt(state.vault), id, action, foreign: { evmTx: tx } });
  console.log("Base tx", out.broadcast, "from", from, "to", state.v2.wallet);
  if (typeof out.broadcast === "string") {
    const receipt = await base.waitForTransactionReceipt({ hash: out.broadcast });
    console.log("mined in block", receipt.blockNumber, receipt.status);
  }
}

if (cmd === "deploy") {
  const provider = new RpcProvider({ nodeUrl: RPC });
  const account = new Account({ provider, address: deployer.address, signer: deployer.private_key });
  const latest = await provider.getBlockWithTxHashes("latest");
  const price = (BigInt(latest.l2_gas_price.price_in_fri) * 105n) / 100n;
  const bounds = (l2) => ({ resourceBounds: { l1_gas: { max_amount: 0n, max_price_per_unit: 70_000_000_000_000n }, l2_gas: { max_amount: l2, max_price_per_unit: price }, l1_data_gas: { max_amount: 20_000n, max_price_per_unit: 2_000_000_000n } } });
  const { contract, casm } = artifact("EuthynaVault");
  const declared = await account.declareIfNot({ contract, casm, compiledClassHash: hash.computeCompiledClassHashBlake(casm) }, bounds(BigInt(contract.sierra_program.length) * 150_000n));
  if (declared.transaction_hash) await provider.waitForTransaction(declared.transaction_hash);
  console.log("vault class", declared.class_hash);
  if (!(await provider.getClassHashAt(p.hub).catch(() => null))) {
    const res = await account.deploy({ classHash: p.hubClass, constructorCalldata: [p.vaultClass], salt: num.toHex(HUB_SALT), unique: false }, bounds(80_000_000n));
    await provider.waitForTransaction(res.transaction_hash);
    console.log("hub v2", p.hub);
  }
  if (!(await provider.getClassHashAt(p.vault).catch(() => null))) {
    const { transaction_hash } = await account.execute([{ contractAddress: p.hub, entrypoint: "create_vault", calldata: [...v.encodeConfig(config), VAULT_SALT].map((x) => num.toHex(x)) }], bounds(80_000_000n));
    await provider.waitForTransaction(transaction_hash);
    console.log("vault v2", p.vault, "created", transaction_hash);
  }
}

if (cmd === "run") {
  const { relayer, adapters } = await relayerFor(p.hub, SIGNER);
  const vault = BigInt(p.vault);
  const wallet = state.v2.wallet;
  // Self-transfer by default (keeps the test funds); TO / VALUE to pay someone else.
  const tx = await baseTx(wallet, process.env.TO ?? wallet, BigInt(process.env.VALUE ?? 1000));
  const action = { SignForeign: { walletSecret: WALLET, domain: 0n, chain: CHAIN, payload: v.hex32(evmTxHash(tx)).slice(2) } };
  // 1. Ethereum owner signs the proposal digest (personal_sign), the relayer submits it.
  const proposeDigest = BigInt(await adapters.starknet.call(p.vault, "propose_digest", [v.actionHash(action)]));
  const ethSig = v.ethSignatureFelts(await v.ethApproval({ account: ethOwner, digest: proposeDigest }));
  const { id, transactionHash } = await relayer.propose({ vault, action, signer: owners[0], signature: ethSig });
  console.log("1. Ethereum owner proposed (no gas):", id, transactionHash);
  // 2. Passkey owner approves (WebAuthn assertion over the approval digest).
  const digest = BigInt(await adapters.starknet.call(p.vault, "approval_digest", [id]));
  const privateKey = crypto.createPrivateKey(keys.passkey.private);
  const assertion = pk.webauthnAssertion({ challenge: digest, rpId: "euthyna.app", origin: "https://euthyna.app", x: BigInt(keys.passkey.x), y: BigInt(keys.passkey.y), sign: (d) => crypto.sign("sha256", d, { key: privateKey, dsaEncoding: "ieee-p1363" }) });
  const approved = await relayer.approve({ vault, id, signer: owners[1], signature: pk.encodeWebauthnSignature(assertion) });
  console.log("2. Passkey owner approved (no gas):", approved.transactionHash);
  // 3. Relayer executes, NEAR MPC signs, Base Sepolia mines.
  const t0 = Date.now();
  const out = await relayer.execute({ vault, id, action, foreign: { evmTx: tx } });
  console.log(`3. executed ${out.transactionHash}, signed by ${out.wallet} (${((Date.now() - t0) / 1000).toFixed(1)} s), Base tx ${JSON.stringify(out.broadcast)}`);
  if (typeof out.broadcast === "string") {
    const receipt = await base.waitForTransactionReceipt({ hash: out.broadcast });
    console.log("   mined in block", receipt.blockNumber, receipt.status);
  }
  void jsonTx;
}

// Deploys a hidden-by-default hub on Sepolia: no public vault class (create_vault refused), the
// shared gate, the shielded vaults and the price board (Pragma's oracle). State: ~/.starknet-credentials/sepolia-euthyna.json `v5`.
//   HUB_NAME=euthyna-hub-v5 node scripts/deploy_v5.mjs   (STATE_KEY=v6 HUB_NAME=euthyna-hub-v6 for the next one)
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, RpcProvider, hash, num, shortString } from "starknet";
import { SATELLITE } from "../satellite.mjs";
import { gasPlanner } from "../relayer/gas.mjs";

const DIR = path.join(os.homedir(), ".starknet-credentials");
const stateFile = path.join(DIR, "sepolia-euthyna.json");
const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
const provider = new RpcProvider({ nodeUrl: process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia/rpc/v0_10" });
const key = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-deployer.json"), "utf8"));
const account = new Account({ provider, address: key.address, signer: key.private_key });
const A = process.env.ARTIFACTS ?? new URL("../../cairo/target/dev/", import.meta.url).pathname;
// Gas: estimated by the node when it can, else from the latest prices and doubled on "out of gas".
const plan = (estimate) => gasPlanner({ fetchBlock: () => provider.getBlockWithTxHashes("latest"), estimate, log: console.log });
const withGas = async (key, estimate, submit) =>
  plan(async () => { const e = await estimate(); return { l2Gas: e.resourceBounds.l2_gas.max_amount, l1DataGas: e.resourceBounds.l1_data_gas.max_amount }; }).send(key, [], {}, async (resourceBounds) => {
    const res = await submit({ resourceBounds });
    const receipt = res.transaction_hash ? await provider.waitForTransaction(res.transaction_hash) : null;
    if (receipt?.execution_status && receipt.execution_status !== "SUCCEEDED") throw new Error(`reverted: ${receipt.revert_reason}`);
    return { ...res, receipt };
  });
const KEY = process.env.STATE_KEY ?? "v5";
const v5 = { ...(KEY === "v5" ? state.v5 : {}), ...(state[KEY] ?? {}) };
for (const k of ["hub", "gate", "shielded"]) if (KEY !== "v5" && !state[KEY]?.[k]) delete v5[k];
// Pragma's oracle: https://docs.pragma.build (mainnet 0x2a85bd616f912537c50a49a4076db02c00b29b2cdc8a197ce92ed1837fa875b)
const ORACLE = process.env.PRICE_ORACLE ?? "0x36031daa264c24520b11d93af622c848b2499b66b41d611bac95e13cfca131a";
// Blocks a proof stays publishable, and blocks a replaced root (a revoked role) can still be proven:
// the time a proof under way needs, no more.
const PROOF_BLOCKS = Number(process.env.PROOF_BLOCKS ?? 450);
const ROOT_BLOCKS = Number(process.env.ROOT_BLOCKS ?? 150);
for (const name of ["PriceBoard", "SharedGate", "ShieldedVaults", "VaultHub"]) {
  const contract = JSON.parse(fs.readFileSync(`${A}euthyna_starknet_${name}.contract_class.json`, "utf8"));
  const casm = JSON.parse(fs.readFileSync(`${A}euthyna_starknet_${name}.compiled_contract_class.json`, "utf8"));
  const payload = { contract, casm, compiledClassHash: hash.computeCompiledClassHashBlake(casm) };
  const res = await withGas(`declare:${name}`, () => account.estimateDeclareFee(payload), (details) => account.declareIfNot(payload, details));
  v5[`${name}Class`] = res.class_hash;
  console.log("declared", name, res.class_hash);
}
const salt = BigInt(shortString.encodeShortString(process.env.HUB_NAME ?? "euthyna-hub-v5"));
const deploy = async (name, classHash, ctor) => {
  const address = num.toHex64(hash.calculateContractAddressFromHash(salt, classHash, ctor, 0));
  if (!(await provider.getClassHashAt(address).catch(() => null))) {
    const payload = { classHash, constructorCalldata: ctor, salt: num.toHex(salt), unique: false };
    await withGas(`deploy:${name}`, () => account.estimateDeployFee(payload), (details) => account.deploy(payload, details));
  }
  return address;
};
v5.board = await deploy("board", v5.PriceBoardClass, [ORACLE]);
const hub = (v5.hub = await deploy("hub", v5.VaultHubClass, [0, v5.SharedGateClass, v5.ShieldedVaultsClass, PROOF_BLOCKS, ROOT_BLOCKS, SATELLITE.SN_SEPOLIA, v5.board]));
v5.block = (await provider.getBlockNumber()) - 20;
v5.gate = num.toHex64((await provider.callContract({ contractAddress: hub, entrypoint: "get_shared_gate", calldata: [] }))[0]);
v5.shielded = num.toHex64((await provider.callContract({ contractAddress: hub, entrypoint: "get_shielded_vaults", calldata: [] }))[0]);
console.log("hub", hub, "gate", v5.gate, "shielded vaults", v5.shielded, "price board", v5.board, "from block", v5.block);
state[KEY] = v5;
fs.writeFileSync(stateFile, JSON.stringify(state, null, 2), { mode: 0o600 });

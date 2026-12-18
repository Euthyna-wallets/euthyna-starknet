// Creates (or deploys) the Sepolia deployer account used by the live scripts:
//   node scripts/sepolia_account.mjs new      -> key + counterfactual address in ~/.starknet-credentials
//   node scripts/sepolia_account.mjs deploy   -> deploys it once funded (STRK)
//   node scripts/sepolia_account.mjs balance
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, CallData, RpcProvider, ec, hash, num, stark } from "starknet";

const DIR = path.join(os.homedir(), ".starknet-credentials");
const FILE = path.join(DIR, "sepolia-deployer.json");
const OZ = "0x05b4b537eaa2399e3aa99c4e2e0208ebd6c71bc1467938cd52c798c601e43564";
const STRK = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const provider = new RpcProvider({ nodeUrl: process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia" });
const cmd = process.argv[2];

if (cmd === "new") {
  if (fs.existsSync(FILE)) throw new Error(`${FILE} exists`);
  const privateKey = stark.randomAddress();
  const publicKey = ec.starkCurve.getStarkKey(privateKey);
  const address = hash.calculateContractAddressFromHash(publicKey, OZ, CallData.compile({ publicKey }), 0);
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  fs.writeFileSync(FILE, JSON.stringify({ address: num.toHex64(address), private_key: privateKey, public_key: publicKey, class_hash: OZ }, null, 2), { mode: 0o600 });
  console.log(num.toHex64(address));
}

const key = fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE, "utf8")) : null;
async function balance() {
  const [low, high] = await provider.callContract({ contractAddress: STRK, entrypoint: "balanceOf", calldata: [key.address] });
  return BigInt(low) + (BigInt(high) << 128n);
}
if (cmd === "balance") console.log(key.address, Number(await balance()) / 1e18, "STRK");
if (cmd === "deploy") {
  const account = new Account({ provider, address: key.address, signer: key.private_key });
  const { transaction_hash } = await account.deployAccount({ classHash: OZ, constructorCalldata: CallData.compile({ publicKey: key.public_key }), addressSalt: key.public_key });
  await provider.waitForTransaction(transaction_hash);
  console.log("deployed", key.address, transaction_hash);
}

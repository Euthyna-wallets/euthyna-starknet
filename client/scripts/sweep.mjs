// Sweeps STRK from helper accounts (faucet recipients) to the deployer:
//   node scripts/sweep.mjs new N      -> N fresh helper keys (~/.starknet-credentials/helpers.json), prints addresses
//   node scripts/sweep.mjs sweep      -> deploys each funded helper and sends its STRK to the deployer
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Account, CallData, RpcProvider, ec, hash, num, stark, cairo } from "starknet";

const DIR = path.join(os.homedir(), ".starknet-credentials");
const FILE = path.join(DIR, "helpers.json");
const OZ = "0x05b4b537eaa2399e3aa99c4e2e0208ebd6c71bc1467938cd52c798c601e43564";
const STRK = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const provider = new RpcProvider({ nodeUrl: process.env.STARKNET_RPC ?? "https://starknet-sepolia-rpc.publicnode.com" });
const deployer = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-deployer.json"), "utf8"));
const [cmd, n] = process.argv.slice(2);
const bal = async (a) => {
  const [low, high] = await provider.callContract({ contractAddress: STRK, entrypoint: "balanceOf", calldata: [a] });
  return BigInt(low) + (BigInt(high) << 128n);
};
if (cmd === "new") {
  const helpers = fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE, "utf8")) : [];
  for (let i = 0; i < Number(n); i++) {
    const privateKey = stark.randomAddress();
    const publicKey = ec.starkCurve.getStarkKey(privateKey);
    const address = num.toHex64(hash.calculateContractAddressFromHash(publicKey, OZ, CallData.compile({ publicKey }), 0));
    helpers.push({ address, privateKey, publicKey, swept: false });
    console.log(address);
  }
  fs.writeFileSync(FILE, JSON.stringify(helpers, null, 2), { mode: 0o600 });
}
if (cmd === "sweep") {
  const helpers = JSON.parse(fs.readFileSync(FILE, "utf8"));
  for (const h of helpers) {
    if (h.swept) continue;
    const b = await bal(h.address);
    if (b < 10n ** 18n) continue;
    const acct = new Account({ provider, address: h.address, signer: h.privateKey });
    try {
      const { transaction_hash: d } = await acct.deployAccount({ classHash: OZ, constructorCalldata: CallData.compile({ publicKey: h.publicKey }), addressSalt: h.publicKey });
      await provider.waitForTransaction(d);
      const left = await bal(h.address);
      const amount = left - 3n * 10n ** 17n; // keep 0.3 STRK for the transfer's fee
      const { transaction_hash: t } = await acct.execute({ contractAddress: STRK, entrypoint: "transfer", calldata: CallData.compile({ recipient: deployer.address, amount: cairo.uint256(amount) }) });
      await provider.waitForTransaction(t);
      h.swept = true;
      console.log("swept", h.address, Number(amount) / 1e18);
    } catch (e) {
      console.log("failed", h.address, String(e.message).slice(0, 200));
    }
    fs.writeFileSync(FILE, JSON.stringify(helpers, null, 2), { mode: 0o600 });
  }
  console.log("deployer", Number(await bal(deployer.address)) / 1e18, "STRK");
}

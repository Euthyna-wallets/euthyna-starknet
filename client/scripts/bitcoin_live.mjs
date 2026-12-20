// Live through the API: a vault owned by an Ethereum wallet and a Bitcoin wallet (2 of 2). The
// Bitcoin owner signs in with a BIP-137 message signature and approves a payment the same way;
// the proof checks its signature (cairo/src/bitcoin.cairo). Base Sepolia, Starknet Sepolia, NEAR.
//   BASE_FUNDER_KEY=0x… EUTHYNA_API_URL=https://api.euthyna.io node scripts/bitcoin_live.mjs
import crypto from "node:crypto";
import { createPublicClient, createWalletClient, http, parseEther } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { EuthynaClient } from "../api/client.mjs";
import { bitcoinAddresses, bitcoinMessage, signBitcoinMessage } from "../bitcoin_owner.mjs";
import { randomBoxKey } from "../state_box.mjs";

const baseUrl = process.env.EUTHYNA_API_URL ?? "https://api.euthyna.io";
const base = createPublicClient({ chain: baseSepolia, transport: http("https://sepolia.base.org") });
const funder = privateKeyToAccount(process.env.BASE_FUNDER_KEY);
const t0 = Date.now();
const at = () => `[${((Date.now() - t0) / 1000).toFixed(0)} s]`;

const eth = privateKeyToAccount(generatePrivateKey());
const sk = crypto.randomBytes(32).toString("hex");
const btcAddress = bitcoinAddresses(Buffer.from(secp256k1.getPublicKey(Buffer.from(sk, "hex"), true)).toString("hex")).segwit;
const A = await EuthynaClient.signIn({ baseUrl, account: eth });
const box = await randomBoxKey();
const vault = await A.vaults.create({ name: "Mixed", owners: [{ address: eth.address, name: "Alex" }, { name: "Satoshi", bitcoin: { address: btcAddress, signature: signBitcoinMessage(sk, `Euthyna owner: ${btcAddress}`) } }], threshold: 2, boxKeys: [Buffer.from(box.publicKey).toString("hex")] });
console.log(`${at()} vault ${vault.id.slice(0, 12)}…: owners ${vault.owners.map((o) => `${o.kind} ${o.address}`).join(", ")}`);
const anon = new EuthynaClient({ baseUrl });
const { message } = await anon.post("/v1/auth/challenge", { bitcoinAddress: btcAddress });
const { token } = await anon.post("/v1/auth/token", { message, signature: signBitcoinMessage(sk, message) });
const B = new EuthynaClient({ baseUrl, token });
console.log(`${at()} the Bitcoin owner signed in: sees ${(await B.vaults.list()).data.length} vault`);
const wallet = vault.wallets[0].address;
await base.waitForTransactionReceipt({ hash: await createWalletClient({ account: funder, chain: baseSepolia, transport: http("https://sepolia.base.org") }).sendTransaction({ to: wallet, value: parseEther("0.0002") }) });
const p = await A.proposals(vault.id).create({ type: "transfer", chain: 84532, asset: "ETH", amount: "0.00001", to: funder.address });
await A.proposals(vault.id).approve(p.id, eth);
await B.post(`/v1/vaults/${vault.id}/proposals/${p.id}/approvals`, { bitcoin: { signature: signBitcoinMessage(sk, bitcoinMessage(p.digest)) } });
const done = await A.proposals(vault.id).wait(p.id);
if (!done.result?.transactionHash) throw new Error(JSON.stringify(done).slice(0, 500));
const rc = await base.waitForTransactionReceipt({ hash: done.result.transactionHash });
console.log(`${at()} paid with an Ethereum and a Bitcoin approval: Starknet ${done.starknetTransaction}, Base ${done.result.transactionHash} (${rc.status})`);

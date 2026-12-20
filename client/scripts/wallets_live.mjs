// Live through the API: a vault owned by an Ethereum wallet, a Starknet wallet (an account on
// Sepolia; the proof asks it about its signature) and a Solana wallet (its ed25519 signature checked
// inside the proof, by the large prover: the prover picks its size per transaction), 3 of 3. Both sign in, then approve a payment on Base Sepolia.
//   BASE_FUNDER_KEY=0x… STARKNET_ACCOUNT_FILE=~/.starknet-credentials/sepolia-deployer.json node scripts/wallets_live.mjs
import crypto from "node:crypto";
import fs from "node:fs";
import { createPublicClient, createWalletClient, http, parseEther } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import { ec } from "starknet";
import { EuthynaClient } from "../api/client.mjs";
import { signSolanaMessage, solanaAddress, solanaMessage, starknetApprovalHash, textDigest } from "../wallet_owners.mjs";

const baseUrl = process.env.EUTHYNA_API_URL ?? "https://api.euthyna.io";
const base = createPublicClient({ chain: baseSepolia, transport: http("https://sepolia.base.org") });
const funder = privateKeyToAccount(process.env.BASE_FUNDER_KEY);
const t0 = Date.now();
const at = () => `[${((Date.now() - t0) / 1000).toFixed(0)} s]`;

const sn = JSON.parse(fs.readFileSync(process.env.STARKNET_ACCOUNT_FILE, "utf8"));
const snSign = (digest) => { const s = ec.starkCurve.sign(starknetApprovalHash(sn.address, digest, "SN_SEPOLIA"), sn.private_key); return ["0x" + s.r.toString(16), "0x" + s.s.toString(16)]; };
const solSk = crypto.randomBytes(32).toString("hex");
const sol = solanaAddress(solSk);
const eth = privateKeyToAccount(generatePrivateKey());
const A = await EuthynaClient.signIn({ baseUrl, account: eth });
const vault = await A.vaults.create({ name: "Three wallets", owners: [{ address: eth.address, name: "MetaMask" }, { name: "Argent", starknet: { address: sn.address, signature: snSign(textDigest(`Euthyna owner: ${sn.address}`)) } }, { name: "Phantom", solana: { address: sol, signature: signSolanaMessage(solSk, `Euthyna owner: ${sol}`) } }], threshold: 3 });
console.log(`${at()} vault ${vault.id.slice(0, 12)}…: ${vault.owners.map((o) => `${o.kind} ${o.address.slice(0, 10)}…`).join(", ")}`);
const anon = new EuthynaClient({ baseUrl });
const c1 = await anon.post("/v1/auth/challenge", { starknetAddress: sn.address });
const N = new EuthynaClient({ baseUrl, token: (await anon.post("/v1/auth/token", { message: c1.message, signature: snSign(textDigest(c1.message)) })).token });
const c2 = await anon.post("/v1/auth/challenge", { solanaAddress: sol });
const P = new EuthynaClient({ baseUrl, token: (await anon.post("/v1/auth/token", { message: c2.message, signature: signSolanaMessage(solSk, c2.message) })).token });
console.log(`${at()} signed in: Starknet sees ${(await N.vaults.list()).data.length} vault(s), Solana sees ${(await P.vaults.list()).data.length}`);
const wallet = vault.wallets[0].address;
await base.waitForTransactionReceipt({ hash: await createWalletClient({ account: funder, chain: baseSepolia, transport: http("https://sepolia.base.org") }).sendTransaction({ to: wallet, value: parseEther("0.0002") }) });
const p = await A.proposals(vault.id).create({ type: "transfer", chain: 84532, asset: "ETH", amount: "0.00001", to: funder.address });
await A.proposals(vault.id).approve(p.id, eth);
await N.post(`/v1/vaults/${vault.id}/proposals/${p.id}/approvals`, { starknet: { address: sn.address, signature: snSign(p.digest) } });
await P.post(`/v1/vaults/${vault.id}/proposals/${p.id}/approvals`, { solana: { address: sol, signature: signSolanaMessage(solSk, solanaMessage(p.digest)) } });
console.log(`${at()} approved by the three wallets, proving`);
const done = await A.proposals(vault.id).wait(p.id, { timeoutMs: 1_500_000 });
if (!done.result?.transactionHash) throw new Error(JSON.stringify(done).slice(0, 600));
const rc = await base.waitForTransactionReceipt({ hash: done.result.transactionHash });
console.log(`${at()} paid: Starknet ${done.starknetTransaction}, Base ${done.result.transactionHash} (${rc.status})`);

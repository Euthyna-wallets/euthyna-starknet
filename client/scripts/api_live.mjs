// Live, through the API only (Base Sepolia, Starknet Sepolia, NEAR testnet): two owners sign in
// with their wallets, create a hidden 2-of-2 vault, pay from it, give an agent a role (wrap ETH,
// charged to a 5 USD daily budget), and the agent acts with its API key and its own key.
//   (service running: node api/serve.mjs)  BASE_FUNDER_KEY=0x… EUTHYNA_API_URL=http://127.0.0.1:8790 node scripts/api_live.mjs
import { createPublicClient, createWalletClient, http, parseAbiItem, parseEther } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import { EuthynaClient } from "../api/client.mjs";
import { randomBoxKey } from "../state_box.mjs";

const baseUrl = process.env.EUTHYNA_API_URL ?? "http://127.0.0.1:8790";
const WETH = "0x4200000000000000000000000000000000000006";
const base = createPublicClient({ chain: baseSepolia, transport: http("https://sepolia.base.org") });
const funder = privateKeyToAccount(process.env.BASE_FUNDER_KEY);
const t0 = Date.now();
const at = () => `${((Date.now() - t0) / 1000).toFixed(0)} s`;

const [a, b] = [privateKeyToAccount(generatePrivateKey()), privateKeyToAccount(generatePrivateKey())];
const A = await EuthynaClient.signIn({ baseUrl, account: a });
const B = await EuthynaClient.signIn({ baseUrl, account: b });
const box = await randomBoxKey();
const vault = await A.vaults.create({ name: "Live treasury", owners: [{ address: a.address, name: "Alex" }, { address: b.address, name: "Maya" }], threshold: 2, boxKeys: [Buffer.from(box.publicKey).toString("hex")] });
const wallet = vault.wallets[0].address;
console.log(`[${at()}] vault ${vault.id.slice(0, 12)}… 2 of 2, wallet ${wallet} (same on every EVM chain)`);

await base.waitForTransactionReceipt({ hash: await createWalletClient({ account: funder, chain: baseSepolia, transport: http("https://sepolia.base.org") }).sendTransaction({ to: wallet, value: parseEther("0.0008") }) });
console.log(`[${at()}] wallet funded`);

// 1. A payment: proposed by a back-office key, approved by both owners.
const { secret } = await A.apiKeys(vault.id).create({ name: "Back office", scopes: ["read", "propose"] });
const office = new EuthynaClient({ baseUrl, apiKey: secret });
const payee = await A.payees(vault.id).create({ name: "Funder", address: funder.address });
const pay = await office.proposals(vault.id).create({ type: "transfer", chain: 84532, asset: "ETH", amount: "0.00001", to: payee.id, note: "live test" });
console.log(`[${at()}] proposal ${pay.id}: ${pay.title}, nonce ${pay.transaction.nonce}`);
await A.proposals(vault.id).approve(pay.id, a);
await B.proposals(vault.id).approve(pay.id, b);
const paid = await A.proposals(vault.id).wait(pay.id);
if (paid.status !== "published" || !paid.result?.transactionHash) throw new Error(`payment: ${JSON.stringify(paid).slice(0, 400)}`);
const rc = await base.waitForTransactionReceipt({ hash: paid.result.transactionHash });
console.log(`[${at()}] paid: Starknet ${paid.starknetTransaction}, Base ${paid.result.transactionHash} (${rc.status})`);

// 2. A role for an agent: wrap up to 0.0001 ETH per call, charged at 3000 USD/ETH, 5 USD a day.
const role = await A.roles(vault.id).create({
  name: "Wrapper agent",
  permissions: [{ type: "call", chain: 84532, to: WETH, function: "deposit()", label: "Wrap ETH", maxValue: "0.0001", chargeValue: true }],
  limits: { budget: { amountUsd: "5", periodDays: 1 }, prices: { ETH: "3000" }, maxValuePerTx: "0.0001", maxNetworkFee: "0.001" },
});
const added = await A.members(vault.id).add(role.id, { name: "Wrapper agent", apiKey: { expiresInDays: 7 } });
await A.proposals(vault.id).approve(added.proposal.id, a);
await B.proposals(vault.id).approve(added.proposal.id, b);
const reg = await A.proposals(vault.id).wait(added.proposal.id);
if (reg.status !== "published") throw new Error(`member: ${JSON.stringify(reg).slice(0, 400)}`);
console.log(`[${at()}] agent given the role: ${reg.starknetTransaction}, member ${(await A.members(vault.id).get(added.member.id)).status}`);

// 3. The agent acts: its API key, its own key. Over the limit: refused before any proof.
const agent = new EuthynaClient({ baseUrl, apiKey: added.apiKeySecret, memberKey: added.privateKey });
const refused = await agent.post("/v1/member/requests", { intent: { type: "call", chain: 84532, to: WETH, function: "deposit()", value: "0.001" }, escalate: false });
console.log(`[${at()}] over the limit: ${refused.status} (${refused.reason})`);
const sent = await agent.member.send({ type: "call", chain: 84532, to: WETH, function: "deposit()", value: "0.00001" });
console.log(`[${at()}] request ${sent.id}: ${sent.status}, charged $${sent.chargedUsd}`);
const done = await agent.member.wait(sent.id);
if (done.status !== "executed") throw new Error(`request: ${JSON.stringify(done).slice(0, 400)}`);
const rc2 = await base.waitForTransactionReceipt({ hash: done.transactionHash });
const weth = await base.readContract({ address: WETH, abi: [parseAbiItem("function balanceOf(address) view returns (uint256)")], functionName: "balanceOf", args: [wallet] });
console.log(`[${at()}] agent wrapped: Starknet ${done.starknetTransaction}, Base ${done.transactionHash} (${rc2.status}); WETH ${weth}`);
console.log(`[${at()}] budget: ${JSON.stringify((await agent.member.me()).member.budget)}`);
const feed = await A.events(vault.id, { limit: 100 });
console.log(`activity: ${feed.data.map((e) => e.type).reverse().join(", ")}`);

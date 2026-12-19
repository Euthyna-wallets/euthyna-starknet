// Live, through the API (Noah sandbox, Base Sepolia, Starknet Sepolia, NEAR testnet): a vault opens
// a bank account; a SEPA transfer arrives as EURC in its wallet; the owner pays a supplier's IBAN
// from it (EURC to Noah's single-use address, euros to the IBAN); an agent asks for a payment
// outside its rules and the owner approves it.
//   (service: node api/serve.mjs with NOAH_API_KEY, NOAH_API_URL=…sandbox…, BANK_VERIFICATION=reliance)
//   BASE_FUNDER_KEY=0x… EUTHYNA_API_URL=http://127.0.0.1:8790 node scripts/bank_live.mjs
import { createPublicClient, createWalletClient, erc20Abi, formatUnits, http, parseEther } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import { EuthynaClient } from "../api/client.mjs";
import { randomBoxKey } from "../state_box.mjs";

const baseUrl = process.env.EUTHYNA_API_URL ?? "http://127.0.0.1:8790";
const EURC = "0x623ef90571256F905B2Fde947dC33098BdD8F4d8";
const base = createPublicClient({ chain: baseSepolia, transport: http("https://sepolia.base.org") });
const funder = privateKeyToAccount(process.env.BASE_FUNDER_KEY);
const t0 = Date.now();
const at = () => `[${((Date.now() - t0) / 1000).toFixed(0)} s]`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const eurc = (a) => base.readContract({ address: EURC, abi: erc20Abi, functionName: "balanceOf", args: [a] }).then((x) => Number(formatUnits(x, 6)));

const owner = privateKeyToAccount(generatePrivateKey());
const A = await EuthynaClient.signIn({ baseUrl, account: owner });
const box = await randomBoxKey();
const vault = await A.vaults.create({ name: "Agency", owners: [{ address: owner.address, name: "Alex" }], threshold: 1, boxKeys: [Buffer.from(box.publicKey).toString("hex")] });
const wallet = vault.wallets[0].address;
console.log(`${at()} vault ${vault.id.slice(0, 12)}…, wallet ${wallet}`);
await base.waitForTransactionReceipt({ hash: await createWalletClient({ account: funder, chain: baseSepolia, transport: http("https://sepolia.base.org") }).sendTransaction({ to: wallet, value: parseEther("0.0004") }) });

// 1. The bank account.
await A.post(`/v1/vaults/${vault.id}/bank/onboarding`, { holder: "business" });
const opened = await A.post(`/v1/vaults/${vault.id}/bank/iban`);
console.log(`${at()} IBAN ${opened.account.iban} (${opened.account.bankName}), settles as ${opened.account.settlesAs} in ${opened.account.destination}`);
await A.post(`/v1/vaults/${vault.id}/bank/simulate-deposit`, { amount: "25" });
let balance = 0;
for (let i = 0; i < 60 && balance === 0; i++) {
  await sleep(10_000);
  balance = await eurc(wallet);
}
console.log(`${at()} 25 EUR by SEPA -> ${balance} EURC in the vault's wallet`);

// 2. The owner pays a supplier's IBAN.
const supplier = await A.payees(vault.id).create({ name: "Atelier Dupont SAS", iban: "FR76 3000 6000 0112 3456 7890 189" });
const payout = await A.proposals(vault.id).create({ type: "bank_payout", payee: supplier.id, amount: "5", reference: "INV-12" });
console.log(`${at()} ${payout.title}: EURC to ${payout.details.to}`);
await A.proposals(vault.id).approve(payout.id, owner);
const paid = await A.proposals(vault.id).wait(payout.id);
if (!paid.result?.transactionHash) throw new Error(JSON.stringify(paid).slice(0, 400));
console.log(`${at()} paid: Base ${paid.result.transactionHash}; vault EURC now ${await eurc(wallet)}`);
for (let i = 0; i < 30; i++) {
  const v = await A.get(`/v1/vaults/${vault.id}/bank`);
  const out = v.transfers.find((t) => t.kind === "bank_payout");
  if (out) {
    console.log(`${at()} Noah: payout to the IBAN ${out.status}, ${out.amount} ${out.currency} (fee ${out.fee})`);
    if (out.status !== "Pending") break;
  }
  await sleep(15_000);
}

// 3. An agent asks outside its rules (no permission for EURC): the owner approves.
const role = await A.roles(vault.id).create({ name: "Ops agent", permissions: [{ type: "call", chain: 84532, to: "0x4200000000000000000000000000000000000006", function: "deposit()", maxValue: "0.00001", chargeValue: true, label: "Wrap ETH" }], limits: { budget: { amountUsd: "1" }, prices: { ETH: "3000" }, maxValuePerTx: "0.00001", maxNetworkFee: "0.001" } });
const added = await A.members(vault.id).add(role.id, { name: "Ops agent", apiKey: { expiresInDays: 7 } });
await A.proposals(vault.id).approve(added.proposal.id, owner);
await A.proposals(vault.id).wait(added.proposal.id);
const agent = new EuthynaClient({ baseUrl, apiKey: added.apiKeySecret, memberKey: added.privateKey });
const asked = await agent.member.send({ type: "transfer", chain: 84532, asset: "EURC", amount: "2", to: funder.address }, { note: "refund a client" });
console.log(`${at()} agent asks for 2 EURC: ${asked.status} (outside its rules: ${asked.reason})`);
await A.proposals(vault.id).approve(asked.proposalId, owner);
const done = await agent.member.wait(asked.id);
console.log(`${at()} agent's request ${done.status} (approved by the owners): Base ${done.transactionHash}`);

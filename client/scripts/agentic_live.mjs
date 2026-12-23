// Live, two AI agents over MCP and one human owner. The admin agent writes a trading role and adds
// the trader; the owner approves once; the trader swaps ETH -> USDC -> ETH on Uniswap (Base Sepolia)
// with nothing but its key. Then a swap over its budget: nothing is sent.
//   BASE_FUNDER_KEY=0x… EUTHYNA_API_URL=… node scripts/agentic_live.mjs
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { createPublicClient, createWalletClient, http, parseEther } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import { EuthynaClient } from "../api/client.mjs";

// SWAP_ETH: what is swapped; the budget, the funding and the refused swap follow.
const unit = Number(process.env.SWAP_ETH ?? "0.0003");
const eth = (x) => x.toFixed(9).replace(/0+$/, "");
const baseUrl = process.env.EUTHYNA_API_URL ?? "https://api.euthyna.io";
const base = createPublicClient({ chain: baseSepolia, transport: http("https://sepolia.base.org") });
const funder = privateKeyToAccount(process.env.BASE_FUNDER_KEY);
const t0 = Date.now();
const log = (m) => console.log(`[${((Date.now() - t0) / 1000).toFixed(0)} s] ${m}`);
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "euthyna-agents-"));
async function agent(env) {
  const c = new Client({ name: "live", version: "1" });
  await c.connect(new StdioClientTransport({ command: "node", args: [new URL("../mcp/server.mjs", import.meta.url).pathname], env: { PATH: process.env.PATH, EUTHYNA_API_URL: baseUrl, EUTHYNA_AGENTS_DIR: dir, ...env } }));
  return { close: () => c.close(), call: async (name, args = {}) => {
    const o = await c.callTool({ name, arguments: args });
    if (o.isError) throw new Error(`${name}: ${o.content[0].text}`);
    return JSON.parse(o.content[0].text);
  } };
}

const owner = privateKeyToAccount(generatePrivateKey());
const A = await EuthynaClient.signIn({ baseUrl, account: owner });
const vault = await A.vaults.create({ name: "Agentic", owners: [{ address: owner.address }], threshold: 1 });
const { secret } = await A.apiKeys(vault.id).create({ name: "Admin agent", scopes: ["read", "propose", "manage"] });
log(`account ${vault.id.slice(0, 12)}…, wallet ${vault.wallets[0].address}`);

const admin = await agent({ EUTHYNA_ADMIN_KEY: secret });
const tokens = ["USDC", "ETH"];
const role = await admin.call("euthyna_role_create", { name: "Trader", permissions: [{ protocol: "uniswap", chain: 84532, params: { tokensIn: tokens, tokensOut: tokens } }], limits: { budget: { amountUsd: (unit * 30_000).toFixed(2), periodDays: 1 }, prices: { WETH: "3000" }, maxValuePerTx: "0.01", maxNetworkFee: "0.01" } });
const added = await admin.call("euthyna_member_add", { role: role.id, name: "Trader agent" });
log(`admin agent: role ${role.id}, member ${added.member.id} (${added.member.status}), key in a file`);
await A.proposals(vault.id).approve(added.proposal.id, owner);
for (;;) {
  if ((await admin.call("euthyna_members")).data[0]?.status === "active") break;
  const p = await admin.call("euthyna_proposal", { id: added.proposal.id });
  if (p.status === "failed") throw new Error(`the role did not go on chain: ${p.error}`);
  await new Promise((r) => setTimeout(r, 4000));
}
log("owner approved: the trader is active (proved)");
await base.waitForTransactionReceipt({ hash: await createWalletClient({ account: funder, chain: baseSepolia, transport: http("https://sepolia.base.org") }).sendTransaction({ to: vault.wallets[0].address, value: parseEther(eth(unit * 2)) }) });

const trader = await agent(JSON.parse(fs.readFileSync(added.configFile, "utf8")).mcpServers.euthyna.env);
const swap = async (args) => {
  const t = Date.now();
  let s = await trader.call("euthyna_swap", { chain: 84532, ...args });
  let last = "";
  while (s.status === "running") {
    const now = (s.steps ?? []).map((x) => `${x.kind} ${x.status}`).join(", ");
    if (now !== last) log(`  ${now}`);
    last = now;
    s = await trader.call("euthyna_swap_status", { id: s.swap });
  }
  log(`${args.amount} ${args.sell} -> ${args.buy}: ${s.status}${s.bought ? `, got ${s.bought} in ${((Date.now() - t) / 1000).toFixed(0)} s ${s.explorer}` : ` (${s.reason})`}`);
  return s;
};
const one = await swap({ sell: "ETH", buy: "USDC", amount: eth(unit) });
if (one.status !== "done") throw new Error(JSON.stringify(one, null, 1));
const usdc = one.bought.split(" ")[0];
const two = await swap({ sell: "USDC", buy: "ETH", amount: usdc });
if (two.status !== "done") throw new Error(JSON.stringify(two, null, 1));
const over = await swap({ sell: "ETH", buy: "USDC", amount: eth(unit * 1.5) });
const role_ = await trader.call("euthyna_role");
const b = (await trader.call("euthyna_balances", { chain: 84532 })).data[0];
log(`budget used $${role_.member.budget.spentUsd} of $${role_.member.budget.limitUsd}; wallet: ${b.native.balance} ETH, ${b.tokens.map((t) => `${t.balance} ${t.symbol}`).join(", ")}; over: ${over.status}`);
await trader.close();
await admin.close();
fs.rmSync(dir, { recursive: true, force: true });

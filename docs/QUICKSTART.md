# Quickstart: give an agent a bank account and a wallet, with your rules

Euthyna gives an AI agent financial infrastructure:
- a bank account (IBAN, through Noah) and crypto wallets on every chain;
- rules the owners set: what the agent may do on its own, within which budget, for how long;
- the owners' approval for anything else.

People can work under roles too. Everything is an HTTP API (`docs/API.md`, `/v1/openapi.json`).

## The fastest way: one code

1. In the console, **Members → Connect an agent**: pick what it may do (payments, trading, an
   existing role, assistant or admin) and its budget. You get a code, valid an hour.
2. Give the agent the command shown:

   ```sh
   npx -y https://api.euthyna.io/v1/agent/euthyna-agent-1.2.0.tgz connect ABCD-EFGH
   claude mcp add euthyna -- npx -y https://api.euthyna.io/v1/agent/euthyna-agent-1.2.0.tgz mcp
   ```

   The agent makes its own key on its machine; it never leaves it. An agent that already has the MCP
   server only needs the code: it calls `euthyna_connect`.
3. Back in the console, approve the agent: one signature for a role, one click for an API key. Its
   tools appear in its MCP server.

The rest of this page does the same by hand, with the API.

## 1. Owners: an account, its rules, an agent (5 minutes)

In the console (`app.euthyna.io`), or with the API:

```js
import { EuthynaClient } from "@euthyna/private-vault/api/client.mjs";
const eu = await EuthynaClient.signIn({ baseUrl: "https://api.euthyna.io", account }); // owner's wallet (viem account)

const vault = await eu.vaults.create({ name: "Agency", owners: [{ address: account.address }], threshold: 1, boxKeys: [myBoxKey] });

// Euros in: an IBAN whose transfers land as EURC in the vault's wallet.
await eu.post(`/v1/vaults/${vault.id}/bank/onboarding`, { holder: "business", companyName: "Acme SAS", country: "FR" }); // open hostedUrl
await eu.post(`/v1/vaults/${vault.id}/bank/iban`);

// The agent's rules: Uniswap swaps, Aave deposits, USDC to listed suppliers, $1,000 a day.
const role = await eu.roles(vault.id).create({
  name: "Treasury agent",
  permissions: [
    { protocol: "uniswap", chain: 8453, params: { tokensIn: ["USDC", "WETH"], tokensOut: ["USDC", "WETH"] } },
    { protocol: "aave", chain: 8453, params: { tokens: ["USDC"] } },
    { type: "transfer", chain: 8453, tokens: ["USDC"], recipients: ["pay_…"] },
  ],
  limits: { budget: { amountUsd: "1000", periodDays: 1 } }, // prices: found by the service
  outsideRules: "ask_owners", // anything else: a proposal for the owners
});
const { privateKey, apiKeySecret, member, proposal } = await eu.members(vault.id).add(role.id, { name: "Treasury agent", apiKey: { expiresInDays: 90 } });
await eu.proposals(vault.id).approve(proposal.id, account); // owners put the role on chain
```

Hand the agent `apiKeySecret` and `privateKey`. Its private key never reaches Euthyna.

## 2. The agent: MCP (Claude, Cursor, any MCP host)

```json
{
  "mcpServers": {
    "euthyna": {
      "command": "node",
      "args": ["/path/to/euthyna-starknet/client/mcp/server.mjs"],
      "env": { "EUTHYNA_API_URL": "https://api.euthyna.io", "EUTHYNA_MEMBER_KEY": "0x…" }
    }
  }
}
```

Then, in plain words: "swap 100 USDC for ETH", "pay Inkwell 250 USDC". Main tools:

| Tool | What it does |
|---|---|
| `euthyna_role`, `euthyna_balances` | what it may do, its budget left; what the wallet holds |
| `euthyna_swap`, `euthyna_swap_status` | a whole swap: price, approval, swap, ETH wrapped or unwrapped |
| `euthyna_send` | a payment or a call; outside its rules, it goes to the owners |
| `euthyna_check` | a dry run against its rules |

**An admin agent** runs the account itself ("make a trading role at $500 a day and give it to a new
agent"): an API key with Read, Propose and Manage (Settings › Developers) in `EUTHYNA_ADMIN_KEY`. It
prepares roles, members, payees and payments; the owners approve. Tools: `docs/API.md`.

## 3. The agent: code

```js
const agent = new EuthynaClient({ baseUrl: "https://api.euthyna.io", memberKey: "0x…" });
await agent.member.swap({ chain: 8453, sell: "USDC", buy: "ETH", amount: "100" });
const r = await agent.member.send({ type: "transfer", chain: 8453, asset: "USDC", amount: "250", to: "pay_…" });
// status: queued -> executed (transactionHash), or awaiting_approval -> executed | rejected
await agent.member.wait(r.id);
await agent.member.send({ type: "bank_payout", iban: "FR76…", name: "Atelier Dupont SAS", amount: "500" }); // owners approve
```

Plain HTTP:

```
POST /v1/member/requests   { "intent": {…} }          -> { id, status, signingHash }
POST /v1/member/requests/:id/signature { r, s }        (Stark signature of signingHash)
```

## 4. People under a role

A person opens `app.euthyna.io/member` and signs in with their wallet. Their member key comes from one
signature of that wallet. An owner adds them (Members › Add a person) with that key. They then
send payments, bank transfers or calls within their role; anything else goes to the owners.

## 5. Your systems

- **Webhooks:** `POST /v1/vaults/:vault/webhooks`. Events include `proposal.created`,
  `request.escalated`, `request.executed`, `bank.opened`. They are signed with
  `Euthyna-Signature`.
- **Back-office keys:** `read`, `propose` and `manage` scopes. They propose payments; owners
  approve.

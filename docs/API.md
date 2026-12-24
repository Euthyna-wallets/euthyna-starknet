# Euthyna API

Euthyna is used through one HTTP API, by people (the console is a client of it), back-office
servers and AI agents. Administration (vaults, owners, roles, members, payees, keys, webhooks) and
use (payments, contract calls, members' requests) are all endpoints. The OpenAPI document is served
at `GET /v1/openapi.json`. A JavaScript client (`client/api/client.mjs`) and an MCP server for agents
(`client/mcp/server.mjs`) ship with it.

Run it: `node client/api/serve.mjs` (environment in the file header; see [SELF_HOSTING.md](SELF_HOSTING.md)).

## What it does and does not hold

- The service keeps each vault's current state and its roles' hidden policies. Its prover sees
  them anyway, so this adds no trust. Its store is encrypted at rest (`STORE_KEY`).
- It cannot move funds. Every vault action carries the owners' signatures, every member request
  the member's own key, and the proof checks both. Sessions and API keys only authenticate callers.
- On chain there is only a commitment per vault. Owners' box keys and the service's own box key
  (`SERVICE_BOX_SEED`) open the sealed states published with each action, so the vault can be
  rebuilt from Starknet without the service.

## Authentication

| Caller | How | Access |
|---|---|---|
| Owner | `POST /v1/auth/challenge { address }`, sign the message (EIP-191), `POST /v1/auth/token { message, signature }` | Every vault where this address is an owner. Only owners create API keys and add box keys. |
| Guardian | Same | Recovery proposals. |
| Server | API key `eu_live_…` created by an owner for one vault | Scopes: `read`, `propose`, `manage`. |
| Agent or person under a role | Its API key (scope `agent`), or a session signed with its Stark key (`{ starkKey }`, then `{ r, s }` over `messageHash`) | `/v1/member/*` only. |

Send `Authorization: Bearer <token or key>`. Session tokens last 12 hours.

Scopes:
- `read`: vault, balances, proposals, roles, members, requests, payees, activity. Relaying an owner's
  approval needs only `read`, because the signature is the authority.
- `propose`: payment and contract-call proposals, cancel, retry.
- `manage`: roles (drafts, publish, simulate), members, owner changes, payees, webhooks.
- `agent`: one member's requests.

## Conventions

- JSON in and out. Amounts in intents are decimal strings in token units (`"12.5"`). Raw on-chain
  integers are strings (`"2000000000"`).
- Lists take `?limit=&cursor=` and return `{ data, nextCursor }`, newest first.
- A POST with `Idempotency-Key: <id>` returns the first answer again for 24 hours.
- Errors: `{ "error": { "code", "message" } }`.

| HTTP | Codes |
|---|---|
| 400 | `invalid_request` |
| 401 | `unauthorized` |
| 403 | `forbidden` |
| 404 | `not_found` |
| 409 | `conflict` |
| 422 | `approval_refused`, `bad_signature`, `member_inactive` |

## Intents

Owners' proposals and members' requests take the same intents. The service fills the nonce, gas and
fees, and returns the decoded transaction and what is signed.

```json
{ "type": "transfer", "chain": 8453, "asset": "USDC", "amount": "2000", "to": "pay_… or 0x…" }
{ "type": "call", "chain": 8453, "to": "0x…", "function": "deposit(address token,uint256 amount)", "args": ["0x…", "1000000"], "value": "0" }
{ "type": "call", "chain": 8453, "to": "0x…", "data": "0x…" }
{ "type": "transaction", "chain": 8453, "transaction": { "to": "0x…", "data": "0x…", "value": "0", "gas": "200000" } }
```

`GET /v1/chains` lists the chains and tokens served. A vault has one address on every EVM chain.

Owners can also have the account's wallet sign a message for a dApp (WalletConnect `personal_sign`
and `eth_signTypedData_v4`). It is read in words before anyone approves; what cannot be read safely
is refused (a permit for another account, an order paying someone else, typed data for another
network):

```json
{ "type": "message", "chain": 8453, "message": "text or 0x bytes", "app": { "name": "Uniswap", "url": "https://app.uniswap.org" } }
{ "type": "typed_data", "chain": 8453, "typedData": { "domain": {}, "types": {}, "primaryType": "Permit", "message": {} } }
```

The owners approve its hash (`SignForeign`, their wallet shows "Sign raw data with the account"); the
console reads the message on their device and checks that it hashes to what they sign
(`verify.mjs`, `messages.mjs`). Once signed, `result.signature` holds the 65-byte signature the dApp
gets, and the webhook `message.signed` fires.

## Owners approve proposals

1. `POST /v1/vaults/:vault/proposals` with an intent and an optional `note`. The answer holds the
   decoded `details`, the `transaction`, and the `digest`.
2. Each owner signs the digest with `personal_sign` and sends it:
   `POST …/proposals/:id/approvals { address, signature }`. With the client:
   `eu.proposals(vault).approve(id, account)`.
3. At the threshold the action is proved, published on Starknet, signed by NEAR MPC and broadcast.
   The status moves `pending` → `queued` → `proving` → `published`. `result.transactionHash` and
   `result.explorer` appear once the transaction is broadcast.

If another proposal runs first, the vault moves on and the open ones become `stale`. Each comes
back as a new proposal (`replacedBy`) that the owners approve again, because their signatures
covered the old state.

## Roles and members (Zodiac-style)

A role is JSON: permissions plus limits. `GET /v1/protocols` gives the catalog, each protocol's
parameters and the tokens known per chain. `GET /v1/abi/:chain/:address` lists a verified
contract's functions (Sourcify, through proxies) as signatures with parameter names, which is the
form a custom permission's `function` takes.

```json
{
  "name": "Treasury · DeFi",
  "wallet": "vault",
  "permissions": [
    { "protocol": "uniswap", "chain": 8453, "params": { "tokensIn": ["USDC", "WETH"], "tokensOut": ["USDC", "WETH", "cbBTC"] } },
    { "protocol": "across", "chain": 8453, "params": { "tokens": ["USDC"], "destinations": [42161] } },
    { "type": "transfer", "chain": 8453, "tokens": ["USDC"], "recipients": ["pay_…"] },
    { "type": "call", "chain": 8453, "to": "0x…", "label": "Vendor escrow",
      "function": "deposit(address token,uint256 amount,bytes memo)",
      "where": { "memo": { "maxLength": 64 } },
      "$spend": { "token": "token", "amount": "amount", "tokens": ["USDC", "WETH"] } }
  ],
  "limits": { "budget": { "amountUsd": "1000", "periodDays": 1 }, "expiresAt": "2027-03-18T00:00:00Z" }
}
```

A protocol permission can keep only some of the protocol's functions, and add conditions on top
of what the preset enforces: `"functions": ["exactInputSingle"]`, `"conditions": {
"exactInputSingle": { "params": { "amountIn": { "lte": "5000", "token": "USDC" } } } }`. To see
each function's signature, parameters and enforced rules, call
`POST /v1/protocols/:id/functions { chain, params }`; it also lists the protocol's contracts
(`contracts`). Any other function of these contracts can be added with your own conditions:
`"extraFunctions": [{ "to": "0x…", "function": "multicall(uint256 deadline,bytes[] data)", "where": {…} }]`.

Parameter conditions, keyed by parameter name (structs nest):
- comparison: `eq`, `oneOf`, `gt`, `lt`, `gte`, `lte`, `between`;
- `self`: this account's own wallet;
- `budget`: counts against the budget; give a stablecoin symbol, or `{ decimals }`;
- `maxLength`, `bytesEq`;
- arrays and logic: `every`, `some`, `and`, `or`, `none`, `bitmask`, `any`.

Token symbols resolve on the permission's chain. Amounts given with `token` or `decimals` are in
units. Funds can only come back to the account: recipients are `self`, and bridges deliver only to
the account's own address.

Rules that do not depend on the role:
- The budget applies per member. Each member's budget note is its own.
- The budget counts everything that leaves: tokens spent, the chain's coin sent, and network fees at
  their maximum. No other cap is needed; `limits.maxValuePerTx` and `limits.maxNetworkFee` (ETH)
  add one per transaction, `limits.finalityAboveUsd` makes large payments wait for Ethereum.
- Prices are found, not typed. When a role is made (and each time it is proposed), the service looks
  for the price of each token its budget counts: Pragma's oracle (ETH, BTC), else CoinGecko by token
  address (when the service has a key: `COINGECKO_API_KEY`, `COINGECKO_PLAN=demo|pro`), else public
  market prices by token address (DefiLlama), else the chain's own Uniswap pools. The role's `prices` says which, from where and
  when. The owners approve them with the role.
  - A token with a live price on Starknet (`live: true`) counts at that price when the proof is made.
  - The others count at the price the owners approved: the budget then amounts to a number of tokens.
  - None found: the role is refused until the owners give one (`limits.prices: { "PEPE": "0.0000038" }`),
    or drop the token. A price is never guessed, and never zero.
- Any token works: a symbol of the catalog, or its address (its symbol and decimals are read on chain).
  In transfers, the chain's coin too (`"tokens": ["ETH"]`).
- `wallet: "vault"` (default): the role acts on the vault's own wallet, as a Zodiac module acts on
  its Safe. `"separate"`: the role gets its own sub-account.

Lifecycle:
1. `POST /v1/vaults/:vault/roles` creates a draft. It is compiled right away and errors come back
   as 400.
2. `POST …/roles/:role/simulate { intent, member?, use? }` lists every check the proof makes: chain,
   ETH sent, network fee, matching permission and its parameters, budget left.
3. `POST …/roles/:role/members { name, kind, publicKey, apiKey? }` gives the role to an agent or a
   person. It returns a proposal for the owners and, with `apiKey`, the member's API key, shown
   once. The member keeps its private key: the client's `members(vault).add()` generates one and
   returns `privateKey`.
4. `PATCH …/roles/:role` edits the draft. `changes` lists the differences from the live version.
5. `POST …/roles/:role/publish` puts the draft on chain: one proposal per member, chained, so the
   owners approve them together.
6. To stop a member:
   - `POST …/members/:id/pause` takes effect at once: the service stops proving its requests;
   - `DELETE …/members/:id` proposes revoking the role on chain.

## Members act

```
POST /v1/member/requests { "intent": {…}, "note": "…" }
  -> { id, status: "awaiting_signature", signingHash, checks, chargedUsd }  or  { status: "refused", reason, checks }
POST /v1/member/requests/:id/signature { r, s }      (the member's Stark signature of signingHash)
  -> queued -> proving -> published -> executed (transactionHash, explorer)
```

- `dryRun: true` only checks.
- `GET /v1/member` returns the role, permissions, budget left and wallet.
- `GET /v1/member/balances` returns the wallet's balances.
- With the client, `agent.member.send(intent)` creates and signs the request in one call.
- One key can hold several roles (one per role; each request names its role's leaf, so a signature
  for one role is worth nothing for another, and each role keeps its own budget).
  `GET /v1/member/roles` lists them; the `Euthyna-Member: mem_…` header (or `agent.as("mem_…")`)
  picks one. The MCP server serves them all: without `role`, a request goes under the role whose
  rules allow it.

## Roles on Solana

A role can act on Solana (`"chain": "solana"` or `"solana-devnet"`), with its own wallet there (an
MPC ed25519 key of the role's path; the role's `solanaWallets`). What it may do:

```json
{ "type": "transfer", "chain": "solana-devnet", "tokens": ["SOL", "USDC"], "recipients": ["<base58 wallet>"] }
{ "protocol": "jupiter", "chain": "solana", "params": { "tokensIn": ["USDC", "SOL"], "tokensOut": ["USDC", "SOL"] } }
{ "protocol": "orca", "chain": "solana-devnet", "params": { "tokensIn": ["SOL", "devUSDC"], "pools": ["<pool address> (default: the cluster's known pools)"] } }
{ "protocol": "marinade", "chain": "solana-devnet" }
```

| Protocol | Clusters | What the role may do |
|---|---|---|
| Jupiter | mainnet | direct routes (one AMM: Raydium, Raydium CLMM / CP, Meteora DLMM / DAMM v2, Orca Whirlpool), into its own token accounts, no platform fee |
| Orca Whirlpools | mainnet, devnet | exact-input swaps on the listed pools, both token accounts its own |
| Marinade | mainnet, devnet | stake SOL for mSOL into its own account, liquid unstake mSOL back to its wallet |

- The proof reads each instruction: its program, its data, its accounts by position. SOL goes by
  system transfers to the listed wallets; tokens by `TransferChecked` from the role's own token
  account to theirs (created by the role when missing). Swaps and staking keep everything in the
  role's own accounts: its wallet signs, the output lands in its own token accounts, SOL is wrapped
  and unwrapped in its own account, no fee account takes a share.
- Every field is read where its program reads it, from the start of the data: bytes added at the
  end cannot change what is checked or charged. This is why Jupiter takes direct routes on the AMMs
  listed: their amounts sit at fixed positions. The service and the agent's client also refuse a
  route with anything after its fee byte.
- Every transaction advances the wallet's durable nonce first (a proof takes longer than a blockhash
  lives). The first request of a wallet is the nonce's setup (`setup: true`): sign it, then ask
  again; the client and the MCP server do it by themselves.
- What leaves counts in the budget, the fees too (each signature and the priority fee, at most):
  the amount sold in a swap, the SOL staked.
- Requests: the same intents, `{ "type": "transfer", "chain": "solana-devnet", "asset": "SOL",
  "amount": "0.01", "to": "<base58>" }`, `{ "type": "swap", "chain": "solana", "sell": "USDC",
  "buy": "SOL", "amount": "5", "slippagePercent": 0.5 }` (Jupiter on mainnet, Orca on devnet or with
  `"protocol": "orca"`), `{ "type": "stake" | "unstake", "chain": "solana-devnet", "amount": "0.1" }`
  (Marinade). The agent's client reads the message the service built before signing it
  (`solanaRequestHash`). MCP: `euthyna_send`, `euthyna_swap`, `euthyna_stake`.
- Not yet: Solana requests outside the rules are refused (no owners' approval), Token-2022 tokens,
  lending (Kamino) and perpetuals (Drift).

## Outside the rules: the owners decide

A member's request that its role does not allow is not lost: by default (`"outsideRules":
"ask_owners"` in the role) it becomes an owners' proposal titled "<member> asks: …", with the checks
that failed. The request waits in `awaiting_approval` (`proposalId`). It moves to `executed` when the
owners approve it, and to `rejected` when they cancel it. A role with `"outsideRules": "refuse"`, or a
request sent with `"escalate": false`, is refused at once instead. Events: `request.escalated`,
`request.rejected`.

## Bank account (Noah)

The vault gets an IBAN at [Noah](https://docs.noah.com), the regulated partner that holds the euros.
Euros sent to it arrive as EURC in the vault's own EVM wallet on Base (sandbox: `EURC_TEST` on Base
Sepolia). Roles can then spend them like any token. Paying an IBAN is an intent like the others:

```json
{ "type": "bank_payout", "payee": "pay_… (a payee with an IBAN)", "amount": "500", "reference": "INV-12" }
```

Noah prices the payout and gives a single-use deposit address for exactly that amount from the
vault's wallet. The proposal sends the EURC there, and Noah pays the euros to the IBAN. Members may
ask for payouts too: since the deposit address changes each time, no role can allow it, so the
owners approve each payout.

| Endpoint | |
|---|---|
| `POST /v1/vaults/:vault/bank/onboarding { holder, companyName, country \| email }` | Noah's hosted KYB or KYC (`hostedUrl`); in the sandbox with `BANK_VERIFICATION=reliance`, a fictitious holder approved at once |
| `POST /v1/vaults/:vault/bank/iban` | the IBAN, once the holder is approved; settles into the vault's wallet only (read from the vault, checked in Noah's answer) |
| `GET /v1/vaults/:vault/bank` | verification, IBAN, transfers (`bank_deposit`, `settled_to_vault`, `received_from_vault`, `bank_payout`) |
| `GET /v1/vaults/:vault/bank/rails` | payout rails: limits, delay, rate, fee on 100 |
| `POST /v1/vaults/:vault/bank/simulate-deposit { amount }` | sandbox: a SEPA transfer arrives |
| `POST /v1/vaults/:vault/payees { name, iban, holderType }` | a bank payee |

Noah is a trusted third party for the euros, and a bank account ties the vault to its verified
holder at Noah. It is opt-in, per vault.

## Owners and guardians: Ethereum, Bitcoin, Starknet, Solana, mailboxes

| Kind | As an owner or guardian | Signs in | Approves |
|---|---|---|---|
| Starknet wallet (Ready/Argent, Braavos, any SNIP-6 account) | `{ "starknet": { "address": "0x… account", "signature": [felts] } }`: typed data `Approval { digest: starknet_keccak("Euthyna owner: <address>") }` | `{ starknetAddress }` challenge; sign `typedData` (digest = starknet_keccak of the message) | `{ starknet: { address, signature } }`: typed data `Approval { digest }` |
| Solana wallet (Phantom, Solflare, Backpack) | `{ "solana": { "address", "signature": "<ed25519 of \"Euthyna owner: <address>\">" } }` | `{ solanaAddress }` challenge, signed as a message | `{ solana: { address, signature } }`: signature of the message `0x<digest>` |
| Ethereum wallet | `{ "address": "0x…" }` | `{ address }` challenge, EIP-191 | `{ address, signature, typed: true }`: the action itself as typed data (below); or `{ address, signature }`: personal_sign of `digest` |
| Bitcoin wallet | `{ "bitcoin": { "address": "bc1q…", "signature": "<BIP-137 of \"Euthyna owner: <address>\">" } }` (or `{ publicKey }`) | `{ bitcoinAddress }` challenge, BIP-137 message signature | `{ bitcoin: { signature } }`: BIP-137 signature of the message `0x<digest>` |
| Mailbox (guardians, ZK Email) | `{ "guardian": "gdn_…" }` once enrolled | — | an email to the recovery address whose subject is exactly `euthyna approve 0x<digest>` |

**What the wallet shows is what is approved.** An Ethereum owner signs the action as EIP-712 typed
data (`client/clear_signing.mjs`): `TokenPayment { network, token, to, amount, … }`, `Payment`,
`ContractCall`, `Owners`, `Recovery`, or `AccountChange` in words. The proof builds that message again
from the action (`cairo/src/clear_signing.cairo`): a site or a server that shows one thing and submits
another gets a signature that is worth nothing.

For the other wallets, and for what a role allows, `GET …/proposals/:id/signing` gives everything an
approval commits to. `checkApproval` and `checkRole` (`client/verify.mjs`) compute the digest again on
the owner's device and compare it with what is shown. The SDK's `approve` and the console do it before
any signature.

A Starknet wallet signs SNIP-12 typed data (revision 1, domain `Euthyna` / `1` / `SN_SEPOLIA` or
`SN_MAIN`, type `Approval(digest: felt)`). The proof calls the account's own `is_valid_signature`
(`cairo/src/wallets.cairo`), so multisig accounts, guardians and key rotations work as the account
defines them. The account must be deployed on that Starknet network.

A Solana wallet signs the message `0x<digest>`; the proof checks the ed25519 signature
(`cairo/src/ed25519.cairo`: felt limbs, extended coordinates, one joint double-and-add). One Solana
approval adds about 0.7M steps to a proof.

**Nothing fixed in sizes and gas.** The prover tries its small (fast) configuration first and
falls back to the large one if a transaction does not fit. Transaction gas comes from the node's
estimate the first time, then from what the same call used last, and doubles when one runs out;
prices follow the latest block (`client/relayer/gas.mjs`). The gas cap of a proved run grows the
same way.

A Bitcoin owner's id is its public key (compressed), hashed: neither the key nor the address
appears on chain. The proof checks the signature (secp256k1 recovery of the BIP-137 message hash,
`cairo/src/bitcoin.cairo`). Native SegWit (`bc1q…`) and legacy addresses; Taproot wallets that only
sign BIP-322 are not supported yet.

To enroll a mailbox guardian, call `POST /v1/vaults/:vault/guardians/email` (owner). It returns
the address and the subject to send (`euthyna guardian pg_…`). Once the email arrives, its DKIM
signature is checked against the provider's key. The guardian's id is
`H(address, provider key, salt)`, and only the salt, the key and the provider's domain are kept,
never the address. The owners then propose it in the guardians (`owners/changes`).

To recover, anyone with the account's id calls `POST /v1/recoveries { vault, owners, threshold }`
(public). It changes nothing by itself, and several requests can wait side by side. The answer gives
the subject each mailbox guardian sends, exactly (`euthyna approve 0x<digest>`; a reply approves
nothing); wallet guardians approve the proposal like owners do. The proof checks each email inside,
then the recovery waits `recoveryDelayDays`: the owners can cancel it with `owners/changes/cancel`.
`GET /v1/recoveries/:vault/:id` gives the progress. A mailbox is bound to its provider's key: if the
provider replaces it, the event `guardian.key_changed` says to add the guardian again.

## Owners and recovery

- `POST /v1/vaults/:vault/owners/changes` proposes new owners, threshold, guardians or delays. Once
  approved, the change waits `adminDelayHours`, then the service applies it.
- `POST …/owners/changes/cancel { what: "change" | "recovery" }` proposes to cancel the one that waits.
  The owners' change and the guardians' recovery wait side by side: guardians cannot stop the change
  that removes them, and their recovery goes with them.
- `POST /v1/vaults/:vault/recovery` is for guardians: it proposes new owners, applied after
  `recoveryDelayDays` unless the owners cancel.
- `POST …/box-keys` gives your own box key (from your own session), so you can read the vault's state
  from the chain. Nobody can give one for someone else.

## Webhooks

`POST /v1/vaults/:vault/webhooks { url, events }` returns the signing secret once.

Each delivery is a POST of `{ id, type, vaultId, createdAt, data }` with this header:

```
Euthyna-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>
```

Check it with `verifyWebhook` (`client/api/events.mjs`). Failed deliveries are retried after
1 minute, 5 minutes, 30 minutes, 2 hours and 12 hours. `GET /v1/events/types` lists the event
types. The activity feed (`GET …/events`) holds the same events.

## Swaps

`POST /v1/member/swaps/quote { chain, sell, buy, amount, slippagePercent? }` prices a swap on Uniswap
v3 (the best of its pools) and gives the transactions it takes, in order: `wrap` (ETH sold),
`approve` (once per token), `swap`, `unwrap` (ETH bought). They go out as one **batch**:

- `POST /v1/member/batches { intents, note?, dryRun? }`: 1 to 10 transactions of one chain, in order.
  All inside the role, each counting on the budget the previous ones leave, or `status: "refused"`
  and nothing is taken. The answer gives the `signingHash` of each.
- `POST /v1/member/batches/:id/signatures { signatures }`: one per request. One proof covers them all,
  NEAR signs them in parallel, they are broadcast in order. A batch too big for one proof is cut.
- `GET /v1/member/batches/:id`, and `GET /v1/member/requests/:id/receipt` (mined or not, what moved).

When ETH is bought, the guaranteed minimum is unwrapped; what the swap brought above it (at most
`slippagePercent`) stays as WETH (`asWeth`) and is unwrapped with the next one.

About 55 s for a whole swap on testnets (2026-12-23): 3 s to check and sign, 16 s of proof, 7 s to
publish on Starknet, about 26 s for the NEAR MPC network (it verifies the Starknet event, then signs).

The SDK does it all:

```js
const agent = new EuthynaClient({ baseUrl, memberKey }); // the key alone is enough: it signs in
const s = await agent.member.swap({ chain: 8453, sell: "USDC", buy: "ETH", amount: "100" });
// { status: "done", bought: "0.0331 ETH", transactionHash, steps }
// or: not_enough | outside_rules (nothing was sent; { askOwners: true } asks them) | failed
```

The role needs `{ "protocol": "uniswap", "chain": 8453, "params": { "tokensIn": ["USDC", "ETH"],
"tokensOut": ["USDC", "ETH"] } }`. `"ETH"` in a list adds the right to wrap or unwrap it. The role bounds the tokens, the amount (budget)
and the recipient, not the price: `slippagePercent` (default 0.5) is the caller's choice.

## What a proposal does, in words

`GET /v1/vaults/:vault/proposals/:id/explanation`: `{ type, headline, about, rows, warnings, function,
why }`. It is read from the transaction itself, not from what the asker says: `transfer`,
`token_transfer`, `approval`, `swap`, `wrap`, `unwrap`, `call`, `unknown_call`, `bank_payout`, and
`owners`, `member`, `role` for changes of the account. A function's name comes from a short list of
known ones or from the contract's verified code (Sourcify); `function.source: "claimed"` means only the
asker gave it, with a warning. `why`: for a member's request, what its role lacks and what it may do
alone.

## What moved

`GET /v1/vaults/:vault/transactions` (scope `read`): payments, swaps and calls, latest first, one line
each: `{ kind, title, status, by, chainName, sell, buy, steps: [{ label, status, transactionHash,
explorer }], reason, chargedUsd, createdAt, seconds }`. A swap is one line though it takes several
transactions, with what it really brought. `status`: `waiting_owners`, `in_progress`, `done`,
`refused`, `rejected`, `failed`, `reverted`. The account's log stays at `GET …/events`.

## Connect an agent with one code

1. An owner picks what the agent may do and gets a code (valid an hour, shown once) and the command
   the agent runs: `POST /v1/vaults/:vault/pairings`.
   - `payments`: pays the `recipients` given, in the `tokens` given, within `budgetUsd` per
     `periodDays`.
   - `trading`: swaps between the `tokens` given, within the budget: Uniswap on EVM chains, Jupiter
     on Solana, Orca's pools on Solana devnet.
   - `role`: an existing `role`.
   - `assistant` (`read`, `propose`) and `admin` (`read`, `propose`, `manage`): an API key. Owners
     only.
2. The agent runs `npx -y https://api.euthyna.io/v1/agent/euthyna-agent-<version>.tgz connect
   ABCD-EFGH` (or calls the MCP tool `euthyna_connect`). Its key is made on its machine and never
   leaves it (`~/.euthyna/agent.json`, mode 600). The claim (`POST /v1/pairings/claim`) sends the
   agent's name and public key.
3. Under a role, the claim is the proposal that gives the agent its role: the owners approve it with
   one signature. For an API key, an owner confirms the agent (`POST …/pairings/:id/accept`); the key
   is made when the agent picks it up (`POST /v1/pairings/:id/status`), and shown only then.
4. The agent adds the MCP server once: `claude mcp add euthyna -- npx -y <package> mcp` (Codex,
   Cursor and others alike). Its tools appear as its connections are approved.

`GET /v1/vaults/:vault/state` gives an owner the account's state: the console computes the account's
wallet address from it and from the NEAR contracts it pins (`verify.mjs isWalletOf`), before anyone
sends funds there.

`POST …/pairings/:id/cancel` refuses the agent: its proposal is cancelled and the role made for it
deleted. `GET /v1/agent` gives the current package and command. An agent that already has a key takes another
role with another code: the same key, a new role. Claims are limited to 20 codes per
address every 10 minutes.

## Agents over MCP

`node client/mcp/server.mjs` (stdio) has two profiles, by the key it is given (both work together):

| | User agent | Admin agent |
|---|---|---|
| Key | `EUTHYNA_MEMBER_KEY` (its role's key) | `EUTHYNA_ADMIN_KEY` (API key: `read`, `propose`, `manage`) |
| Does | swaps, payments, calls, within its role | roles, members, payees, owners, proposals |
| Beyond that | the owners approve | everything that gives a right or moves money is a proposal |

User tools:
- `euthyna_role`, `euthyna_balances`;
- `euthyna_swap`, `euthyna_swap_status`, `euthyna_stake` (Solana: Marinade);
- `euthyna_check`, `euthyna_send`, `euthyna_request`, `euthyna_requests`.

Admin tools:
- `euthyna_vault`, `euthyna_vault_balances`, `euthyna_transactions`, `euthyna_activity`;
- `euthyna_propose`, `euthyna_proposals`, `euthyna_proposal`, `euthyna_proposal_cancel`;
- `euthyna_protocols`, `euthyna_roles`, `euthyna_role_create`, `euthyna_role_update`,
  `euthyna_role_test`, `euthyna_role_delete`;
- `euthyna_members`, `euthyna_member_add`, `euthyna_member_pause`, `euthyna_member_remove`,
  `euthyna_member_requests`;
- `euthyna_payees`, `euthyna_payee_save`, `euthyna_payee_delete`, `euthyna_owners_change`.

What an API key cannot do alone: approve anything; use a payee it added, or change a payee's name or
address (an owner confirms: `POST …/payees/:id/confirm` or `/reject`); resume a paused member.

`euthyna_agent_invite` gives an admin agent a code for another agent (templates `payments`,
`trading`, `role`): the simplest way to add one. `euthyna_member_add` makes the new agent's key on the machine and writes its MCP configuration to
`~/.euthyna/agents/<member>.json` (mode 600): the key never enters the conversation.

## Not in this version

- Typed-data requests by members (CoW orders, Hyperliquid actions). Owners can sign typed data.
- Owners' proposals on Solana and Bitcoin. The SDK supports them; the API does not yet. (Members'
  requests on Solana are served: see "Roles on Solana".)
- Passkey owners' sessions.

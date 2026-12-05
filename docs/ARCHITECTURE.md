# Architecture

Euthyna keeps the **vault on NEAR** (owners, roles, recovery, MPC keys for every chain) and uses
**Starknet as a private execution layer**: rules that nobody can read, budgets nobody can see, money
that moves between chains without a public link.

```mermaid
flowchart LR
  subgraph Org["Organisation"]
    O[Owners<br/>passkey / wallets]
    A[AI agents]
  end
  subgraph NEAR["NEAR"]
    V[Euthyna vault<br/>owners, roles, recovery]
    R[starknet-gate-relay]
    M[MPC network<br/>Chain Signatures]
  end
  subgraph SN["Starknet"]
    G[RoleGate<br/>hidden EVM rules + budget notes]
    P[PrivateRoleAccount x N<br/>treasury, agents, exits]
    S[STRK20 privacy pool<br/>StarkWare]
    H[Herodotus Satellite<br/>proven Ethereum state]
  end
  X[Ethereum, Base, Arbitrum,<br/>Solana, Bitcoin...]
  I[NEAR Intents 1Click]

  O --> V
  V -- admin: policy hashes, agents --> G
  V -- owner key secp256k1 via MPC --> P
  A -- private request + proof --> G
  A -- private pool tx --> P
  P <--> S
  G -. reads .-> H
  G -- "Authorized(H)" event --> R
  R -- verify_foreign_transaction --> M
  M -- reads Starknet --> G
  R -- sign(H, agent path) --> M
  M -- signed tx --> X
  X <--> I <--> P
```

## 1. Hidden rules for EVM actions (`RoleGate`)

```mermaid
sequenceDiagram
  participant A as Agent
  participant PV as Prover (virtual block)
  participant G as RoleGate (Starknet)
  participant R as NEAR relay
  participant M as NEAR MPC
  participant E as Ethereum / Base / ...
  A->>PV: authorize(tx, hidden policy, budget note, state blocks, sig)
  PV->>G: __execute__ (virtual): checks rules, budget, Ethereum state
  G-->>PV: L2->L1 message [class, agent, path, policy hash, H, nullifier, new note]
  PV-->>A: proof + proof facts
  A->>G: publish(agent, H, nullifier, new note) + proof
  G->>G: proof facts contain the message, consume budget note
  G-->>R: event Authorized(agent, path, H)
  A->>R: relay(payload)
  R->>M: verify_foreign_transaction (nodes read Starknet)
  M-->>R: attested
  R->>M: sign(H, euthyna-sn-gate/agent/path)
  M-->>A: secp256k1 signature
  A->>E: broadcast signed EIP-1559 tx
```

On chain (public): agent id, path id, the hash `H`, a random nullifier, a random note commitment.
Never on chain: the policy, the transaction fields before broadcast, the budget state.

### Rolling budget across chains

The budget state `(window_start, spent)` is a private note: `commitment = H(gate, agent, epoch,
window_start, spent, salt)`, `nullifier = H(gate, agent, salt)`. Each request opens the current note
(must exist, must not be spent), adds the amount, rolls the window after `period`, and creates the
next note. One note can be spent once: two requests proven in parallel cannot both be published.
The admin can `reset_budget` (new epoch: old notes no longer open).

### Conditions on Ethereum state

`EthStateCondition { chain_id, account, slot, min, max, max_age }`: the gate reads the slot from the
Herodotus Satellite fact registry on Starknet (Sepolia `0x00421c…676e`, mainnet `0x01ba7d…bf2e`) and
the block timestamp, inside the proof. Which slot and which bounds stay hidden.

## 2. Private treasury and unlinkable identities (`PrivateRoleAccount` + STRK20)

```mermaid
flowchart LR
  F[Funds from chain A] -- public deposit --> T[Treasury account]
  T -- private notes --> A1[Agent A account]
  T -- private notes --> A2[Agent B account]
  A1 -- private, within hidden rules --> S1[Supplier]
  A2 -- private, within hidden rules --> S1
  T -- owner or exit role --> W1[Withdraw to 1Click deposit address]
  W1 --> B[Chain B wallet]
```

- Each account checks its hidden policy in `is_custom_signature_valid`, called by the pool inside the
  proven virtual execution: recipients, per-token cap per transaction, withdrawals, external
  contracts, expiry.
- `is_valid_signature` accepts only the owner (NEAR MPC key): the pool falls back to it when custom
  validation fails, so accepting the agent there would bypass the policy.
- Public leaks of STRK20: deposits and withdrawals (address, token, amount); a new channel publishes
  the recipient once; the withdrawer is encrypted for the auditor only.

## 3. Private cross-chain route

`client/route.mjs`: chain A → (1Click) → Starknet treasury → shield → private moves → exit identity
withdraws to a fresh 1Click deposit address → (1Click) → chain B. Today 1Click lists STRK (not USDC)
on Starknet, so the passage goes through STRK. Split and delay amounts against correlation.

## 4. Read-only disclosure

An accountant or auditor gets an account's viewing key: they decrypt incoming channels and notes
from public storage, but cannot spend (spending needs the account signature).

## Trust and limits

| Who | Sees |
|---|---|
| Public | hashes, nullifiers, deposits/withdrawals, the final EVM transaction |
| Prover operator | the request, the hidden policy, the budget state |
| STRK20 auditor | viewing keys (encrypted to it), hence balances |
| NEAR MPC nodes | the Starknet event and the hash they sign |

- Rules inside the STRK20 account are stateless (view): caps are per transaction there; the
  rolling budget lives in `RoleGate`.
- A self-hosted prover is the only way to keep requests from the prover operator.
- `PrivateRoleAccount` owner path signs the raw Starknet tx hash: the NEAR vault cannot check what it
  signs (an EIP-712 path, like StarkWare's `Eth712Account`, is the fix).

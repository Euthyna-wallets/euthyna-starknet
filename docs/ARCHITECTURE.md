# Architecture

The **Euthyna vault lives on Starknet**: owners, threshold, admin delay, roles, hidden policies,
private treasury. **NEAR keeps only a signer arm**: a contract with no owner and no key that asks the
NEAR MPC network to sign, on the vault's wallets on other chains, exactly what the vault requested.

```mermaid
flowchart LR
  subgraph Org["Organisation"]
    O[Owners<br/>Starknet wallets, MetaMask / Ledger]
    A[AI agents]
  end
  subgraph SN["Starknet: the vault"]
    V[EuthynaVault<br/>owners, threshold, admin delay]
    HB[VaultHub<br/>factory, gate registry,<br/>SignRequested]
    G[RoleGate<br/>hidden EVM rules + budget notes]
    P[PrivateRoleAccount x N<br/>owner = vault]
    S[STRK20 privacy pool<br/>StarkWare]
    H[Herodotus Satellite<br/>proven Ethereum state]
  end
  subgraph NEAR["NEAR: signer arm"]
    R[euthyna-signer<br/>no owner, no key]
    M[MPC network<br/>Chain Signatures]
  end
  X[Ethereum, Base, Arbitrum,<br/>Solana, Bitcoin...]
  I[NEAR Intents 1Click]

  O -- propose / approve --> V
  V -- SignForeign --> HB
  V -- Call: admin of gate --> G
  V -- ApproveHash --> P
  A -- private request + proof --> G
  A -- private pool tx --> P
  P <--> S
  G -. reads .-> H
  G -- publish: request_gate_signature --> HB
  HB -- "SignRequested(vault, path, curve, H)" --> R
  R -- verify_foreign_transaction --> M
  M -- reads Starknet --> HB
  R -- "sign(H, euthyna/vault/path)" --> M
  M -- signed tx --> X
  X <--> I <--> P
```

## 0. The vault (`EuthynaVault`, `VaultHub`, `euthyna-signer`)

- Owners and guardians, any mix: Starknet accounts (call `approve`, or SNIP-6 signature relayed),
  Ethereum keys (`personal_sign`), passkeys (WebAuthn, secp256r1: Face ID, Touch ID, Android,
  YubiKey). They sign `approval_digest = H(tag, chain, vault, id, action_hash)`; anyone relays.
- A proposal stores only `action_hash`: the action stays private until execution. Execution checks
  the threshold on the current owner set (a removed owner's approval no longer counts).
- Actions: `SignForeign(path, curve, chain, payload)` (wallet on another chain), `Call` (Starknet calls:
  tokens, gate administration), `ApproveHash(account, hash)` (owner override of a private account),
  `AddOwner`, `RemoveOwner`, `SetThreshold`, `SetAdminDelay` (the last four wait `admin_delay`).
- `VaultHub` emits `SignRequested { vault, path_id, curve, payload_hash }` only for a vault it
  created or a gate that vault registered (`register_gate` checks the gate's admin and hub).
  One request per (vault, path, curve, hash).
- Wallets: NEAR MPC keys derived from (`euthyna-signer`, `euthyna/<vault>/<path_id>`): secp256k1 for
  EVM / Bitcoin (hash signed as is), ed25519 for Solana (message checked against its keccak256).
- One wallet, one chain. The hub binds a path to the curve and the chain of its first request
  (`get_path_binding`) and refuses any other (`PATH_BINDING_MISMATCH`): the same key never signs on
  two chains, so one address never gives another (an EVM signature reveals the public key, and the
  Bitcoin address is a hash of it). A role signs with `chain_path(role path, chain)`, one wallet per
  EVM chain, while its budget stays shared across chains. Path ids are random-looking
  (`walletPathId(seed, chain, index)`, `rolePathId(seed, index)` in `client/vault.mjs`): they are
  public in hub events and NEAR `sign` calls, so a label would publish the wallet's purpose.
- Recovery: guardians open `propose_recovery(owners_hash(new owners, threshold))` and approve it
  (guardian threshold). It executes only `recovery_delay` after that threshold (e.g. 7 days); during
  the delay the owners can cancel it (`CancelRecovery`, immediate). Recovery replaces the owner
  set, never the vault address: every wallet on every chain stays the same.
- `euthyna-signer` has no admin method and no access key (deleted after deployment): nobody, Euthyna
  included, can make it sign anything the hub did not request. Changing the hub = a new signer arm
  (new addresses).

```mermaid
sequenceDiagram
  participant O1 as Owner 1 (Starknet wallet)
  participant O2 as Owner 2 (MetaMask)
  participant V as EuthynaVault
  participant HB as VaultHub
  participant R as euthyna-signer (NEAR)
  participant M as NEAR MPC
  participant E as Ethereum / Solana / ...
  O1->>V: propose(action_hash)
  O2-->>O1: personal_sign(approval_digest)
  O1->>V: approve_with_signature(id, owner2, sig)
  O1->>V: execute(id, SignForeign(path, curve, chain, payload))
  V->>HB: request_signature
  HB-->>R: event SignRequested(vault, path, curve, H)
  O1->>R: sign(payload, message?)
  R->>M: verify_foreign_transaction (nodes read Starknet)
  R->>M: sign(H or message, euthyna/vault/path)
  M-->>O1: signature
  O1->>E: broadcast
```

## 1. Hidden rules for EVM actions (`RoleGate`)

```mermaid
sequenceDiagram
  participant A as Agent
  participant PV as Prover (virtual block)
  participant G as RoleGate (Starknet)
  participant R as euthyna-signer (NEAR)
  participant M as NEAR MPC
  participant E as Ethereum / Base / ...
  A->>PV: authorize(tx, hidden policy, budget note, state blocks, sig)
  PV->>G: __execute__ (virtual): checks rules, budget, Ethereum state
  G-->>PV: L2->L1 message [class, agent, path, policy hash, H, nullifier, new note]
  PV-->>A: proof + proof facts
  A->>G: publish(agent, chain, H, nullifier, new note) + proof
  G->>G: proof facts contain the message, consume budget note
  G->>G: event Authorized(agent, path, H)
  G-->>R: hub event SignRequested(vault, path, secp256k1, H)
  A->>R: sign(payload)
  R->>M: verify_foreign_transaction (nodes read Starknet)
  M-->>R: attested
  R->>M: sign(H, euthyna/vault/path)
  M-->>A: secp256k1 signature
  A->>E: broadcast signed EIP-1559 tx
```

The agent's `path_id` is a vault wallet: the vault decides which wallet each agent may use.
On chain (public): agent id, path id, the hash `H`, a random nullifier, a random note commitment.
Never on chain: the policy, the transaction fields before broadcast, the budget state.

### Rolling budget across chains

The budget state `(window_start, spent)` is a private note: `commitment = H(gate, agent, epoch,
window_start, spent, salt)`, `nullifier = H(gate, agent, salt)`. Each request opens the current note
(must exist, must not be spent), adds the amount, rolls the window after `period`, and creates the
next note. One note can be spent once: two requests proven in parallel cannot both be published.
The admin (the vault, through `Call`) can `reset_budget` (new epoch: old notes no longer open).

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
- `is_valid_signature` accepts only the owner: the vault (signature `[2]`, hash approved by the
  multisig with `ApproveHash`) or an optional Ethereum owner key. The pool falls back to it when
  custom validation fails, so accepting the agent there would bypass the policy.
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
| Vault owners | everything the vault decides; proposals are hashes until executed |

- Rules inside the STRK20 account are stateless (view): caps are per transaction there; the
  rolling budget lives in `RoleGate`.
- A self-hosted prover is the only way to keep requests from the prover operator.
- `ApproveHash` approves a raw Starknet transaction hash: owners must recompute it from the
  transaction they review (client) before approving.
- Passkeys: the vault checks the challenge, the "user present" flag and the P-256 signature, not
  the origin / RP id (the passkey itself is bound to the Euthyna domain by the browser).
- Next: Bitcoin message owners, email recovery (ZK Email).

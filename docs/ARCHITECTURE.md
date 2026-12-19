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
    G[SharedGate<br/>role tree, hidden EVM rules,<br/>budget notes]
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
  G -- publish_batch: request_shared_signature --> HB
  HB -- "SignRequested(path, curve, H)" --> R
  R -- verify_foreign_transaction --> M
  M -- reads Starknet --> HB
  R -- "sign(H, euthyna/path)" --> M
  M -- signed tx --> X
  X <--> I <--> P
```

## 0. The vault (`EuthynaVault`, `VaultHub`, `euthyna-signer`)

- Owners and guardians, any mix: Starknet accounts (call `approve`, or SNIP-6 signature relayed),
  Ethereum keys (`personal_sign`), passkeys (WebAuthn, secp256r1: Face ID, Touch ID, Android,
  YubiKey). They sign `approval_digest = H(tag, chain, vault, id, action_hash)`; anyone relays.
- A proposal stores only `action_hash`: the action stays private until execution. Execution checks
  the threshold on the current owner set (a removed owner's approval no longer counts).
- Actions: `SignForeign(wallet secret, curve, chain, payload)` (wallet on another chain), `Call` (Starknet calls:
  tokens, gate administration), `ApproveHash(account, hash)` (owner override of a private account),
  `AddOwner`, `RemoveOwner`, `SetThreshold`, `SetAdminDelay` (the last four wait `admin_delay`).
- Wallets: `path = wallet_path(vault, wallet secret, curve, chain)` (Poseidon), and the NEAR MPC key
  is derived from (`euthyna-signer`, `euthyna/<path>`): secp256k1 for EVM / Bitcoin (hash signed as
  is), ed25519 for Solana (message checked against its keccak256). The path names no vault, and one
  wallet serves one curve and one chain: the same key never signs on two chains (an EVM signature
  reveals the public key, the Bitcoin address is a hash of it). Wallet secrets are random,
  per chain (`walletSecret(seed, chain, index)` in `client/vault.mjs`), never labels.
- `VaultHub` emits `SignRequested { path, curve, payload_hash }`, one per (path, curve, hash):
  - for a vault's `SignForeign`, the hub computes the path from the calling vault and the secret;
  - for a legacy per-vault `RoleGate` registered by the vault, the same with the gate's vault;
  - for the shared gate, the path comes from a proof that opened a leaf the vault inserted.
- An owners' `SignForeign` still names its vault (the vault contract executes it, with the wallet
  secret in its calldata): only role payments are unlinkable for now. The plan's phase 4 moves the
  multisig itself into the proof.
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
  O1->>V: execute(id, SignForeign(secret, curve, chain, payload))
  V->>HB: request_signature
  HB-->>R: event SignRequested(path, curve, H)
  O1->>R: sign(payload, message?)
  R->>M: verify_foreign_transaction (nodes read Starknet)
  R->>M: sign(H or message, euthyna/path)
  M-->>O1: signature
  O1->>E: broadcast
```

## 0b. Shielded vaults: the multisig as a commitment (`ShieldedVaults`)

The public `EuthynaVault` shows its owners, threshold, guardians and every approval. A shielded
vault shows none of them: its state (owners, threshold, guardians, delays, a pending change, a
nonce) is kept by its owners, and only `state_commitment(state)` is on chain.

```mermaid
sequenceDiagram
  participant O as Owners (any 2 of 3)
  participant B as Bundler + prover (Euthyna)
  participant S as ShieldedVaults (Starknet)
  participant HB as VaultHub / SharedGate
  O->>O: sign approval_digest(state commitment, action)
  O->>B: state, action, approvals, encrypted next state
  B->>S: __execute__ (virtual): state known and unspent, threshold, action
  S-->>B: L2->L1 message [nullifier, new commitment, effect] per action
  B->>S: publish_batch(entries, blobs) + proof
  S->>HB: effect: SignRequested(wallet path, curve, H) / role leaf inserted or replaced
```

- **Id**: `vault_id = H(ID_TAG, id seed)`, a hash, so it cannot be chosen to equal another vault's
  address or id. It names the vault's wallets (`wallet_path(vault_id, secret, curve, chain)`) and
  its role leaves (`role_leaf(vault_id, inner)`), always inside hashes.
- **Approvals**: owners sign `approval_digest(chain, contract, state commitment, action hash)`
  (Starknet accounts, Ethereum keys, passkeys, as in `EuthynaVault`). The signatures are only in
  the proof's witness. An approval is valid for one state and one action.
- **Actions**: `SignForeign` (a wallet of the vault), `RegisterRole` / `SetRole` (role leaves in the
  shared gate; a leaf's owner tag `H(vault_id, salt)` is required to change it), `ProposeConfig`
  (owners; applied after `admin_delay`), `ProposeRecovery` (guardians; new owners and threshold
  after `recovery_delay`), `CancelPending` (owners), `ApplyPending` (anyone holding the state,
  after the delay).
- **Public per action**: a nullifier `H(id seed, nonce)`, a new commitment, the effect (wallet path
  and hash, or a role leaf, a budget note and an owner tag) and an encrypted blob for the owners.
  The attacker test `test_two_owners_sign_and_nothing_public_names_the_vault` checks the proven
  message, the calldata and the events for owners, seed, id, wallet secret, state and config.
- **Ordering**: an action spends the state it opens; a batch can chain actions of one vault.
- **Kept by the owners, and on chain sealed for them**: each publication carries the next state in
  a blob (`client/state_box.mjs`): 16 X25519 slots (owners, guardians, the rest wraps to throwaway
  keys, shuffled) and a fixed-size AES-GCM body holding the state and the owners' private data
  (labels, wallet secrets, policies in clear). Any owner or guardian recovers the vault from the
  chain alone (`syncVault` keeps the latest unspent state whose commitment matches).
- **Public per action, still**: the effect's kind (a signature, a role change, or none for config
  changes and recovery).
- **Seen by the prover**: everything, while proving (Euthyna runs it today).

## 1. Hidden roles, unlinkable payments (`SharedGate`)

```mermaid
sequenceDiagram
  participant A as Role (agent, employee)
  participant B as Bundler + prover (Euthyna)
  participant G as SharedGate (Starknet)
  participant HB as VaultHub
  participant R as euthyna-signer (NEAR)
  participant E as Ethereum / Base / ...
  A->>B: request: tx, hidden policy, leaf opening, budget note, signature
  B->>G: __execute__ (virtual, many requests): leaf in a recent root, signature, rules, budget
  G-->>B: L2->L1 message [root, wallet path, chain, H, nullifier, new note] per request
  B->>G: publish_batch(entries) + proof
  G->>HB: request_shared_signature(path, chain, H)
  HB-->>R: event SignRequested(path, secp256k1, H)
  R->>R: MPC verifies the event, signs H on euthyna/path
  A->>E: broadcast signed EIP-1559 tx
```

- **Roles are leaves of a Merkle tree** (depth 20): `leaf = H(vault, H(role key, policy commitment,
  wallet secret, role secret, epoch))`. The gate computes the leaf from the calling vault
  (`register_role(inner, first budget note)`, `update_role`, `revoke_role`), so a leaf always
  names the vault that inserted it, and a vault can never reach another vault's wallets.
- **A request opens its leaf inside the proof**: the public sees a recent root, never the leaf, its
  index, its vault, its key or its policy. The wallet path is computed in the proof from the leaf's
  vault and wallet secret, for the transaction's chain: **one address on every EVM chain**
  (`role_tree::wallet_chain`: an EVM chain id counts as `'evm'`), its own wallet on Bitcoin and
  Solana, one budget across chains. An EVM signature carries its chain id: no cross-chain replay.
  Trade-off (accepted): a vault's EVM wallets are one address, so they are linkable to each other;
  never to the vault, its owners or its other wallets.
- **Public per payment**: root, wallet path, chain, hash `H`, a random nullifier, a random note.
  The attacker test `test_nothing_published_names_a_vault_or_a_role` checks the message, the
  calldata and every event of a publication.
- **Public per vault**: that it inserted, replaced or revoked leaf `i` (it is the caller). Requests
  never say which leaf they open.
- **Revocation latency**: a proof may use any root that stopped being current less than
  `proof_validity_blocks` ago, so an update or revocation takes effect within that many blocks.
- **The prover sees everything** (rules, transaction, secrets) while proving: Euthyna runs it today.

`RoleGate` (one gate per vault, public agent records) remains as the earlier, non-private variant.

### Every chain a role signs for

A request carries a payload (`payloads.cairo`): an EVM transaction, EIP-712 typed data, a personal
message, a Solana message or a Bitcoin transaction. Each gives the signatures it needs (curve,
chain, hash) from the role's wallet on that curve and chain, and the digest the role's key signs.
Typed data, messages, Solana and Bitcoin always open permissions (`AnyPermission`); only EVM
transactions can also pass the simple rules. Entries publish the curve and the chain (as NEAR's
`sign` calls do anyway).

- EIP-712: the payload is the domain separator and `encodeData`; the proof computes the digest and
  checks the type hash and the conditions on the fields.
- Solana: the proof parses the message; every instruction needs a permission of its program.
- Bitcoin: every input spends the role's P2WPKH output; the proof computes each BIP143 hash (one
  entry per input) and checks the outputs (allowed scripts, change, caps, fee).

### Batches that hide timing and volume (phase 3)

A batch can be padded to a fixed size with dummy entries (`DummyRequest { seed, root, chain }`,
placed by a `layout` the proof does not publish). A dummy publishes `dummy_entry(seed)`: a recent
root, a path no wallet can have (`H(DUMMY_PATH_TAG, seed)`, not a `wallet_path`), a 256-bit hash,
a nullifier and a note, the same shape as a payment. The relayer has NEAR sign them too and never
broadcasts them. Roles without a budget also publish a nullifier and a note. The bundler closes
batches on a fixed clock (idle periods publish dummies only) and the relayer waits a random delay
before broadcasting. `client/privacy.mjs` adds the destination-chain rules (uniform transaction
parameters, split amounts, solver funding, one wallet per counterparty) and `client/attack.mjs` the
attacks they defeat.

### Zodiac-style permissions

Besides allowed targets and ERC-20 transfer rules, a role's policy can hold permissions
(`conditions` module, Zodiac Roles' shape): `{ chain, target, selector | any function, max native
value, conditions }`, where conditions are a flattened tree over the call's static parameters:
`AND`, `OR`, `NOR`, `EQ`, `GT`, `LT`, `EQ_SELF` (the role's own wallet), `BITMASK`, `VALUE_LTE`,
`ALLOWANCE` / `ALLOWANCE_PRICED` (charge the parameter to the rolling budget; only the taken branch
is charged), and on dynamic parameters `EQ_BYTES`, `LEN_LTE`, `ARRAY_SOME`, `ARRAY_EVERY`.

The permissions are the leaves of a Merkle tree; the policy keeps its root and depth. A request
that uses one sends only that permission and its path: the proof (and the prover) sees one
permission, never the role's whole rule set.

### Rolling budget across chains

The budget state `(window_start, spent)` is a private note: `commitment = H(gate, role secret, epoch,
window_start, spent, salt)`, `nullifier = H(gate, role secret, salt)`. Each request opens the
current note (must exist, must not be spent), adds the amount, rolls the window after `period`, and
creates the next note. One note can be spent once: two requests proven in parallel cannot both be
published. The vault starts a new epoch with `update_role` (new leaf, new first note): old notes no
longer open.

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

## 5. Recovery by email, disclosure, L1 finality (phase 7)

- **Email guardians**: `Owner { kind: 3, id }`, `id = H(address, provider DKIM key, salt)`. The
  guardian approves by sending an email whose subject holds the approval digest; the proof checks
  the DKIM signature (RSA-2048, `s^65537 mod n` verified step by step from a witness), that the
  signed `from:` line is the address and the `subject:` line holds the digest. Inside a shielded
  vault's proof nothing of it is published. The provider's key is pinned in the id: a key rotation
  needs the guardian set again (owners' proposal).
- **Property proofs**: `prove_properties(state, challenge, properties)` (virtual) and
  `attest_properties` (real, with the proof) record `H(tag, time, properties)` where
  `tag = H(vault id, challenge)`; an auditor who was given the vault id checks `attested_at`.
- **Viewing keys and receipts**: `client/disclosure.mjs`.
- **L1 finality**: roles' `final_above`; `SignRequestedFinal`; NEAR arm at `AcceptedOnL1`.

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

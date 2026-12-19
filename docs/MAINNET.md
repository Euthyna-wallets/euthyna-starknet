# Mainnet: what is in place, what remains

Nothing is deployed on mainnet. This file lists what mainnet needs beyond the phases' code, so the
decision can be taken item by item.

## In place (code and tests)

- **L1 finality above an amount.** A role's policy sets `final_above` (budget units). A request
  charging at least that much publishes an entry with `final_l1`; the hub emits
  `SignRequestedFinal` instead of `SignRequested`; the NEAR arm signs it only when the MPC network
  verifies it at `AcceptedOnL1` (`near/euthyna-signer`, `final_requests_need_l1_finality`); the
  relayer waits for L1 acceptance before asking (`Relayer.awaitingL1`). Cost: hours of delay for
  those payments; leak: an observer sees which entries wait for L1.
- **Email guardians** (ZK Email style) checked inside the proof (`cairo/src/email.cairo`).
- **Disclosure**: property proofs attested on chain, viewing keys by scope, receipts
  (`client/disclosure.mjs`).

## To decide and build

### Escape path if Starknet halts

Today, a halted Starknet means no new signature: funds on other chains stay where they are, safe
but frozen. The arm has no admin by design, so an escape must be in its code from deployment:

1. Each vault commits on Starknet (in its sealed state for shielded vaults) an **escape key hash**
   per wallet: `H(escape public key, wallet path)`, the escape key held by the owners offline.
2. The arm (v7) accepts, besides `SignRequested`, a signature by the escape key **only if no
   Starknet block was verified by the MPC network for 30 days** (the arm records the block number
   and time of every verification; liveness is "a verified block newer than 30 days").
3. The escape key's hash is revealed only when used.

Trade-off: an extra key per vault to keep offline; a 30-day freeze before it works. Needs a NEAR
arm v7 and an audit of that path.

### Migration of the signer arm

The arm is immutable; a new hub or arm means new derived addresses. Migration = each vault signs,
with the old arm, transfers from its old wallets to its new ones (through solvers, phase 3, so
the old and new wallets stay unlinked). The relayer can batch it; owners approve once per wallet.

### NEAR vault (OmniRoles v23/v24) users

Same pattern: a vault on the NEAR side moves funds to the wallets of its new Starknet vault, chain
by chain, through solvers. The console offers it as a one-time "Move to the private vault" flow.

### External audit (scope)

- Cairo: `shielded_vaults`, `shared_gate`, `payloads`, `conditions`, `email`, `role_tree`,
  `vault_hub`, `virtual_os` (proof facts checks), `vault` (signers).
- NEAR: `euthyna-signer` (parsing, finality, replay, derivation).
- Client: `state_box` (sealing), `prover/gateway` (sealing), `role_payloads` (Bitcoin assembly),
  `email_guardian` (canonicalization).
- Cryptographic review: the virtual OS proof facts on mainnet (phase 0), zero knowledge of the
  proofs (phase 0), RSA witness checks.

### Phase 0 checks still open

- A proven `publish` accepted on mainnet (0.14.4): needs a deployment there.
- Zero knowledge of the transaction proofs (StarkWare's statement on the privacy prover).
- Proving time on larger machines.
- NEAR Intents: deposit / withdrawal linkability from `intents.near` data (1Click quotes return
  `"confidentiality": "public"`, so a confidential mode exists to look at).

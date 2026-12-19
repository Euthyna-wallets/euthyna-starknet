# Plan: a private multisig with on-chain roles, for N wallets on every chain

## Goal

An organisation sets up its multisig once (owners, threshold, guardians) and gets **N wallets on any
chain** (EVM chains, Bitcoin, Solana...), signed by NEAR MPC only when the multisig or a role allows
it. Owners write **roles à la Zodiac Roles**: who (agents, employees) may do what (chain, contract,
function, parameters), up to how much (budgets that refill), with co-signature and delays. Roles are
enforced **on chain, on Starknet**, and stay **hidden**: the public sees proofs and hashes, not the
rules, the owners, or which wallets belong together.

Interface: the console at app.euthyna.io (`Euthyna-wallets/Euthyna`, `apps/console`), rebuilt on this
vault. Its objects stay the same: Accounts (the multisig setup and its wallets), Roles, Members,
Requests, Recovery.

## Decisions (December 2026)

| | Decision | Consequence |
|---|---|---|
| D1 | Starknet is the base of the multisig; NEAR only signs (Chain Signatures) | The NEAR vault (OmniRoles v23) becomes the previous version: its features are ported here (phase 5), its users migrated (phase 7) |
| D2 | No StarkWare privacy pool for now | No private treasury: each wallet's balance is public, but wallets cannot be linked to each other or to the organisation. `PrivateRoleAccount` / `strk20-integration` are parked. Hidden roles and budgets do not depend on the pool |
| D3 | The prover runs at Euthyna | Rules, transactions and the vault secret are hidden from the public, **not from Euthyna**. The prover keeps nothing (phase 6). It has no authority: an organisation can prove for itself later, with the same contracts |
| D4 | Public: "this address is signed by Euthyna" | Accepted. NEAR `sign` calls show the path, and the address follows from it. What must not be public: which addresses belong together, and to which organisation |

## Privacy target

| Who | Sees |
|---|---|
| Public | that an address is an Euthyna one; proofs, hashes, nullifiers; the final transactions on each chain |
| Public, must NOT see | the organisation behind an address, its other addresses, its owners, threshold, guardians, roles, budgets, who approved what |
| Euthyna (prover, relayer) | everything, transiently (D3) |
| NEAR MPC nodes | the path and the hash they sign |

## Where we start (5 December 2026)

What leaks today, from the code:

- `SignRequested { vault, path_id, domain, payload_hash }` and the NEAR path `euthyna/<vault>/<path_id>`:
  an address leads to its vault, and the vault to all its addresses.
- `path_id`s are readable labels (`evm/ops`, `sol/testnet`): public in every NEAR `sign` call.
- One `path_id` can serve both curves (`vaultWallets` returns an EVM and a Solana address for it) and
  every EVM chain (a role's policy lists several `chain_ids`): one path links several chains.
- `SharedGate.get_role` and `BatchEntry` publish role, vault and path for every payment.
- `EuthynaVault`: owners, threshold, guardians and approvals are public; an action is public at
  execution.
- NEAR vault (Euthyna repo): Bitcoin is signed with the EVM wallet's key (`bitcoin.rs`), and
  `wallet_path` ignores the chain: one EVM transaction gives the Bitcoin address.

## Phases

Sizes are orders of magnitude (S: days, M: one to two weeks, L: several weeks).

### 0. Checks (S)

- [ ] One proven `publish` on Starknet mainnet (0.14.4, same as Sepolia): the virtual OS program is
      accepted there.
- [ ] The proofs hide their inputs (zero knowledge), not only prove them.
- [x] Proving time: 14 to 22 s per batch on a 16-thread i7 (221 s on 2 vCPU before).
- [ ] NEAR Intents: can a deposit and a withdrawal be linked from `intents.near`'s public data?
      Found (live, 2026-12-18): 1Click quotes are `"confidentiality": "public"` by default;
      `"basic"` / `"advanced"` confidential intents exist and need a 1Click account (401
      without). `fundingQuote` uses `advanced` when given a token. Needs a 1Click account to test.

### 1. No link between chains (S)

- [x] A request names its chain (`SignForeign(secret, curve, chain, payload)`, `publish(agent,
      chain, ...)`, batch entries carry the chain); the wallet depends on curve and chain (phase 1
      bound paths in storage; phase 2 puts curve and chain inside the path hash).
- [x] A role has one address on every EVM chain (its own wallet on Bitcoin / Solana); its budget
      stays shared across chains.
- [x] Client: random wallet secrets per chain (`walletSecret(seed, chain, index)`), never labels;
      `vaultWallet` returns one wallet on one curve; a request without chain is refused.
- [ ] NEAR vault (Euthyna repo): new vaults get a Bitcoin key of their own.
- [x] Redeploy on Sepolia (hub, shared gate, shielded vaults, signer arm v6) and rerun the live
      scripts (README, 2026-12-18).

Done when: no key and no path serves two chains, so no computation gives an address on another
chain from one address. The public link through the vault (in events and NEAR paths) is removed
in phase 2.

### 2. Addresses that cannot be traced to the organisation (M)

- [x] Roles are leaves of a Merkle tree (depth 20): `leaf = H(vault, H(role key, policy commitment,
      wallet secret, role secret, epoch))`, the vault set by the gate from the caller; update and
      revoke in place; proofs accepted on roots retired less than `proof_validity_blocks` ago.
- [x] `wallet_path(vault, wallet secret, curve, chain)`, computed inside the proof for roles.
- [x] `SignRequested(path, curve, hash)` without vault; batch entries `(root, path, chain, hash,
      nullifier, new note)`: no vault, no role.
- [x] NEAR signer arm: derivation `euthyna/<path>`, replay key `(path, curve, hash)`.
- [x] Attack test (`test_nothing_published_names_a_vault_or_a_role`): the proven message, the
      publication's calldata and every event of a publication hold no vault, role key, leaf,
      policy commitment or secret. And a vault that copies another vault's wallet secret gets its
      own wallet (`test_a_vault_cannot_reach_another_vaults_wallet`).
- [x] The same attack against live data (`client/scripts/attack_live.mjs`): nothing private in any
      publication.

Known limits: owners' own signatures (`SignForeign`) of a public `EuthynaVault` stay linked to it
(a shielded vault fixes that, phase 4);
revocation takes effect within `proof_validity_blocks` (450 on Sepolia, about 13 minutes).

### 3. Usage and relayer, without the pool (M)

- [x] Wallets funded by solvers (NEAR Intents 1Click: `privacy.mjs` `fundingQuote`, `fundingPlan`
      splits and spreads the funding), never by another wallet of the organisation.
- [x] One wallet per counterparty; no transfer between the organisation's own wallets
      (`WalletBook`).
- [x] Batches published on a fixed clock (`Bundler` `intervalMs`, idle batches of dummies only),
      padded to a fixed size with dummy entries at random places (`dummy_entry` in the gate: same
      shape as a payment, signed on NEAR like one, never broadcast); random delay before broadcast
      (`Relayer` `broadcastDelayMs`).
- [x] Roles without a budget publish a nullifier and a note too: an entry does not tell whether its
      role has a budget.
- [x] Split amounts (`splitAmount`: round parts); the same transaction parameters for every
      organisation (`uniformEvmTx`, enforced by the relayer with `requireUniform`).
- [ ] Gas always paid by the relayer on the destination chain (`EuthynaExecutor` on EVM): needs a
      contract per EVM chain; today each wallet holds its own gas, funded by solvers.

Done when the attack script also fails on funding, timing and amounts: `client/attack.mjs`, run on
simulated activity by `test/attack.test.mjs` (timing, funding graph, amounts, parameters: each
links the wallets without the rules and finds nothing with them). Against live data: after the
Sepolia redeployment.

### 4. Hidden multisig (L)

- [x] `ShieldedVaults`: the vault is a commitment in a shared contract; its id is a hash.
- [x] Owners' signatures (Starknet, Ethereum, passkey) and the threshold are checked inside the
      proof; approvals bind the state and the action.
- [x] Admin delay: a pending change the owners can cancel; recovery by guardians after its delay.
- [x] Guardians inside the commitment.
- [x] Role leaves inserted and replaced by a shielded vault without naming it (owner tags).
- [x] Each publication carries a blob for the owners (bound by the proof).
- [x] The state sealed into that blob for owners and guardians (`client/state_box.mjs`: X25519
      wraps in 16 fixed slots, AES-GCM body of fixed size, so the blob hides how many keys open it),
      and synced from the chain alone (`syncVault`: checked against the commitment, latest unspent).
      Owners' box keys come from a signature (Ethereum) or a passkey PRF: nothing new to keep.
- [ ] The console uses it (onboarding, journal).
- [x] Live run on Sepolia (`client/scripts/shielded_live.mjs`): two owners, sealed state synced
      from the chain, Base Sepolia transfers mined.

Done when nobody can tell from public data how many owners a vault has, who they are, or who approved
what: checked by `test_two_owners_sign_and_nothing_public_names_the_vault`. Owners' signatures of a
public `EuthynaVault` stay public; organisations that want privacy use a shielded vault.

### 5. Zodiac-level roles, and parity with the NEAR vault (L)

- [x] Zodiac-style permissions in Cairo (`conditions`): target, function, conditions on static
      parameters (`AND`, `OR`, `NOR`, `EQ`, `GT`, `LT`, `EQ_SELF`, `VALUE_LTE`, `ALLOWANCE` charged
      to the rolling budget); permissions as a Merkle tree, so a request opens only the one it uses.
- [x] More of the OmniRoles condition tree: dynamic parameters (`EQ_BYTES` on `bytes` / `string`,
      `LEN_LTE`, `ARRAY_SOME` / `ARRAY_EVERY` over static-element arrays; static tuples are
      consecutive words), `BITMASK`, `ALLOWANCE_PRICED` (non-stable tokens at a price the owners
      set).
- [x] Typed signatures: EIP-712 (`TypedPermission`: one domain, one primary type, conditions on
      the `encodeData` words; checked against viem's `hashTypedData`) and personal_sign (one
      message, or any).
- [x] Hidden roles for Solana: the message is parsed in the proof (legacy and v0 without lookup
      tables), one permission per instruction (program, data prefix, conditions on little-endian
      data fields and on accounts), ed25519 signature of the wallet on that cluster.
- [x] Hidden roles for Bitcoin: segwit transactions from the role's P2WPKH wallet, BIP143 hashes
      computed in the proof (one signature per input, so the fee is exact), allowed output scripts,
      change back to the wallet, caps on amount and fee, budget at a fixed price. The relayer
      assembles and broadcasts the signed transaction (`role_payloads.mjs`).
- [ ] `WithinRatio` (needs prices proven on Starknet), nested dynamic types (arrays of tuples,
      `Matches` on dynamic tuples), BIP-322, Taproot (needs Schnorr signatures from NEAR MPC).
- [ ] Parity with v23: NEAR calls and tokens, the euro IBAN (`bank-signer` answers
      Starknet-attested orders), sponsored gas, agent quotas; a live Hyperliquid run.
- [x] Trading sessions: one proof opens a bounded session: Hyperliquid `approveAgent` for one
      session key (`hyperliquidApproveAgent`: typed payload + permission, digest = viem's), or an
      EIP-7702 authorization of the role's wallet to one session-key account on one chain
      (`Delegation` payload and permission; chain 0 refused).

Done when every role the v23 console can write has a hidden equivalent.

### 6. Hardened prover at Euthyna (S)

- [x] No logs, no retention: the gateway (`client/prover/gateway.mjs`) logs metadata only, zeroes
      plaintext buffers, keeps no request after its answer; secrets travel inside each request,
      never stored (the bundler holds requests in memory until published).
- [x] Inputs encrypted in transit: requests and answers sealed to the gateway's X25519 key
      (`sealRequest`, `gatewayProver`), whatever terminates TLS.
- [x] Only virtual transactions of the shared gate and the shielded vaults are proved; one proof at
      a time, size cap, timeout.
- [x] Self-hosting the prover and the node (Pathfinder): `docs/SELF_HOSTING.md`.
- [ ] A prover in a TEE (attested enclave) so Euthyna itself cannot read requests: depends on
      StarkWare's prover running in one.

### 7. Recovery, disclosure, mainnet (L)

- [x] ZK Email guardians inside the proof (proved live on Sepolia: `email_recovery_live.mjs`) (`email.cairo`: DKIM RSA-2048 / SHA-256 over the signed
      header block, `from:` must be the guardian's address, subject must hold the approval digest;
      the guardian's id hides address, provider key and salt). `client/email_guardian.mjs` builds
      the witness from a raw email (relaxed canonicalization, checked against mailauth) and fetches
      a provider's key over DNS-over-HTTPS.
- [x] Viewing keys per scope (all future states: a recipient of the sealed state; one period:
      `discloseStates`; one wallet: `walletDisclosure`); property proofs attested on chain
      (threshold, owners, delays, guardians, membership, nothing pending; `prove_properties` /
      `attest_properties`); payment receipts (`paymentReceipt`).
- [x] Property proofs about a role (budget cap, expiry, max value, L1 finality, single chain) in
      the shared gate, for an auditor who knows the vault and the role's key
      (`prove_role_properties` / `attest_role_properties`).
- [x] Mainnet: L1 finality above an amount (`final_above`, `SignRequestedFinal`, NEAR arm at
      `AcceptedOnL1`, relayer waits); live on Sepolia: signed 33 min after publication.
- [ ] Mainnet: an escape path if Starknet halts, the signer arm's migration, NEAR vault users
      migrated, external audit: designs and scope in `docs/MAINNET.md`.

## Console track (alongside phases 2 to 5)

- [x] Hidden by default: hubs deploy without a public vault class; the console's first section is
      the private vault (vault, roles from the protocol catalog, proposals), on
      `relayer/shielded_service.mjs` (Euthyna PR `private-vault-console`).
- [x] Protocol catalog and role editor engine (`docs/PROTOCOLS.md`).

- [x] Browser SDK for the console: `client/browser.mjs` (roles and requests, shielded vaults,
      sealed state and sync, payloads of every chain, disclosure, privacy rules); no Node built-in,
      no Buffer (`test/browser.test.mjs` bundles it with esbuild and runs it with Buffer forbidden).
- [ ] The screens below: they need the design handoff for the private vault (onboarding with a
      shielded vault, roles editor for every payload kind, recovery by email) and a Sepolia
      deployment to talk to.

The console (`apps/console` in the Euthyna repo, look from `design-handoff/`) keeps its objects and
routes; its data comes from this vault instead of the NEAR one. Each screen ships with the phase
that makes it possible.

| Screen | What it does here | With |
|---|---|---|
| Onboarding | Create the multisig: owners (Starknet wallet, MetaMask / Ledger, passkey), threshold, admin delay, guardians. Generates the wallet seed, kept by the owners | phase 1 (today's vault), then 4 |
| Accounts | The N wallets: "New wallet" on a chain (one random path, bound to that chain), balances, labels kept client side | phase 1 |
| Roles | Zodiac-style editor: chains, contracts, functions, parameters, budgets that refill, co-signature, delays; compiles to a hidden policy, only its commitment goes on chain; edits are owners' proposals | phases 2, 5 |
| Members | Agents and employees: key, role, the role's wallets per chain | phase 2 |
| Requests | Proposals and approvals: the owner sees the decoded transaction and approves its hash (no blind signing) | phase 1, then 4 |
| Recovery | Guardians, mailbox guardians (ZK Email), delay, owners' cancel | phases 4, 7 |
| Journal | Activity read with the owners' keys (state published encrypted) | phase 4 |

Owners' private data (seed, labels, policies in clear, budget notes) is stored encrypted to the
owners, never in clear by the API (phase 4 puts it on chain). The prover still sees a request's
data while proving it (D3).

## Order

```
0 → 1 → 2 → 3 → 4
         2 → 5
              6, 7 alongside
```

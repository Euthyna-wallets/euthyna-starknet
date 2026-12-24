# euthyna-starknet

> **Using Euthyna:** [docs/QUICKSTART.md](docs/QUICKSTART.md) (agents, owners, people), [docs/API.md](docs/API.md) (every endpoint), [docs/EXIT.md](docs/EXIT.md) (leaving without Euthyna's service).

The Euthyna vault on Starknet: owners and guardians (Starknet wallets, Ethereum keys, passkeys),
threshold, admin delay, guardian recovery,
hidden agent rules, hidden rolling budgets across chains, unlinkable identities, private cross-chain
routes and read-only disclosure. The vault's wallets on other chains (EVM, Bitcoin, Solana) are NEAR
MPC keys; a NEAR signer arm with no owner and no key signs only what the vault requested on
Starknet.

Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Plan: [docs/PLAN.md](docs/PLAN.md).

Since the live runs below: a wallet is `wallet_path(vault, secret, curve, chain)`, so the NEAR
signer derives from `euthyna/<path>` and no event names a vault; one wallet serves one chain;
roles are leaves of a Merkle tree opened inside the proof, so a role payment names no vault and no
role; and a shielded vault is only a commitment: owners, threshold, guardians and approvals are
checked inside the proof (`client/scripts/shielded_live.mjs`, not run yet). Those runs used the previous contracts: running the live scripts again needs a new hub (and
a new signer arm, hence new addresses).

| Path | What |
|---|---|
| `cairo/` | Scarb package (Cairo 2.22) `euthyna_starknet`: `EuthynaVault`, `ShieldedVaults` (the multisig as a commitment), `VaultHub`, `SharedGate` (role tree), `RoleGate`, `PrivateRoleAccount`, EIP-1559 encoding, Herodotus Satellite interface, test-network `AuthorizedEmitter` |
| `strk20-integration/` | Tests of `PrivateRoleAccount` inside StarkWare's privacy pool test crate (`run.sh` fetches `starkware-libs/starknet-privacy` at a pinned commit) |
| `near/euthyna-signer/` | NEAR signer arm: MPC-verified `SignRequested` event of the hub → MPC signature on the vault wallet (secp256k1 / ed25519) |
| `client/relayer/` | Relayer service: pays all gas (Starknet, NEAR, destination chains), submits owners' signed proposals / approvals, executes, relays `SignRequested` to the NEAR arm, assembles and broadcasts. HTTP API + hub watcher |
| `client/` | JS: vault actions and approvals (`vault.mjs`), gate encoders, budget notes, MPC payloads, vault wallets, `sign.mjs`, 1Click routes, Satellite reads, live scripts |
| `scripts/vectors/` | Ethereum reference vectors (pyrlp / eth-utils, cross-checked with viem) |


**Hidden by default.** Every vault is a shielded vault: owners, threshold, guardians and approvals
stay inside proofs; a hub deployed without a public vault class refuses `create_vault`
(`PUBLIC_VAULTS_DISABLED`). The public `EuthynaVault` remains for tests and legacy only. Roles are
registered by shielded vaults (`RegisterRole`), their rules hidden behind a commitment. Protocols a
role can use: `docs/PROTOCOLS.md`.

## Tests

| Suite | Command | Toolchain | Result |
|---|---|---|---|
| Cairo unit/integration | `cd cairo && snforge test` | Scarb 2.22.0, snforge 0.65.0 | 180 / 180 |
| STRK20 (Euthyna in StarkWare's pool) | `cd strk20-integration && ./run.sh` | Scarb 2.18.0, snforge 0.63.0 (upstream pins) | 14 / 14 |
| STRK20 upstream e2e (toolchain sanity) | `SUITE=upstream-e2e ./run.sh` | same | 20 / 20 |
| NEAR signer arm | `cd near/euthyna-signer && cargo test` | Rust stable, near-sdk 5.31.0 | 14 / 14 |
| Client offline | `cd client && npm test` | Node 22 | 78 / 78 |
| Client live (read-only) | `cd client && npm run test:live` | public endpoints (NEAR, Starknet, 1Click, DNS) | 6 / 6 |

Live run on Sepolia, 2026-12-18 (phases 2 to 5 contracts, this machine: i7-1360P, prover built
from `starkware-libs/sequencer` `91dd392c` for the local CPU, RPC `api.zan.top` v0.10):

- Classes: `EuthynaVault` `0x3a52afe4…fca5`, `SharedGate` `0x5ff4bd26…9cdf`, `ShieldedVaults`
  `0x60ceccd8…fccc`, `VaultHub` `0x6a28f1d6…f6f` (declaring the four: ~175 STRK at 20 Gfri / L2 gas).
- Hub `0x03fc1342ca720b73b78a73433a5fc71e18b8f39ac52bf04c35a329dd24ca50ce`, shared gate `0x0443147dca717cb258e5fa3f7da973a4b7087fe87a32ee5335cf0512e79435e6`,
  shielded vaults `0x07c1c9b4fe26f6348ca798d11590e5eff2f57dbc6742506dc5cf46fd00b74f86`.
- NEAR signer arm v6 `signer-v6.euthyna-sn-346360.testnet` (derivation `euthyna/<path>`), locked: no access key.
- Role payments: proofs in **14 to 22 s** (221 s on 2 vCPU before), one `publish_batch` each:
  1 payment `0x3f8c1255…b25d` (78.1 M L2 gas, 1.57 STRK); with Base Sepolia transfers signed by the
  arm: `0x5200329b…3d37` → Base `0xef6262ea…b4cd`; a batch of 2 padded with 2 dummies
  `0x562759a5…f8b` (83.6 M L2 gas, 1.68 STRK) → Base `0x3afce72a…9638`, `0xee453488…83e0`; after
  locking the arm, 3 payments → Base `0x5c1d4328…5236`, `0x91ed861b…c8ad9`, `0x4fe15ec7…3e12`.
- Shielded vault (two Ethereum owners, threshold 2): created `0x5327cff7…3bac`; each action synced
  its state from the chain (sealed blob), proved in 14 to 15 s, published (`0x2b6dbd9d…e11`,
  `0x5d43ae51…688`), signed by the arm and mined on Base Sepolia (`0x2cc8d9f9…2660`,
  `0x22c0f9f1…ab3e`).
- Attack on the live data (`client/scripts/attack_live.mjs`): 27 private values (role keys,
  leaves, policy commitments, secrets, shielded owners, id and seed) searched in the calldata,
  proof facts and events of every publication: none found. Role registrations show the vault and
  the leaf, by design.
- Payloads of every kind, live (`client/scripts/payloads_live.mjs`): one role with four permissions
  (EIP-712 Permit, Solana devnet transfer, Bitcoin testnet spend, EIP-7702 authorization), one proof
  each (13 to 17 s, 1.6 STRK each; a proof of all four needs more than the 24 GB free here), five
  NEAR signatures: the Permit and the authorization recover to the role's Base Sepolia wallet, the
  Solana signature verifies for its ed25519 wallet, both Bitcoin inputs are signed and the segwit
  transaction assembled. The Bitcoin inputs are not real UTXOs (no testnet coins): not broadcast.
- Solana devnet transfer by a role, live (`client/scripts/solana_nonce_live.mjs`): the loop (proof,
  publication, NEAR) takes longer than a blockhash lives, so the transaction uses a durable nonce
  (`AdvanceNonce` + `Transfer`, one permission each in the role's tree, a local helper key is the
  nonce authority); proof 13 s, publication `0x19248223…f130`, signed by the arm, confirmed on
  devnet: `5QbANJea…RQrGTmR9`.
- Email guardian recovery, live (`client/scripts/email_recovery_live.mjs`): a shielded vault with one
  Ethereum owner and one email guardian; the guardian's DKIM-signed email (test key of the repository,
  subject holding the approval digest) approved `ProposeRecovery` inside the proof (22 s, RSA-2048
  checked in Cairo), then `ApplyPending` installed the new owner. The publication (27 felts) holds
  neither the address nor the DKIM key.
- Property proof for an auditor, live (`client/scripts/disclosure_live.mjs`): the shielded vault
  proved "threshold >= 2, at most 2 owners, admin delay >= 1 h, nothing pending" for an auditor's
  challenge (proof 22 s) and attested it (`0x75637741…4396`); the auditor, given the vault id,
  found the statement with `attested_at`.
- L1 finality for a large payment, live (`client/scripts/final_live.mjs`): a role whose policy sets
  `final_above` = 1 USD transferred 1 test USDC; the entry was published with `final_l1`, the hub
  emitted `SignRequestedFinal` (`0x6af8dd58…2be6`), the relayer waited for L1 acceptance and the
  locked NEAR arm signed at `AcceptedOnL1`, 33 minutes after publication.
- Shielded-vault service, live (`client/scripts/shielded_service_live.mjs`, `relayer/shielded_service.mjs`):
  three Ethereum owners, threshold 2; the service took the proposal, checked two owners' approvals,
  proved, published (`0x7e4485f0…aefd`) with the next state sealed for the owners, had the arm sign
  and broadcast: Base Sepolia transfer mined (`0xdc254d1d…dedc`).
- **Hidden by default, DeFi, end to end** (`client/scripts/protocol_live.mjs`, 2026-12-19): hub v5
  `0x01165e0a…9188` without public vaults (shielded vaults `0x06d1dc32…90d3`, gate
  `0x015cfa72…1045`), NEAR arm `signer-v7.euthyna-sn-346360.testnet` (locked). A shielded vault registered a
  role built with the permission builder (wrap ETH, approve WETH to Uniswap, `exactInputSingle`
  with `recipient = self`, WETH charged at 3000 USD to a 100 USD daily budget); the role wrapped
  ETH, approved and swapped on Base Sepolia's Uniswap: three proofs (17 to 21 s), three NEAR
  signatures, three transactions mined, the USDC landed in the role's own wallet.
- **Bridge, kept in the vault** (`client/scripts/bridge_live.mjs`): a shielded vault's role with the
  catalog's Across preset on Base Sepolia. A deposit to someone else's address on Arbitrum Sepolia
  was refused by the proof (`PARAMETER_NOT_ALLOWED`); the allowed one (recipient = the role's own
  wallet on Arbitrum Sepolia) was proved (24 s), signed by NEAR, mined on Base Sepolia and filled on
  Arbitrum Sepolia into that wallet. Proofs run with 4 threads here (memory: up to ~26 GB with 16).
- **Agentic** (2026-12-23, `agentic_live.mjs`): over MCP, an admin agent writes a trading role and
  adds a trader; the owner approves; the trader swaps 0.0003 ETH -> 6.958309 USDC -> ETH on Uniswap
  (Base Sepolia) with its key alone, proved and signed by NEAR; a swap over its budget is stopped
  before anything is sent. A whole swap (three transactions) takes about 55 s online: one proof for
  the three (2.3M steps, 14 s on 8 cores), signatures in parallel, state reads from a fast node
  (swaps `0x2db2c3f6…097c`, `0x240dad69…4c0c`). One by one it took 4 minutes. Prover: sequencer
  `1e9fb7a3c` (StarkWare changed the proof circuit; proofs of the earlier build are refused).
- **Audited and rebuilt** (2026-12-23): hub v10 `0x044962c4…66ba`, shielded vaults `0x03a514eb…d5a0`,
  gate `0x01c5e95e…8d5d`, price board `0x0172575a…3730`, NEAR arm `signer-v12.euthyna-sn-377231.testnet`
  (keys deleted, stores nothing). Everything found by the internal audit (`docs/AUDIT-2026-12.md`) is
  fixed there. Live: a payment approved as typed data (what the wallet displayed, rebuilt by the
  proof), proved in 24 s (`0x6408f79e…d183`, Base `0x206d6f25…b2da`); an agent's payment in ETH under
  a role whose prices were found by the service (`0x52cd71d7…fa7d`, Base `0xc029b240…d3db`).
- **Owners of every kind** (2026-12-20): hub v9 `0x00c4bfea…2542`, shielded vaults `0x018f19ab…849f`,
  gate `0x01a0198a…14dc`, NEAR arm `signer-v11.euthyna-sn-377231.testnet` (keys deleted). A native
  Solana approval (ed25519 in the proof, 1.45M steps) proved in 31 s.
  `wallets_live.mjs`: a payment approved by an Ethereum, a Starknet (Braavos-style account asked
  inside the proof) and a Solana wallet, 3 of 3. `email_guardian_live.mjs`: a mailbox enrolled by
  a real DKIM-signed email, then a recovery approved by a second email, proved, applied.
- **One address on every EVM chain** (2026-12-19): hub v6 `0x0560aa4f…aef9`, shielded vaults
  `0x0640b923…b052`, gate `0x066b7b73…4db5`, NEAR arm `signer-v8.euthyna-sn-377231.testnet`.
  `bridge_live.mjs`: the role's wallet is the same address on Base Sepolia and Arbitrum Sepolia
  (`0xacf8…834b`); the bridge to another address is refused by the proof, the allowed one is
  proved, signed and mined.
- Funding: Starknet Foundation faucet (agent API with proof of work: 5 STRK per address; GitHub
  tier for the rest), NEAR faucet (`near account create-account sponsor-by-faucet-service`).

Live runs on public test networks (2026-12-05):

- NEAR testnet MPC attested a Starknet Sepolia event (`verify_foreign_transaction`, 12.9 s).
- Starknet Sepolia: `VaultHub` `0x02bf8d6daa543841ff147bec7aefc23877673be056d88f63bae7e464f7192848`
  (address predicted from code before deployment), `EuthynaVault`
  `0x05e9d0752f30a6f280fe40d031018d58a7fdc633b5f2111ed73bf319a5a8de5c`.
- `RoleGate` `0x05c4aa2a0bca9d94eb9ac9335fc383fb393becc85c76f4d8f6a93346b6feef77`, administered by
  the vault and registered in the hub by a vault action. An AI agent registered by the vault
  (`0x16a851d0…ea58`): on chain only its key, the commitment of its hidden policy, its vault
  wallet and its budget note; `publish` without a proof is refused (`EMPTY_PROOF_FACTS`).
- Signer arm `signer-v2.euthyna-sn-relay-470256.testnet` for that hub, then locked (no access key).
  It refuses events not emitted by the hub. (`signer.euthyna-sn-relay-470256.testnet` is a locked
  arm of an older hub address, unused.)
- Full loop, EVM: vault `execute(SignForeign)` on Starknet
  (`0x2160e667…6d75`) → `sign` on the locked arm (`7Uff1RGE…D96`, 18.7 s) → the signature recovers
  to the vault wallet `0x1A91f210AFF572E6D38A2ccc13E3b96BE818C505`.
- Full loop, Solana: same with a message (`0x61a751cb…bf7` → `DDJ2zWvp…tEDi`, 20.9 s), valid ed25519
  signature of the vault wallet `K52a1g14kuHwJCdYT4c5iipHDWH4kEXsbk86xwgAjQD`.
- The MPC derives each vault wallet (EVM and Solana) from that signer arm.
- NEAR testnet MPC signed an EIP-1559 hash on a derived path; the recovered signer equals the
  MPC-derived address (11.7 s).
- Herodotus Satellite on Starknet Sepolia answers the gate's interface.
- NEAR Intents 1Click quotes Base USDC → Starknet STRK → Solana USDC.

- Relayer service, over HTTP only: proposal + execution on the Sepolia vault → NEAR MPC → signed
  Base Sepolia transaction from the vault wallet `evm/ops` (`0xa0323e152e9203b836b7b1b9925743412bfc4529`,
  31 s); broadcast reached Base Sepolia and was refused only for funds (`have 0`). Re-sending the
  same transaction is refused by the hub (`ALREADY_REQUESTED`).
- Gasless vault v2 (`client/scripts/gasless_live.mjs`), all addresses predicted before deployment:
  hub v2 `0x02ee4284fa7b4cc77d4fa64154797c2d26c831dbcdd50b5f46f8fc4f1ae01f3f`, vault
  `0x0203e47b8591f1c5202f0f6b6a4a187aef4aa4976fdad8959081f5aefb5d269f` (owners: an Ethereum key and
  a passkey, threshold 2; guardian: a Starknet account), locked signer arm
  `signer-v3.euthyna-sn-relay-470256.testnet`. The Ethereum owner proposed by `personal_sign`, the
  passkey owner approved by a WebAuthn assertion, the relayer paid every fee: Base Sepolia
  transaction `0xf16e1c87582be3c610cbe1c09d071fe4a419b9b49f8d42cc83d5d8bdd02925b2` from the vault
  wallet `0x591a962a8d2711ac6712a83f9fade690f7713752`, mined in block 67793760 (31.7 s from the
  Starknet execution).

- AI agent payment with a real STARK proof (`client/scripts/agent_live.mjs`): the vault registered
  an agent on its gate (only the policy commitment on chain); the agent proved `authorize` off chain
  with StarkWare's transaction prover (221 s on 2 vCPU, 305 KB proof), the gate accepted the proof
  (`publish` `0x22bb65cd…7de`, 78.7 M L2 gas), the relayer had the NEAR arm sign (21.9 s) and the
  Base Sepolia transaction `0x7b09a3d3827ccd524d967aa2f4b69a601ab1cf6bbf27d29785eca1bf7bfc33b6`
  from the vault wallet was mined (block 67829749). The policy never left the agent and the prover.
- Prover notes: the published images are built for AMD (`-C target-cpu=znver5`, SSE4a `extrq`) and
  crash on Intel; build `starknet_transaction_prover` from starkware-libs/sequencer at the image's
  commit with `-C target-cpu=native` (`--features stwo_proving`, cairo-lang 0.14.3a3 in a venv).
  Sepolia 0.14.4 only accepts proofs of its virtual OS program: use the PRIVACY-0.14.4-RC.3 commit
  (`91dd392c`, Cairo 2.22 classes). It needs an RPC v0.10 endpoint and more than 8 GB of memory.

- Bundled role payments (`SharedGate`, `client/relayer/bundler.mjs`, `client/scripts/bundler_live.mjs`):
  hub v3 `0x0724abd5…4287` deploys the shared gate `0x0133e348…e665` for every vault; a vault
  registered 20 roles in one action (1.38 STRK). Real STARK proofs, one `publish_batch` per batch:

  | Payments per proof | L2 gas of the publication | per payment |
  |---|---|---|
  | 1 | 78.2 M | 78.2 M |
  | 2 | 80.2 M | 40.1 M |
  | 3 | 82.2 M | 27.4 M |
  | 5 | 86.2 M | 17.2 M |

  About 76.2 M fixed per publication + 2.0 M per payment. A batch of 5 proved in 649 s on 2 vCPU
  with swap; larger batches need a machine with more memory, and must be proved within the gate's
  proof validity (450 blocks, ~13 min on Sepolia today). Full loop with the locked arm
  `signer-v5.euthyna-sn-relay-470256.testnet` (hub v3): 3 role payments in one proof (384 s) and
  one `publish_batch` (`0x52e2d82d…440`, 82.2 M L2 gas), 3 NEAR signatures (74 s), 3 Base Sepolia
  transactions from the vault wallet `0x91eb245e8e92d401a2362e68a8feb545c0cac342` mined (blocks
  67896015, 67896130, 67896256).
- Wallet addresses depend on the signer arm account as well as on the vault: a new arm means new
  addresses. `signer-v4` was locked without its contract (3 NEAR and 0.0004 Sepolia ETH sent to its
  wallet are unrecoverable); `signer_live.mjs lock` now refuses an account that does not run the
  arm for the expected hub.

Not yet run live: `PrivateRoleAccount` on Sepolia (declaring it costs ~16 STRK; declares cost
~135k L2 gas per Sierra felt) and a real STARK proof of the gate / accounts (StarkWare's
transaction prover, Docker: `client/prove_and_publish.mjs`).

Sepolia notes (2026-12-05): declares only accept Sierra 1.10.0 (Cairo 2.22), with a Blake compiled
class hash; some public RPC nodes cannot compile it yet (estimation fails, or the gateway error is
reduced to "Invalid contract class"), so `starknet_testnet.mjs` uses ZAN's node and explicit fee
bounds.

## Toolchain

- `cairo/`: Scarb 2.22.0, Starknet Foundry 0.65.0, universal-sierra-compiler 2.12.0.
- `strk20-integration/`: Scarb 2.18.0 and Starknet Foundry 0.63.0, pinned by StarkWare's repository
  (newer Cairo breaks its test harness). Set `SCARB_BIN_DIR` / `SNFORGE_BIN_DIR`.
- NEAR: cargo-near 0.23.0 (`cargo near build non-reproducible-wasm --no-abi`).

## License

Apache-2.0. `cairo/src/pool_types.cairo` mirrors types of `starkware-libs/starknet-privacy`
(Apache-2.0); `cairo/src/fact_registry.cairo` mirrors the interface of `HerodotusDev/satellite`.

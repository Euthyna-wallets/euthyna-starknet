# euthyna-starknet

The Euthyna vault on Starknet: owners and guardians (Starknet wallets, Ethereum keys, passkeys),
threshold, admin delay, guardian recovery,
hidden agent rules, hidden rolling budgets across chains, unlinkable identities, private cross-chain
routes and read-only disclosure. The vault's wallets on other chains (EVM, Bitcoin, Solana) are NEAR
MPC keys; a NEAR signer arm with no owner and no key signs only what the vault requested on
Starknet.

Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

| Path | What |
|---|---|
| `cairo/` | Scarb package `euthyna_starknet`: `EuthynaVault`, `VaultHub`, `RoleGate`, `PrivateRoleAccount`, EIP-1559 encoding, Herodotus Satellite interface, test-network `AuthorizedEmitter` |
| `strk20-integration/` | Tests of `PrivateRoleAccount` inside StarkWare's privacy pool test crate (`run.sh` fetches `starkware-libs/starknet-privacy` at a pinned commit) |
| `near/euthyna-signer/` | NEAR signer arm: MPC-verified `SignRequested` event of the hub → MPC signature on the vault wallet (secp256k1 / ed25519) |
| `client/` | JS: vault actions and approvals (`vault.mjs`), gate encoders, budget notes, MPC payloads, vault wallets, `sign.mjs`, 1Click routes, Satellite reads, live scripts |
| `scripts/vectors/` | Ethereum reference vectors (pyrlp / eth-utils, cross-checked with viem) |

## Tests

| Suite | Command | Toolchain | Result |
|---|---|---|---|
| Cairo unit/integration | `cd cairo && snforge test` | Scarb 2.22.0, snforge 0.65.0 | 77 / 77 |
| STRK20 (Euthyna in StarkWare's pool) | `cd strk20-integration && ./run.sh` | Scarb 2.18.0, snforge 0.63.0 (upstream pins) | 14 / 14 |
| STRK20 upstream e2e (toolchain sanity) | `SUITE=upstream-e2e ./run.sh` | same | 20 / 20 |
| NEAR signer arm | `cd near/euthyna-signer && cargo test` | Rust stable, near-sdk 5.31.0 | 12 / 12 |
| Client offline | `cd client && npm test` | Node 22 | 9 / 9 |
| Client live (read-only) | `cd client && npm run test:live` | public endpoints | 4 / 4 |

Live runs on public test networks (2026-12-05):

- NEAR testnet MPC attested a Starknet Sepolia event (`verify_foreign_transaction`, 12.9 s).
- Signer arm deployed on `signer.euthyna-sn-relay-470256.testnet` for the hub
  `0x0476fdad…7607` (address predicted from code, deployed without the deployer in the address),
  code hash `A7yXrpRN…ihZ6` = `euthyna_signer.wasm`, then locked: no access key left. It refuses
  events not emitted by the hub. The hub code changed since (recovery, passkeys): a new signer arm
  is deployed and locked for the new hub address at the Starknet deployment.
- The MPC derives each vault wallet (EVM and Solana) from that signer arm.
- NEAR testnet MPC signed an EIP-1559 hash on a derived path; the recovered signer equals the
  MPC-derived address (11.7 s).
- Herodotus Satellite on Starknet Sepolia answers the gate's interface.
- NEAR Intents 1Click quotes Base USDC → Starknet STRK → Solana USDC.

Not yet run live: deployments on Starknet Sepolia and the full loop vault → signer arm → signed
transaction (needs STRK on the deployer account `0x364ab9f7…57e3`; then
`node client/scripts/starknet_testnet.mjs deploy` and `loop signer.euthyna-sn-relay-470256.testnet
euthyna-sn-relay-470256.testnet`), and a real STARK proof of the gate / accounts (StarkWare's
transaction prover, Docker: `client/prove_and_publish.mjs`).

## Toolchain

- `cairo/`: Scarb 2.22.0, Starknet Foundry 0.65.0, universal-sierra-compiler 2.12.0.
- `strk20-integration/`: Scarb 2.18.0 and Starknet Foundry 0.63.0, pinned by StarkWare's repository
  (newer Cairo breaks its test harness). Set `SCARB_BIN_DIR` / `SNFORGE_BIN_DIR`.
- NEAR: cargo-near 0.23.0 (`cargo near build non-reproducible-wasm --no-abi`).

## License

Apache-2.0. `cairo/src/pool_types.cairo` mirrors types of `starkware-libs/starknet-privacy`
(Apache-2.0); `cairo/src/fact_registry.cairo` mirrors the interface of `HerodotusDev/satellite`.

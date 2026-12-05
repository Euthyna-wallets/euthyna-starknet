# euthyna-starknet

Private roles for Euthyna on Starknet: hidden agent rules, hidden rolling budgets across chains,
unlinkable identities, private cross-chain routes and read-only disclosure. The Euthyna vault stays
on NEAR; the NEAR MPC signs on every chain once Starknet has authorized, in a proof, what the hidden
rules allow.

Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

| Path | What |
|---|---|
| `cairo/` | Scarb package `euthyna_starknet`: `RoleGate`, `PrivateRoleAccount`, EIP-1559 encoding, Herodotus Satellite interface, test-network `AuthorizedEmitter` |
| `strk20-integration/` | Tests of `PrivateRoleAccount` inside StarkWare's privacy pool test crate (`run.sh` fetches `starkware-libs/starknet-privacy` at a pinned commit) |
| `near/starknet-gate-relay/` | NEAR contract: MPC-verified Starknet event → MPC signature on the agent path |
| `client/` | JS: encoders, budget notes, MPC payloads and addresses, 1Click routes, Satellite reads, live scripts |
| `scripts/vectors/` | Ethereum reference vectors (pyrlp / eth-utils, cross-checked with viem) |

## Tests

| Suite | Command | Toolchain | Result |
|---|---|---|---|
| Cairo unit/integration | `cd cairo && snforge test` | Scarb 2.22.0, snforge 0.65.0 | 48 / 48 |
| STRK20 (Euthyna in StarkWare's pool) | `cd strk20-integration && ./run.sh` | Scarb 2.18.0, snforge 0.63.0 (upstream pins) | 12 / 12 |
| STRK20 upstream e2e (toolchain sanity) | `SUITE=upstream-e2e ./run.sh` | same | 20 / 20 |
| NEAR relay | `cd near/starknet-gate-relay && cargo test` | Rust stable, near-sdk 5.31.0 | 8 / 8 |
| Client offline | `cd client && npm test` | Node 22 | 5 / 5 |
| Client live (read-only) | `cd client && npm run test:live` | public endpoints | 4 / 4 |

Live runs on public test networks (2026-12-05):

- NEAR testnet MPC attested a Starknet Sepolia event (`verify_foreign_transaction`, 12.9 s).
- Relay deployed on `euthyna-sn-relay-470256.testnet`; it refuses events not emitted by its gate.
- NEAR testnet MPC signed an EIP-1559 hash on an agent path; the recovered signer equals the
  MPC-derived agent address (11.7 s).
- Herodotus Satellite on Starknet Sepolia answers the gate's interface.
- NEAR Intents 1Click quotes Base USDC → Starknet STRK → Solana USDC.

Not yet run live: a real STARK proof of the gate / accounts on Sepolia (needs StarkWare's transaction
prover, Docker) and deployments on Starknet Sepolia (needs STRK on the deployer account). Scripts:
`client/prove_and_publish.mjs`, `client/scripts/starknet_testnet.mjs`.

## Toolchain

- `cairo/`: Scarb 2.22.0, Starknet Foundry 0.65.0, universal-sierra-compiler 2.12.0.
- `strk20-integration/`: Scarb 2.18.0 and Starknet Foundry 0.63.0, pinned by StarkWare's repository
  (newer Cairo breaks its test harness). Set `SCARB_BIN_DIR` / `SNFORGE_BIN_DIR`.
- NEAR: cargo-near 0.23.0 (`cargo near build non-reproducible-wasm --no-abi`).

## License

Apache-2.0. `cairo/src/pool_types.cairo` mirrors types of `starkware-libs/starknet-privacy`
(Apache-2.0); `cairo/src/fact_registry.cairo` mirrors the interface of `HerodotusDev/satellite`.

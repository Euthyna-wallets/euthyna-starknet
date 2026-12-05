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
| `cairo/` | Scarb package (Cairo 2.22) `euthyna_starknet`: `EuthynaVault`, `VaultHub`, `RoleGate`, `PrivateRoleAccount`, EIP-1559 encoding, Herodotus Satellite interface, test-network `AuthorizedEmitter` |
| `strk20-integration/` | Tests of `PrivateRoleAccount` inside StarkWare's privacy pool test crate (`run.sh` fetches `starkware-libs/starknet-privacy` at a pinned commit) |
| `near/euthyna-signer/` | NEAR signer arm: MPC-verified `SignRequested` event of the hub → MPC signature on the vault wallet (secp256k1 / ed25519) |
| `client/relayer/` | Relayer service: pays all gas (Starknet, NEAR, destination chains), submits owners' signed proposals / approvals, executes, relays `SignRequested` to the NEAR arm, assembles and broadcasts. HTTP API + hub watcher |
| `client/` | JS: vault actions and approvals (`vault.mjs`), gate encoders, budget notes, MPC payloads, vault wallets, `sign.mjs`, 1Click routes, Satellite reads, live scripts |
| `scripts/vectors/` | Ethereum reference vectors (pyrlp / eth-utils, cross-checked with viem) |

## Tests

| Suite | Command | Toolchain | Result |
|---|---|---|---|
| Cairo unit/integration | `cd cairo && snforge test` | Scarb 2.22.0, snforge 0.65.0 | 78 / 78 |
| STRK20 (Euthyna in StarkWare's pool) | `cd strk20-integration && ./run.sh` | Scarb 2.18.0, snforge 0.63.0 (upstream pins) | 14 / 14 |
| STRK20 upstream e2e (toolchain sanity) | `SUITE=upstream-e2e ./run.sh` | same | 20 / 20 |
| NEAR signer arm | `cd near/euthyna-signer && cargo test` | Rust stable, near-sdk 5.31.0 | 12 / 12 |
| Client offline | `cd client && npm test` | Node 22 | 15 / 15 |
| Client live (read-only) | `cd client && npm run test:live` | public endpoints | 4 / 4 |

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
- The Sepolia vault predates `propose_with_signature` (gasless proposals by Ethereum / passkey
  owners): redeclaring the vault class costs ~44 STRK.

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

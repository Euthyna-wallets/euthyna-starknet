# Leaving without Euthyna

Euthyna cannot move an account's funds or freeze them: its contracts have no administrator and
cannot be upgraded, every action carries the owners' signatures inside a proof, and NEAR's MPC
network signs only what Starknet asked for. This page is the other half: how owners act on their
account **without Euthyna's service at all**, with their own means. `client/exit/` does it.

## What you need

| | What | Why |
|---|---|---|
| Your key | An owner's Ethereum private key (`OWNER_KEY`; `OWNER_KEYS=k1,k2` when two must sign) | It opens the account's sealed state, and approves |
| Your box key on the account | Given once in the console (Settings, “Add my key”; the console asks) | Without it, the state is sealed for others only |
| A Starknet node | `STARKNET_RPC` (one that serves storage proofs, e.g. Pathfinder or Juno) | To read the account and publish |
| A Starknet account | `STARKNET_KEY_FILE`: `{ "address", "private_key" }`, holding some STRK | It pays the publication (about 1.3 STRK) |
| StarkWare's prover | `PROVER_URL`, run by you: `ghcr.io/starkware-libs/starknet-privacy/transaction-prover` (or `deploy/fly/prover.Dockerfile`) | It proves the action, on your machine |
| A NEAR account | `NEAR_ACCOUNT` (its key in `~/.near-credentials/`), `NEAR_SIGNER`, `NEAR_MPC` | It asks NEAR's MPC network to sign (about 0.003 NEAR) |
| The chain's RPC | `EVM_RPC_<chain id>` | To send the transaction |

The contracts: `SHIELDED_VAULTS`, `HUB`, `FROM_BLOCK` (the block they were deployed at); for the
current network, see `docs/API.md`.

## Run it

```sh
git clone https://github.com/Euthyna-wallets/euthyna-starknet && cd euthyna-starknet/client && npm ci
node exit/cli.mjs state --env my.env
node exit/cli.mjs send --env my.env --chain 8453 --to 0xYourAddress --amount all
node exit/cli.mjs send --env my.env --chain 8453 --to 0xYourAddress --token 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 --decimals 6 --amount all
```

- `state` reads every account your key opens, from the chain alone: owners, signatures needed,
  guardians, what waits, and the account's EVM wallet, computed from NEAR's public key (not read
  from anyone).
- `send` moves funds from the account's EVM wallet: the action is built here, approved with your
  key (typed data), proved by your prover, published with your Starknet account; NEAR signs it and
  the transaction is sent. `--dry` stops before anything is proved.
- The next state is sealed for everyone who reads the current one (the other owners, the
  guardians, the service) and for you, so nobody loses sight of the account. `--readers mine` seals
  it for your key alone: the others, Euthyna's service included, then no longer read it.
- When the service runs again, it catches up from the chain with its own key: what waited comes
  back on the new state, to approve again. If you sealed for yourself alone, it cannot read the
  account and says so.

Every step is what the service does, run by you: the same contracts accept it.

## What you cannot do alone

- Act where the account needs more signatures than the keys you hold: each owner signs.
- Read the account if you never gave your box key: give it now (Settings, “Add my key”).

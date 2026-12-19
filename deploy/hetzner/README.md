# Euthyna on Hetzner

Two servers in one private network:

| Server | Type | Price | What runs |
|---|---|---|---|
| `euthyna-api` | CX23 (2 vCPU, 4 GB); falls back to CPX22 | ~4 to 6 €/month | the API (`client/api/serve.mjs`), relayer and bundler, Caddy with TLS |
| `euthyna-prover` | CX53 (16 vCPU, 32 GB); falls back to CCX33 | ~30 €/month (CCX33 ~118 €) | the transaction prover, built on the machine, reachable only from the private network |

```bash
export HCLOUD_TOKEN=…                  # Hetzner Cloud console › Security › API tokens (read & write)
export DOMAIN=api.euthyna.io           # an A record pointing to the API server (printed by provision.sh)
./deploy/hetzner/provision.sh          # servers, network, firewall (idempotent)
./deploy/hetzner/deploy.sh             # secrets, prover build (~40 min the first time), API, TLS
```

`deploy.sh` reads the secrets from this machine:
- the Starknet deployer key (`~/.starknet-credentials/sepolia-deployer.json`);
- the NEAR relayer key (`~/.near-credentials/testnet/$NEAR_ACCOUNT.json`);
- Noah's key (`~/.config/euthyna/prod.env`).

It generates the store key, the session secret and the service box seed once, keeps them in
`~/.config/euthyna/hetzner.env` (mode 0600), and copies them to the API server only. Back that
file up: without it, the store cannot be read. The vaults can still be rebuilt from the chain
with the box seed.

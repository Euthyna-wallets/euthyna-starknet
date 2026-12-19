# Self-hosting the prover (and the node it reads)

Euthyna proves role payments and shielded-vault actions today (decision D3): its prover sees a
request's witness while proving it. Nothing in the contracts depends on who proves, so an
organisation can run the same stack and keep every request to itself.

## What runs

| Component | Image / command | Why |
|---|---|---|
| Starknet node | Pathfinder (`eqlabs/pathfinder`), Sepolia or mainnet | The prover executes the virtual transaction against a recent block; a public RPC also works but sees which contracts you prove against |
| Transaction prover | `ghcr.io/starkware-libs/starknet-privacy/transaction-prover:PRIVACY-0.14.4-RC.2` (AMD CPUs; on Intel build `starknet_transaction_prover` from `starkware-libs/sequencer` at the image's tag) | Proves the virtual execution (about 4 minutes on 2 vCPU; more cores help) |
| Gateway | `node client/prover/serve.mjs` | Sealed requests, allow-list of senders, one proof at a time, no logs of content |
| Bundler / relayer | `client/relayer/server.mjs`, `Bundler` | Batches, publishes, relays NEAR signatures |

## docker compose

```yaml
services:
  pathfinder:
    image: eqlabs/pathfinder:latest
    environment:
      PATHFINDER_ETHEREUM_API_URL: ${ETHEREUM_RPC}   # an L1 endpoint (Sepolia for Starknet Sepolia)
      PATHFINDER_NETWORK: sepolia-testnet
    volumes: ["pathfinder:/usr/share/pathfinder/data"]
    ports: ["127.0.0.1:9545:9545"]
  prover:
    image: ghcr.io/starkware-libs/starknet-privacy/transaction-prover:PRIVACY-0.14.4-RC.2
    environment:
      RPC_URL: http://pathfinder:9545/rpc/v0_9
      CHAIN_ID: SN_SEPOLIA
    # no port published: only the gateway reaches it
  gateway:
    image: node:22-slim
    working_dir: /app/client
    command: node prover/serve.mjs
    environment:
      PROVER_URL: http://prover:3000
      ALLOWED_SENDERS: ${SHARED_GATE},${SHIELDED_VAULTS}
      HOST: 0.0.0.0
      GATEWAY_KEY: /keys/gateway.key
    volumes: ["./:/app:ro", "gateway-key:/keys"]
    ports: ["127.0.0.1:8443:8443"]
volumes: { pathfinder: {}, gateway-key: {} }
```

Put TLS in front of the gateway if it is reached over a network; requests are sealed to the
gateway's key anyway, so the TLS terminator only sees ciphertext.

## Rules the gateway enforces

- Only `starknet_proveTransaction` of a virtual transaction (no signature, nonce 0) whose sender is
  the shared gate or the shielded vaults; anything else is refused before reaching the prover.
- Requests and answers are sealed (X25519, HKDF-SHA256, AES-256-GCM) between the bundler and the
  gateway (`sealRequest`, `gatewayProver`).
- Logs carry a request id, a size, a duration and a status; never a body. Buffers holding the
  plaintext are zeroed after use; nothing is written to disk.
- The prover keeps nothing either: run it without volumes, and restart it periodically.

## The bundler side

```js
import { Bundler } from "./relayer/bundler.mjs";
import { gatewayProver } from "./prover/gateway.mjs";
const prover = gatewayProver({ url: "https://prover.example:8443", gatewayPub: PINNED_KEY });
const bundler = new Bundler({ prover, starknet, gate, batchSize: 16, intervalMs: 600_000, publishIdle: true });
bundler.start();
```

## Sizing the prover (measured 2026-12-19)

- One proof of a shielded-vault action (two owners' ECDSA approvals) or of a role request peaks at
  **15 to 19.5 GB** of memory in the `starknet_transaction_prover` process (`RAYON_NUM_THREADS=4`),
  for 20 to 45 s. More threads: faster, a little more memory.
- The process keeps ~11 to 13 GB after a proof and grows with the next ones (out of memory after
  two or three on a 30 GB machine). `client/prover/restart_idle.sh` restarts the container when it
  is idle and holds more than 4 GB: every proof starts fresh.
- Machine: **32 GB** (one proof at a time, `MAX_CONCURRENT_REQUESTS=1`, the service and the OS
  beside it). 24 GB works with the watchdog but has little margin. Build the image on the machine
  (`TARGET_CPU=native`): the published images crash on some CPUs.

## Keeping proposals

`SHIELDED_STORE=/var/lib/euthyna/proposals.json` (mode 0600): proposals, approvals and signed
transactions survive a restart; a proposal whose proof failed runs again with
`POST /v1/shielded/proposals/<id>/retry` (the console shows "Try again"). The file holds vault
states: keep it private and backed up.

#!/usr/bin/env bash
# On the prover server: Docker, the prover built for this CPU, bound to the private address only,
# and the watchdog that restarts it when idle (each proof starts with fresh memory).
set -euo pipefail
PRIVATE_IP=$1
RPC_URL=${RPC_URL:-https://api.zan.top/public/starknet-sepolia/rpc/v0_10}
CHAIN_ID=${CHAIN_ID:-SN_SEPOLIA}
SEQUENCER_REF=${SEQUENCER_REF:-91dd392c5}   # APOLLO-0.14.4-RC.13 + cairo 2.22.0-rc.0: the build tested with Euthyna
command -v docker >/dev/null || { apt-get update -q && apt-get install -yq docker.io docker-buildx git; }
if ! docker image inspect euthyna-tx-prover:current >/dev/null 2>&1; then
  [ -d /opt/sequencer ] || git clone -q https://github.com/starkware-libs/sequencer /opt/sequencer
  cd /opt/sequencer && git fetch -q && git checkout -q "$SEQUENCER_REF"
  DOCKER_BUILDKIT=1 docker build -f crates/starknet_transaction_prover/Dockerfile --build-arg TARGET_CPU=native -t euthyna-tx-prover:current .
fi
docker rm -f euthyna-prover >/dev/null 2>&1 || true
docker run -d --name euthyna-prover --restart unless-stopped -p "$PRIVATE_IP:3000:3000" \
  -e RPC_URL="$RPC_URL" -e CHAIN_ID="$CHAIN_ID" -e MAX_CONCURRENT_REQUESTS=1 -e RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-8}" \
  -e MALLOC_ARENA_MAX=2 -e MALLOC_TRIM_THRESHOLD_=134217728 euthyna-tx-prover:current
install -m 0755 /tmp/restart_idle.sh /usr/local/bin/euthyna-restart-idle
cat >/etc/systemd/system/euthyna-restart-idle.service <<'EOF'
[Unit]
Description=Restart the Euthyna prover when idle with memory held
After=docker.service
[Service]
Environment=CONTAINER=euthyna-prover LIMIT_GB=4
ExecStart=/usr/local/bin/euthyna-restart-idle
Restart=always
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload && systemctl enable --now euthyna-restart-idle
sleep 5 && curl -s -X POST "http://$PRIVATE_IP:3000" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"starknet_specVersion","params":[]}'

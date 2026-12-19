#!/usr/bin/env bash
# From this machine: secrets to the API server, prover build and start, API start.
set -euo pipefail
cd "$(dirname "$0")"
: "${DOMAIN:?DOMAIN=api.example.com}"
NEAR_ACCOUNT=${NEAR_ACCOUNT:?NEAR_ACCOUNT=the relayer NEAR account}
SECRETS=$HOME/.config/euthyna/hetzner.env
API=$(hcloud server ip euthyna-api); PROVER=$(hcloud server ip euthyna-prover)
PROVER_PRIVATE=$(hcloud server describe euthyna-prover -o json | jq -r '.private_net[0].ip')
SSH="ssh -o StrictHostKeyChecking=accept-new"
# Secrets generated once, kept here (back this file up).
if [ ! -f "$SECRETS" ]; then
  umask 077
  { echo "STORE_KEY=$(openssl rand -hex 32)"; echo "SESSION_SECRET=$(openssl rand -hex 32)"; echo "SERVICE_BOX_SEED=$(openssl rand -hex 32)"; } > "$SECRETS"
fi
NOAH=$(grep -E '^NOAH_API_(KEY|URL)=' "$HOME/.config/euthyna/prod.env" || true)
ENV=$(mktemp); chmod 600 "$ENV"
cat > "$ENV" <<EOF
$(cat "$SECRETS")
$NOAH
BANK_VERIFICATION=${BANK_VERIFICATION:-reliance}
STORE_FILE=/var/lib/euthyna/store.json
PORT=8790
CORS_ORIGIN=${CORS_ORIGIN:-https://app.euthyna.io}
STARKNET_RPC=${STARKNET_RPC:-https://api.zan.top/public/starknet-sepolia/rpc/v0_10}
HUB=${HUB:?}
SHIELDED_VAULTS=${SHIELDED_VAULTS:?}
SHARED_GATE=${SHARED_GATE:?}
GATE_FROM_BLOCK=${GATE_FROM_BLOCK:-0}
PROVER_URL=http://$PROVER_PRIVATE:3000
NEAR_ACCOUNT=$NEAR_ACCOUNT
NEAR_SIGNER=${NEAR_SIGNER:-signer-v8.$NEAR_ACCOUNT}
EVM_RPC_84532=${EVM_RPC_84532:-https://sepolia.base.org}
EVM_RPC_421614=${EVM_RPC_421614:-https://sepolia-rollup.arbitrum.io/rpc}
EOF
$SSH root@"$API" 'install -d -m 0700 /etc/euthyna'
scp -q "$ENV" root@"$API":/etc/euthyna/env && rm -f "$ENV"
scp -q "$HOME/.starknet-credentials/sepolia-deployer.json" root@"$API":/etc/euthyna/sepolia-deployer.json
scp -q "$HOME/.near-credentials/testnet/$NEAR_ACCOUNT.json" root@"$API":/etc/euthyna/near.json
$SSH root@"$API" 'chmod 600 /etc/euthyna/*'
if [ -z "${SKIP_PROVER:-}" ]; then
  scp -q ../../client/prover/restart_idle.sh prover-setup.sh root@"$PROVER":/tmp/
  $SSH root@"$PROVER" "bash /tmp/prover-setup.sh $PROVER_PRIVATE"
fi
scp -q api-setup.sh root@"$API":/tmp/
$SSH root@"$API" "bash /tmp/api-setup.sh $DOMAIN"
echo; echo "API: https://$DOMAIN/v1/health  (console: VITE_PRIVATE_SERVICE=https://$DOMAIN)"

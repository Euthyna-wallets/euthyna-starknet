#!/usr/bin/env bash
# On the API server: Node 22, the service as a systemd unit (secrets in /etc/euthyna), Caddy for TLS.
set -euo pipefail
DOMAIN=$1
REF=${REF:-main}
if ! command -v node >/dev/null || ! node -v | grep -q '^v2[2-9]'; then
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash - >/dev/null && apt-get install -yq nodejs git
fi
command -v caddy >/dev/null || apt-get install -yq caddy
id euthyna >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/euthyna euthyna
[ -d /opt/euthyna-starknet ] || git clone -q https://github.com/Euthyna-wallets/euthyna-starknet /opt/euthyna-starknet
cd /opt/euthyna-starknet && git fetch -q && git checkout -q "$REF" && git pull -q || true
cd client && npm ci --omit=dev --no-audit --no-fund >/dev/null
# Credentials the adapters read from the home directory.
install -d -m 0700 -o euthyna /var/lib/euthyna/.starknet-credentials /var/lib/euthyna/.near-credentials/testnet
install -m 0600 -o euthyna /etc/euthyna/sepolia-deployer.json /var/lib/euthyna/.starknet-credentials/sepolia-deployer.json
install -m 0600 -o euthyna /etc/euthyna/near.json "/var/lib/euthyna/.near-credentials/testnet/$(grep '^NEAR_ACCOUNT=' /etc/euthyna/env | cut -d= -f2).json"
cat >/etc/systemd/system/euthyna-api.service <<'EOF'
[Unit]
Description=Euthyna API (vaults, roles, members, bank, relayer, bundler)
After=network-online.target
[Service]
User=euthyna
WorkingDirectory=/opt/euthyna-starknet/client
EnvironmentFile=/etc/euthyna/env
ExecStart=/usr/bin/node api/serve.mjs
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
cat >/etc/caddy/Caddyfile <<EOF
$DOMAIN {
  reverse_proxy 127.0.0.1:8790
}
EOF
systemctl daemon-reload && systemctl enable --now euthyna-api && systemctl restart euthyna-api caddy
sleep 4 && curl -s 127.0.0.1:8790/v1/health

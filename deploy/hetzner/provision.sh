#!/usr/bin/env bash
# Creates (or finds) the network, firewall and the two servers. Needs hcloud and HCLOUD_TOKEN.
set -euo pipefail
LOCATION=${LOCATION:-fsn1}
IMAGE=ubuntu-24.04
KEY=${SSH_KEY:-$HOME/.ssh/id_ed25519.pub}
command -v hcloud >/dev/null || { echo "install hcloud: https://github.com/hetznercloud/cli"; exit 1; }
hcloud ssh-key describe euthyna >/dev/null 2>&1 || hcloud ssh-key create --name euthyna --public-key-from-file "$KEY"
hcloud network describe euthyna >/dev/null 2>&1 || { hcloud network create --name euthyna --ip-range 10.20.0.0/16; hcloud network add-subnet euthyna --type cloud --network-zone eu-central --ip-range 10.20.1.0/24; }
if ! hcloud firewall describe euthyna-api >/dev/null 2>&1; then
  hcloud firewall create --name euthyna-api
  for port in 22 80 443; do hcloud firewall add-rule euthyna-api --direction in --protocol tcp --port $port --source-ips 0.0.0.0/0 --source-ips ::/0; done
fi
if ! hcloud firewall describe euthyna-prover >/dev/null 2>&1; then
  hcloud firewall create --name euthyna-prover   # only SSH from outside; the API reaches it on the private network
  hcloud firewall add-rule euthyna-prover --direction in --protocol tcp --port 22 --source-ips 0.0.0.0/0 --source-ips ::/0
fi
create() { # name type [fallback type]
  hcloud server describe "$1" >/dev/null 2>&1 && return 0
  hcloud server create --name "$1" --type "$2" --image $IMAGE --location "$LOCATION" --ssh-key euthyna --network euthyna --firewall "$4" \
    || { [ -n "$3" ] && echo "$2 not available, trying $3" && hcloud server create --name "$1" --type "$3" --image $IMAGE --location "$LOCATION" --ssh-key euthyna --network euthyna --firewall "$4"; }
}
create euthyna-api cx23 cpx22 euthyna-api
create euthyna-prover cx53 ccx33 euthyna-prover
echo "API     public $(hcloud server ip euthyna-api)  private $(hcloud server describe euthyna-api -o json | jq -r '.private_net[0].ip')"
echo "Prover  public $(hcloud server ip euthyna-prover)  private $(hcloud server describe euthyna-prover -o json | jq -r '.private_net[0].ip')"
echo "Point ${DOMAIN:-your API domain} (A record) to $(hcloud server ip euthyna-api)"

#!/bin/sh
# Credentials from Fly secrets into the files the adapters read; the store on the volume (/data).
set -e
mkdir -p "$HOME/.starknet-credentials" "$HOME/.near-credentials/testnet"
umask 077
printf '%s' "$STARKNET_KEY_JSON" > "$HOME/.starknet-credentials/sepolia-deployer.json"
printf '%s' "$NEAR_KEY_JSON" > "$HOME/.near-credentials/testnet/$NEAR_ACCOUNT.json"
exec node api/serve.mjs

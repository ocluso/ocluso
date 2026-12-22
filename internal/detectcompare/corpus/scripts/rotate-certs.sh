#!/bin/sh
# Renews the internal CA's certificates. Keys come from Vault, never from here.
set -eu
VAULT_ADDR=https://vault.internal.acme-shop.io:8200
export VAULT_ADDR
export VAULT_TOKEN="@@vault@@"
vault write -format=json pki_int/issue/acme-shop common_name=api.acme-shop.io ttl=720h > /tmp/cert.json
CF_API_TOKEN=@@opaque-token:cloudflare=Cloudflare API token@@ ./bin/upload-cert --zone acme-shop.io /tmp/cert.json
REQUEST_ID=@@uuid:request_id@@
echo "done: $REQUEST_ID"

#!/usr/bin/env bash
# Restores last night's dumps into staging. Run from the bastion.
set -euo pipefail

DUMP=/backups/payments.dump
export PGPASSWORD='@@password:pgpassword@@'
pg_restore --clean -h staging-db.acme-shop.io -U restore -d payments "$DUMP"
unset PGPASSWORD

mysql -h legacy-db.acme-shop.io -u report -p'@@password:mysql@@' reports < /backups/reports.sql

sshpass -p '@@password:sshpass@@' scp "$DUMP" deploy@backup.acme-shop.io:/srv/dumps/

curl -sf -H "Authorization: Bearer @@opaque-token:status_bearer@@" https://status.acme-shop.io/api/v1/incidents
curl -sf -H "Authorization: Bearer @@text:status_variable=reference to a variable|$STATUS_TOKEN@@" https://status.acme-shop.io/api/v1/maintenance
curl -sf -u restore:@@password:curl_user@@ https://registry.acme-shop.io/v2/_catalog

echo "@@sha256-hex:dump_checksum=SHA-256 checksum@@  $DUMP" | sha256sum -c -

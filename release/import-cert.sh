#!/bin/sh
# Puts the Developer ID certificate in a keychain of its own for this CI job, and
# writes SIGN=<its name> to $GITHUB_ENV. Without the two secrets it does nothing, and
# the archives are signed ad hoc.
#   MACOS_CERT_P12        the certificate with its private key, a .p12 in base64
#   MACOS_CERT_PASSWORD   the password of the .p12
set -eu
if [ -z "${MACOS_CERT_P12:-}" ] || [ -z "${MACOS_CERT_PASSWORD:-}" ]; then
  echo "::warning::No Developer ID certificate in the secrets: the Mac CLI and its helper are signed ad hoc."
  exit 0
fi
[ "${CI:-}" = true ] || { echo "only for CI: it changes the keychain search list" >&2; exit 2; }
KC="$RUNNER_TEMP/release.keychain-db"
P12="$RUNNER_TEMP/release.p12"
PW=$(openssl rand -hex 24)
trap 'rm -f "$P12"' EXIT
(umask 077 && printf %s "$MACOS_CERT_P12" | base64 --decode > "$P12")
security create-keychain -p "$PW" "$KC"
security set-keychain-settings -lut 3600 "$KC"
security unlock-keychain -p "$PW" "$KC"
security import "$P12" -k "$KC" -P "$MACOS_CERT_PASSWORD" -T /usr/bin/codesign >/dev/null
security set-key-partition-list -S apple-tool:,apple: -s -k "$PW" "$KC" >/dev/null
security list-keychains -d user -s "$KC" login.keychain-db
NAME=$(security find-identity -v -p codesigning "$KC" | sed -n 's/.*"\(Developer ID Application: .*\)"$/\1/p' | head -1)
[ -n "$NAME" ] || { echo "the .p12 holds no valid Developer ID Application certificate" >&2; exit 1; }
echo "SIGN=$NAME" >> "$GITHUB_ENV"
echo "signing with $NAME"

#!/bin/sh
# Puts the key for Apple's notary service in a file of its own for this CI job, and
# writes NOTARY_KEY_FILE=<its path> to $GITHUB_ENV, where gui/release-app.sh submit
# finds it. The workflow removes the file as soon as Apple has answered.
#   APPLE_NOTARY_KEY   the App Store Connect API key: the .p8 file as Apple gave it,
#                      as text or in base64
# Its key id and issuer are no part of the file: release.yml hands them to the step
# that submits, as KEY_ID and ISSUER.
set -eu
[ "${CI:-}" = true ] || { echo "only for CI: by hand the key stays in ocluso (gui/release-app.sh notarize)" >&2; exit 2; }
[ -n "${APPLE_NOTARY_KEY:-}" ] || { echo "the secret APPLE_NOTARY_KEY is not set in the environment \"release\"" >&2; exit 1; }
KEY="$RUNNER_TEMP/notary.p8"
(umask 077 && case "$APPLE_NOTARY_KEY" in
  *"PRIVATE KEY"*) printf '%s\n' "$APPLE_NOTARY_KEY" ;;
  *) printf %s "$APPLE_NOTARY_KEY" | base64 --decode ;;
esac > "$KEY")
# Says nothing about the key but whether it is one.
if ! openssl pkey -in "$KEY" -noout 2>/dev/null; then
  rm -f "$KEY"
  echo "APPLE_NOTARY_KEY is not a private key: set it from the .p8 file itself, see release.yml" >&2
  exit 1
fi
echo "NOTARY_KEY_FILE=$KEY" >> "$GITHUB_ENV"
echo "the notary key is in place"

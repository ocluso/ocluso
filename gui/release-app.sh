#!/bin/sh
# Makes the Ocluso.app that other people can download: for both kinds of Mac,
# signed with the Developer ID certificate and notarized by Apple.
#
# A release does this by itself: pushing a v* tag runs the job "app" in
# .github/workflows/release.yml, which calls build, submit and finish below and puts
# Ocluso.zip on the release. By hand, on a Mac (make app-release):
#   gui/release-app.sh build      # build and sign build/Ocluso.app
#   gui/release-app.sh notarize   # send it to Apple, wait, then finish
#   gui/release-app.sh finish     # zip it for download, once Apple has accepted it
# Apple can take hours over the first apps of a new account. Stopping the wait
# is safe: run finish later.
#
# By hand, the certificate is in the login keychain and the notary key is in ocluso.
# gui/release.env says which, and stays out of git:
#   SIGN="Developer ID Application: NAME (TEAM)"   KEY_ID=...   ISSUER=...
# In the release workflow the same three names come from the environment, and so do
#   NOTARY_KEY_FILE   the notary key as a file (release/notary-key.sh writes it)
#   VERSION           the tag, so that nothing built here has to be run to learn it
set -eu
cd "$(dirname "$0")/.."
[ ! -f gui/release.env ] || . gui/release.env
export SIGN="${SIGN:?name the certificate in gui/release.env}"
APP=build/Ocluso.app

# Sends the app to Apple and waits for the answer.
submit() {
  : "${KEY_ID:?name the notary key in gui/release.env}" "${ISSUER:?and its issuer}"
  codesign --verify --deep --strict "$APP"
  rm -f build/notarize.zip
  ditto -c -k --keepParent "$APP" build/notarize.zip
  if [ -z "${NOTARY_KEY_FILE:-}" ]; then
    ocluso run -t "APPLE_KEY_$KEY_ID" -- xcrun notarytool submit build/notarize.zip \
      --key {} --key-id "$KEY_ID" --issuer "$ISSUER" --wait
    return
  fi
  # No ocluso on the build machine: the key is a file that the workflow removes again.
  # notarytool can end well without Apple having accepted the app, so its last word decides.
  [ -s "$NOTARY_KEY_FILE" ] || { echo "$NOTARY_KEY_FILE is missing or empty" >&2; exit 1; }
  LOG=build/notarize.log
  xcrun notarytool submit build/notarize.zip --key "$NOTARY_KEY_FILE" --key-id "$KEY_ID" --issuer "$ISSUER" \
    --wait --timeout "${NOTARY_TIMEOUT:-45m}" 2>&1 | tee "$LOG"
  if ! grep -q '^ *status: Accepted' "$LOG"; then
    ID=$(sed -n 's/^ *id: //p' "$LOG" | head -1)
    # What Apple found, file by file.
    [ -z "$ID" ] ||
      xcrun notarytool log "$ID" --key "$NOTARY_KEY_FILE" --key-id "$KEY_ID" --issuer "$ISSUER" >&2 || true
    echo "Apple did not accept the app" >&2
    exit 1
  fi
}

finish() {
  [ -n "${VERSION:-}" ] || VERSION=$("$APP/Contents/Resources/ocluso" --version | awk '{print $NF}')
  ZIP="build/Ocluso_${VERSION#v}.zip"
  # Fails unless Apple accepted it. Stapled, the app also opens on a Mac that is offline.
  # Two things can be in the way. The ticket is not there yet ("Error 65"): that passes in
  # minutes. Or stapler has the ticket and may not write it into the app ("Error 73"): by
  # hand that happened in every release so far, ten times in a row, and finish run again
  # from another program worked at once. So it tries for ten minutes, and from the second
  # try stapler says what it is doing and what refused.
  TRIES=${STAPLE_TRIES:-20}
  n=1; v=
  until xcrun stapler staple $v "$APP"; do
    if [ "$n" -ge "$TRIES" ]; then
      echo "not stapled after $n tries. Apple's answer stands: run gui/release-app.sh finish again later." >&2
      echo "If it said Error 73, the program this runs in may not change apps: see Privacy & Security > App Management." >&2
      exit 1
    fi
    n=$((n + 1)); v=-v
    echo "trying again in 30 seconds (try $n of $TRIES)" >&2; sleep 30
  done
  spctl --assess --type execute --verbose "$APP"
  rm -f "$ZIP" build/notarize.zip
  ditto -c -k --keepParent "$APP" "$ZIP"
  echo "ready: $ZIP"
}

case "${1:-}" in
build)
  [ -n "${VERSION:-}" ] || VERSION=$(git describe --tags --always --dirty)
  mkdir -p build/universal
  for arch in arm64 amd64; do
    GOOS=darwin GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/ocluso/ocluso/internal/cli.Version=$VERSION" \
      -o "build/universal/$arch" ./cmd/ocluso
  done
  lipo -create -output build/universal/ocluso build/universal/arm64 build/universal/amd64
  ARCHS="arm64 x86_64" gui/build-app.sh build/universal/ocluso
  ;;
submit) submit ;;
notarize)
  submit
  finish
  ;;
finish) finish ;;
*)
  echo "usage: gui/release-app.sh build|notarize|finish   (submit: notarize without finish)" >&2
  exit 2
  ;;
esac

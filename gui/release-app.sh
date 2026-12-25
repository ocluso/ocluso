#!/bin/sh
# Makes the Ocluso.app that other people can download: for both kinds of Mac,
# signed with the Developer ID certificate and notarized by Apple.
#   gui/release-app.sh build      # build and sign build/Ocluso.app
#   gui/release-app.sh notarize   # send it to Apple, wait, then finish
#   gui/release-app.sh finish     # zip it for download, once Apple has accepted it
# Apple can take hours over the first apps of a new account. Stopping the wait
# is safe: run finish later.
# The certificate is in the login keychain and the notary key is in ocluso.
# gui/release.env says which, and stays out of git:
#   SIGN="Developer ID Application: NAME (TEAM)"   KEY_ID=...   ISSUER=...
set -eu
cd "$(dirname "$0")/.."
[ ! -f gui/release.env ] || . gui/release.env
export SIGN="${SIGN:?name the certificate in gui/release.env}"
APP=build/Ocluso.app

finish() {
  VERSION=$("$APP/Contents/Resources/ocluso" --version | awk '{print $NF}')
  ZIP="build/Ocluso_${VERSION#v}.zip"
  # Fails unless Apple accepted it. Stapled, the app also opens on a Mac that is offline.
  # Right after Apple accepts it, the ticket may not be ready yet: try again for a few minutes.
  n=0
  until xcrun stapler staple "$APP"; do
    n=$((n + 1)); [ "$n" -lt 10 ] || exit 1
    echo "trying again in 30 seconds" >&2; sleep 30
  done
  spctl --assess --type execute --verbose "$APP"
  rm -f "$ZIP" build/notarize.zip
  ditto -c -k --keepParent "$APP" "$ZIP"
  echo "ready: $ZIP"
}

case "${1:-}" in
build)
  VERSION=$(git describe --tags --always --dirty)
  mkdir -p build/universal
  for arch in arm64 amd64; do
    GOOS=darwin GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/ocluso/ocluso/internal/cli.Version=$VERSION" \
      -o "build/universal/$arch" ./cmd/ocluso
  done
  lipo -create -output build/universal/ocluso build/universal/arm64 build/universal/amd64
  ARCHS="arm64 x86_64" gui/build-app.sh build/universal/ocluso
  ;;
notarize)
  : "${KEY_ID:?name the notary key in gui/release.env}" "${ISSUER:?and its issuer}"
  codesign --verify --deep --strict "$APP"
  rm -f build/notarize.zip
  ditto -c -k --keepParent "$APP" build/notarize.zip
  ocluso run -t "APPLE_KEY_$KEY_ID" -- xcrun notarytool submit build/notarize.zip \
    --key {} --key-id "$KEY_ID" --issuer "$ISSUER" --wait
  finish
  ;;
finish) finish ;;
*)
  echo "usage: gui/release-app.sh build|notarize|finish" >&2
  exit 2
  ;;
esac

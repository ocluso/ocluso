#!/bin/sh
# Builds the CLI archives of a release into dist/. Run by .github/workflows/release.yml.
#   release/build-cli.sh VERSION OS/ARCH...      e.g. v0.16.0 linux/amd64 linux/arm64
# The darwin archives also hold the Touch ID helper, and are built on a Mac.
# SIGN names a Developer ID certificate for them. The CLI and the helper are signed
# together or not at all: a signed helper answers only a CLI signed by the same team,
# and so does the key holder in the app. Without SIGN both are ad hoc.
set -eu
cd "$(dirname "$0")/.."
VERSION=${1:?which version, such as v0.16.0?}
shift
[ $# -gt 0 ] || { echo "name what to build for: darwin/arm64 linux/amd64 ..." >&2; exit 2; }
mkdir -p dist
# The manual page is made by running ocluso, and so the code of its dependencies. The
# release workflow does that in a job of its own and hands the page over: never here,
# next to the certificate.
if [ ! -f dist/ocluso.1 ]; then
  if [ "${CI:-}" = true ] && [ -n "${SIGN:-}" ]; then
    echo "dist/ocluso.1 is missing, and it is not made in the job that signs: see the job \"manual\" in release.yml" >&2
    exit 1
  fi
  go run ./cmd/ocluso help --man > dist/ocluso.1
fi

team() { codesign -dv "$1" 2>&1 | sed -n 's/^TeamIdentifier=//p'; }

for target; do
  os=${target%/*}; arch=${target#*/}
  name="ocluso_${VERSION#v}_${os}_${arch}"
  out="dist/$name"
  rm -rf "$out"; mkdir -p "$out"
  GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/ocluso/ocluso/internal/cli.Version=$VERSION" \
    -o "$out/ocluso" ./cmd/ocluso
  if [ "$os" = darwin ]; then
    [ -f dist/ocluso-touch-id ] || touchid/build.sh dist/ocluso-touch-id # signs it, with SIGN if set
    install -m 0755 dist/ocluso-touch-id "$out/"
    codesign --force --sign "${SIGN:--}" ${SIGN:+--timestamp} --options runtime --identifier dev.ocluso.cli "$out/ocluso"
    codesign --verify --strict "$out/ocluso" "$out/ocluso-touch-id"
    if [ "$(team "$out/ocluso")" != "$(team "$out/ocluso-touch-id")" ]; then
      echo "$name: ocluso and its Touch ID helper are signed by different teams, so Touch ID keys would not open" >&2
      exit 1
    fi
  fi
  cp LICENSE NOTICE README.md SECURITY.md dist/ocluso.1 "$out/"
  tar -C dist -czf "$out.tar.gz" "$name"
  echo "built $out.tar.gz"
done

#!/bin/sh
# Builds the Touch ID helper for both kinds of Mac.
# Usage: touchid/build.sh [OUTPUT] [extra swiftc options]
# SIGN names the certificate to sign with, if any.
set -eu
cd "$(dirname "$0")/.."
OUT=${1:-build/ocluso-touch-id}
[ $# -eq 0 ] || shift
mkdir -p "$(dirname "$OUT")"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
for arch in arm64 x86_64; do
  swiftc -O "$@" -target "$arch-apple-macos12.0" -o "$T/$arch" touchid/main.swift touchid/window.swift touchid/broker.swift touchid/tie.swift touchid/seal.swift gui/Sources/Brand.swift
done
lipo -create -output "$T/out" "$T/arm64" "$T/x86_64"
# Hardened runtime: other programs can't load code into it or attach to it.
codesign --force --sign "${SIGN:--}" ${SIGN:+--timestamp} --options runtime --identifier dev.ocluso.touch-id "$T/out"
mv "$T/out" "$OUT"
echo "built $OUT"

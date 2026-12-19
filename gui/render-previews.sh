#!/bin/sh
# Renders the previews of the A + C parts (gui/Sources/LanePreviews.swift) to PNGs, light and dark,
# without Xcode. Usage: gui/render-previews.sh [folder], default build/previews.
set -eu
cd "$(dirname "$0")/.."
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
swiftc -parse-as-library -target "$(uname -m)-apple-macos14.0" -o "$T/render" $(ls gui/Sources/*.swift | grep -v /App.swift) gui/PreviewRender/main.swift
"$T/render" "${1:-build/previews}"

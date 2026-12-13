#!/bin/sh
# Builds Ocluso.app (SwiftUI menu-bar app) into ./build. macOS 14+.
# Usage: gui/build-app.sh [path/to/ocluso-cli-to-bundle]
# ARCHS="arm64 x86_64" builds for both kinds of Mac. SIGN names the certificate
# to sign with; without it the app only opens on the Mac it was built on.
set -eu
cd "$(dirname "$0")/.."
OUT=build/Ocluso.app
CLI=${1:-build/ocluso}
rm -rf "$OUT"
mkdir -p "$OUT/Contents/MacOS" "$OUT/Contents/Resources"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
for arch in ${ARCHS:-$(uname -m)}; do
  swiftc -O -parse-as-library -target "$arch-apple-macos14.0" -o "$T/$arch" gui/Sources/*.swift
done
lipo -create -output "$OUT/Contents/MacOS/Ocluso" "$T"/*
cp gui/AppIcon.icns "$OUT/Contents/Resources/"
if [ -x "$CLI" ]; then
  cp "$CLI" "$OUT/Contents/Resources/ocluso"
  touchid/build.sh "$OUT/Contents/Resources/ocluso-touch-id" # must sit next to the CLI
fi
cat > "$OUT/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Ocluso</string>
  <key>CFBundleDisplayName</key><string>Ocluso</string>
  <key>CFBundleIdentifier</key><string>dev.ocluso.app</string>
  <key>CFBundleExecutable</key><string>Ocluso</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.14.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
if [ -n "${SIGN:-}" ]; then
  # What is inside first: signing the app seals it. touchid/build.sh signed the helper.
  [ ! -f "$OUT/Contents/Resources/ocluso" ] ||
    codesign --force --sign "$SIGN" --timestamp --options runtime --identifier dev.ocluso.cli "$OUT/Contents/Resources/ocluso"
  codesign --force --sign "$SIGN" --timestamp --options runtime "$OUT"
  codesign --verify --deep --strict "$OUT"
else
  codesign --force --deep --sign - "$OUT" >/dev/null 2>&1 || echo "warning: ad-hoc codesign failed" >&2
fi
# A build left here would otherwise be what macOS opens for a notification or ocluso:// link,
# next to the copy in /Applications. It is only to be opened on purpose.
LSREG=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
[ -x "$LSREG" ] && "$LSREG" -u "$OUT" >/dev/null 2>&1 || true
echo "built $OUT"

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
  # The key holder (docs/HOLDER.md): needs cgo for the Security framework.
  # Next to the Touch ID helper, which it asks before a held key moves.
  HV=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
  for arch in ${ARCHS:-$(uname -m)}; do
    goarch=$arch; [ "$arch" = x86_64 ] && goarch=amd64
    CGO_ENABLED=1 GOOS=darwin GOARCH=$goarch go build -trimpath -ldflags "-s -w -X main.version=$HV" -o "$T/holder-$arch" ./cmd/ocluso-holder
  done
  lipo -create -output "$OUT/Contents/Resources/ocluso-holder" "$T"/holder-*
  mkdir -p "$OUT/Contents/Library/LaunchAgents"
  # Inside the signed bundle, so nothing in the user's folders says what runs.
  # The app registers it (Settings → Access → Key holder) with SMAppService.
  cat > "$OUT/Contents/Library/LaunchAgents/dev.ocluso.holder.plist" <<HOLDER
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.ocluso.holder</string>
  <key>BundleProgram</key><string>Contents/Resources/ocluso-holder</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ProcessType</key><string>Interactive</string>
  <key>AssociatedBundleIdentifiers</key><array><string>dev.ocluso.app</string></array>
</dict></plist>
HOLDER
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
  <key>CFBundleShortVersionString</key><string>0.15.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
if [ -n "${SIGN:-}" ]; then
  # What is inside first: signing the app seals it. touchid/build.sh signed the helper.
  [ ! -f "$OUT/Contents/Resources/ocluso" ] ||
    codesign --force --sign "$SIGN" --timestamp --options runtime --identifier dev.ocluso.cli "$OUT/Contents/Resources/ocluso"
  # Hardened runtime and no entitlements, so no get-task-allow: nothing can
  # attach to it or load code into it. Its keychain items are tied to this
  # identifier and the team.
  [ ! -f "$OUT/Contents/Resources/ocluso-holder" ] ||
    codesign --force --sign "$SIGN" --timestamp --options runtime --identifier dev.ocluso.holder "$OUT/Contents/Resources/ocluso-holder"
  codesign --force --sign "$SIGN" --timestamp --options runtime "$OUT"
  codesign --verify --deep --strict "$OUT"
else
  # Ad hoc: the holder's keys are tied to this one build.
  [ ! -f "$OUT/Contents/Resources/ocluso-holder" ] ||
    codesign --force --sign - --options runtime --identifier dev.ocluso.holder "$OUT/Contents/Resources/ocluso-holder"
  codesign --force --deep --sign - "$OUT" >/dev/null 2>&1 || echo "warning: ad-hoc codesign failed" >&2
fi
# A build left here would otherwise be what macOS opens for a notification or ocluso:// link,
# next to the copy in /Applications. It is only to be opened on purpose.
LSREG=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
[ -x "$LSREG" ] && "$LSREG" -u "$OUT" >/dev/null 2>&1 || true
echo "built $OUT"

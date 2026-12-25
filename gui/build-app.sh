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
  HV=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)} # VERSION: the tag, in a release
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
# The Vault's installer (gui/VaultHelper): macOS installs it for this app only if each names the other's signature, so
# it is there only in a build signed with a Developer ID, whose name ends in the team: "… (TEAM)".
TEAM=$(printf '%s' "${SIGN:-}" | sed -n 's/^Developer ID Application: .*(\([A-Z0-9]\{10\}\))$/\1/p')
BLESS=
if [ -n "$TEAM" ] && [ -x "$CLI" ]; then
  signed_by() { # the same text as VaultWire.requirement
    echo "identifier &quot;$1&quot; and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = &quot;$TEAM&quot;"
  }
  BLESS="<key>SMPrivilegedExecutables</key><dict><key>dev.ocluso.installer</key><string>$(signed_by dev.ocluso.installer)</string></dict>"
  cat > "$T/installer-info.plist" <<INFO
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>dev.ocluso.installer</string>
  <key>CFBundleName</key><string>Ocluso installer</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>SMAuthorizedClients</key><array><string>$(signed_by dev.ocluso.app)</string></array>
</dict></plist>
INFO
  cat > "$T/installer-launchd.plist" <<LAUNCHD
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.ocluso.installer</string>
  <key>MachServices</key><dict><key>dev.ocluso.installer</key><true/></dict>
  <key>AssociatedBundleIdentifiers</key><array><string>dev.ocluso.app</string></array>
</dict></plist>
LAUNCHD
  for arch in ${ARCHS:-$(uname -m)}; do
    swiftc -O -target "$arch-apple-macos14.0" -o "$T/installer-$arch" gui/VaultHelper/main.swift gui/Sources/VaultWire.swift \
      -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker "$T/installer-info.plist" \
      -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __launchd_plist -Xlinker "$T/installer-launchd.plist"
  done
  mkdir -p "$OUT/Contents/Library/LaunchServices"
  lipo -create -output "$OUT/Contents/Library/LaunchServices/dev.ocluso.installer" $(for arch in ${ARCHS:-$(uname -m)}; do echo "$T/installer-$arch"; done)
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
  <key>CFBundleShortVersionString</key><string>0.16.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHighResolutionCapable</key><true/>
  $BLESS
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
  [ -z "$BLESS" ] ||
    codesign --force --sign "$SIGN" --timestamp --options runtime --identifier dev.ocluso.installer "$OUT/Contents/Library/LaunchServices/dev.ocluso.installer"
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

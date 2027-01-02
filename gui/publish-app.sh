#!/bin/sh
# Puts the notarized app on the GitHub release and in the Homebrew tap, by hand.
# A release does both by itself: .github/workflows/release.yml attaches Ocluso.zip
# with a signed statement of where it was built, and the tap writes its own cask from
# the release (ocluso/homebrew-tap, update.sh). This is for an app made on a Mac with
# `make app-release` (gui/release-app.sh), with a GitHub token:
#   ocluso run -t GITHUB_TOKEN -- gui/publish-app.sh
# It attaches build/Ocluso.zip to the release of the app's version, then writes
# Casks/ocluso-app.rb in ocluso/homebrew-tap, so that
#   brew install --cask ocluso/tap/ocluso-app
# installs the app and links the CLI inside it.
# A zip attached this way has no such statement: gh attestation verify finds nothing
# for it, and the tap takes no cask from it by itself, which is why this writes one.
# Keep the cask below the same as the one in the tap's update.sh.
set -eu
cd "$(dirname "$0")/.."
APP=build/Ocluso.app
VERSION=$("$APP/Contents/Resources/ocluso" --version | awk '{print $NF}')
VERSION=${VERSION#v}
case "$VERSION" in *-*|*dirty*|"") echo "the app says $VERSION: build it on a tag (git checkout vX.Y.Z)" >&2; exit 1 ;; esac
SRC="build/Ocluso_$VERSION.zip"
[ -f "$SRC" ] || { echo "$SRC is missing: run make app-release first" >&2; exit 1; }

# Only an app that Apple accepted, signed by the Developer ID, goes out.
xcrun stapler validate "$APP"
spctl --assess --type execute "$APP"

# The asset has one name in every release, so the website can link to
# releases/latest/download/Ocluso.zip.
ZIP=build/Ocluso.zip
cp "$SRC" "$ZIP"
SHA=$(shasum -a 256 "$ZIP" | awk '{print $1}')
gh release upload "v$VERSION" "$ZIP" --clobber --repo ocluso/ocluso

TAP=$(mktemp -d)
trap 'rm -rf "$TAP"' EXIT
git clone -q https://github.com/ocluso/homebrew-tap.git "$TAP"
mkdir -p "$TAP/Casks"
cat > "$TAP/Casks/ocluso-app.rb" <<EOF
cask "ocluso-app" do
  version "$VERSION"
  sha256 "$SHA"

  url "https://github.com/ocluso/ocluso/releases/download/v#{version}/Ocluso.zip"
  name "Ocluso"
  desc "Menu bar app that keeps API keys out of files, chats and logs"
  homepage "https://ocluso.com/"

  depends_on macos: :sonoma

  app "Ocluso.app"
  # The CLI inside the app, so that the formula is not needed. If it is installed, its CLI stays.
  binary "#{appdir}/Ocluso.app/Contents/Resources/ocluso"

  # ~/.config/ocluso is left alone: it lists the keys in your keychain.
  # Run ocluso teardown before you uninstall.
end
EOF
cd "$TAP"
git add Casks/ocluso-app.rb
if git diff --cached --quiet; then echo "the cask is already at $VERSION"; exit 0; fi
git -c user.name="$(git -C "$OLDPWD" config user.name)" -c user.email="$(git -C "$OLDPWD" config user.email)" \
  commit -q -m "ocluso-app $VERSION"
# The token from ocluso run, handed to git without being printed.
: "${GITHUB_TOKEN:?run it with: ocluso run -t GITHUB_TOKEN -- gui/publish-app.sh}"
git -c credential.helper= -c credential.helper='!f() { echo username=x-access-token; echo "password=$GITHUB_TOKEN"; }; f' \
  push -q origin HEAD:main
echo "published: brew install --cask ocluso/tap/ocluso-app"

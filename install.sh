#!/bin/sh
# Install ocluso (CLI) and, on macOS, Ocluso.app.
#   ./install.sh            # CLI to ~/.local/bin, app to ~/Applications
#   ./install.sh --no-gui   # CLI only (Linux: always CLI only)
# Requires Go >= 1.26.3, or Go >= 1.21 which downloads it automatically (and Xcode Command Line Tools for the app).
set -eu
cd "$(dirname "$0")"
PREFIX=${PREFIX:-$HOME/.local}
GUI=1
[ "${1:-}" = "--no-gui" ] && GUI=0
[ "$(uname -s)" = "Darwin" ] || GUI=0
mkdir -p build "$PREFIX/bin"
VERSION=$(git describe --tags --always 2>/dev/null || echo 0.1.0)
go build -trimpath -ldflags "-s -w -X github.com/ocluso/ocluso/internal/cli.Version=$VERSION -X github.com/ocluso/ocluso/internal/cli.builtBy=source" -o build/ocluso ./cmd/ocluso
install -m 0755 build/ocluso "$PREFIX/bin/ocluso"
echo "installed $PREFIX/bin/ocluso"
if [ "$(uname -s)" = Darwin ]; then
  # For keys added with --touch-id. An existing helper is kept if this fails.
  if command -v swiftc >/dev/null 2>&1 && touchid/build.sh build/ocluso-touch-id >/dev/null; then
    install -m 0755 build/ocluso-touch-id "$PREFIX/bin/ocluso-touch-id"
  else
    echo "swiftc not found: keys can't ask for Touch ID (xcode-select --install)" >&2
  fi
fi
mkdir -p "$PREFIX/share/man/man1" && "$PREFIX/bin/ocluso" help --man > "$PREFIX/share/man/man1/ocluso.1"
if [ "$GUI" = 1 ]; then
  if command -v swiftc >/dev/null 2>&1; then
    gui/build-app.sh build/ocluso
    mkdir -p "$HOME/Applications"
    rm -rf "$HOME/Applications/Ocluso.app"
    cp -R build/Ocluso.app "$HOME/Applications/"
    echo "installed ~/Applications/Ocluso.app"
  else
    echo "swiftc not found: skipping the desktop app (xcode-select --install)" >&2
  fi
fi
"$PREFIX/bin/ocluso" shims sync >/dev/null
case ":$PATH:" in *":$PREFIX/bin:"*) ;; *) echo "note: add $PREFIX/bin to your PATH" ;; esac
cat <<MSG

Next:
  ocluso add GITHUB_TOKEN --for gh,tofu,terraform   # value prompt is hidden
  ocluso setup                                      # lists what it would change, asks, then wires up shell + agents
  open ~/Applications/Ocluso.app                    # macOS menu bar app
MSG

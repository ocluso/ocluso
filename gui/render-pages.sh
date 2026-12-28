#!/bin/sh
# Draws whole pages of the Mac app as pictures, dark, from a made-up Mac (gui/PageRender/Fixture.swift):
# Home, Keys, a key, Agents, a conversation, History, a trace, Break-in, the menu bar panel and the Replace sheet.
#
#   gui/render-pages.sh                  PNGs in build/pages
#   gui/render-pages.sh --site           also writes them as site/app-*.webp (needs cwebp: brew install webp)
#   gui/render-pages.sh [--site] DIR [NAME...]   another folder; only the pictures named (app-main app-keys ...)
#   gui/render-pages.sh DIR first-steps-1-empty first-steps-2-stored first-steps-3-used   Home on a new Mac
#
# Nothing of yours gets into a picture and nothing of yours is touched: the renderer never starts the installed
# ocluso (the fixture answers in its place), and it runs in an empty home folder with an empty environment, so
# it sees no keychain item, no SSH key, no agent's conversations and none of the app's preferences.
set -eu
cd "$(dirname "$0")/.."
site=
if [ "${1:-}" = --site ]; then site=1; shift; fi
out="${1:-build/pages}"
[ $# -gt 0 ] && shift
mkdir -p "$out"
out=$(cd "$out" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
CLANG_MODULE_CACHE_PATH="$T/modules" swiftc -suppress-warnings -parse-as-library -target "$(uname -m)-apple-macos14.0" -o "$T/render" \
	$(ls gui/Sources/*.swift | grep -v /App.swift) gui/PageRender/*.swift
mkdir -p "$T/home/tmp"
: > "$T/home/.ocluso-pictures"
env -i HOME="$T/home" CFFIXED_USER_HOME="$T/home" TMPDIR="$T/home/tmp" PATH=/usr/bin:/bin:/usr/sbin:/sbin SHELL=/bin/zsh LANG=en_US.UTF-8 \
	"$T/render" "$out" "$@"
if [ -n "$site" ]; then
	command -v cwebp >/dev/null || { echo "cwebp is not installed (brew install webp): site/ is left as it was" >&2; exit 1; }
	for f in "$out"/app-*.png; do cwebp -quiet -q 90 -alpha_q 100 "$f" -o "site/$(basename "$f" .png).webp"; done
	ls -l site/app-*.webp
fi

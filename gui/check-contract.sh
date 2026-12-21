#!/bin/sh
# Verifies the GUI's Swift model decodes the CLI's JSON (the GUI<->CLI contract).
set -eu
cd "$(dirname "$0")/.."
T=$(mktemp -d)
CLANG_MODULE_CACHE_PATH="$T/modules"; export CLANG_MODULE_CACHE_PATH
# Everything but the app's own entry point.
swiftc -target "$(uname -m)-apple-macos14.0" -o "$T/contract" $(ls gui/Sources/*.swift | grep -v /App.swift) gui/ContractCheck/*.swift
TW="${OCLUSO:-build/ocluso}"
# An empty home: the real one is none of this script's business.
mkdir "$T/home"; HOME="$T/home" OCLUSO_HOME="$T/home/ocluso" OCLUSO_NO_SYSLOG=1 OCLUSO_OP=/usr/bin/false; export HOME OCLUSO_HOME OCLUSO_NO_SYSLOG OCLUSO_OP
unset XDG_CONFIG_HOME CLAUDE_CONFIG_DIR CODEX_HOME KUBECONFIG ZDOTDIR HISTFILE
"$TW" list --json | "$T/contract"
"$TW" log --json -n 500 | "$T/contract" log
"$T/contract" conversations </dev/null
for r in where integrations sources policy providers; do "$TW" $r --json | "$T/contract" $r; done
# A key for impact to talk about: names only, kept in another manager, so no keychain is touched
# (and an AI agent running this script, which may not add keys, can still check the contract).
if [ ! -e "$OCLUSO_HOME/tokens.json" ]; then
  mkdir -p "$OCLUSO_HOME"
  printf '{"version":1,"settings":{},"tokens":[{"name":"CONTRACT_KEY","provider":"github","store":"vault","from":"vault://secret/data/ci#token","commands":["gh"],"created_at":"2026-12-01T00:00:00Z"}]}\n' >"$OCLUSO_HOME/tokens.json"
  chmod 600 "$OCLUSO_HOME/tokens.json"
fi
"$TW" impact "$("$TW" list --json | sed -n 's/.*"name": *"\([A-Z_0-9]*\)".*/\1/p' | head -1)" --json | "$T/contract" impact
"$TW" log --to --json | "$T/contract" log-to
"$TW" doctor --json | "$T/contract" doctor # exits 1 or 2 when it finds something
ssh-keygen -q -t ed25519 -N "" -f "$T/home/id_test"
if "$TW" keep --find "$T/home" --json >"$T/keep" 2>/dev/null; then "$T/contract" keep <"$T/keep"; else echo "skipped keep: it is not for AI agents"; fi
if "$TW" start --dry-run --json >"$T/start" 2>/dev/null; then "$T/contract" start <"$T/start"; else echo "skipped start: it is not for AI agents"; fi
"$TW" _detect </dev/null | "$T/contract" detect
"$TW" lockdown --json | "$T/contract" lockdown
if "$TW" lockdown codex --dry-run --json >"$T/lockdown" 2>/dev/null; then "$T/contract" lockdown-plan <"$T/lockdown"; else echo "skipped lockdown plan: it is not for AI agents"; fi
if "$TW" _asks >"$T/asks" 2>/dev/null; then "$T/contract" asks <"$T/asks"; else echo "skipped asks: it is not for AI agents"; fi
printf '{"mcpServers":{"a":{"command":"npx"}}}\n' >"$T/home/mcp.json"
if "$TW" view "$T/home/mcp.json" --server a --json >"$T/view" 2>/dev/null; then "$T/contract" view <"$T/view"; else echo "skipped view: it is not for AI agents"; fi
for r in logins protect hacked alerts; do if "$TW" $r --json >"$T/$r" 2>/dev/null; then "$T/contract" $r <"$T/$r"; else echo "skipped $r: it is not for AI agents"; fi; done
if "$TW" decoy list --json >"$T/decoys" 2>/dev/null; then "$T/contract" decoys <"$T/decoys"; else echo "skipped decoys: it is not for AI agents"; fi
if "$TW" decoy plant projects history --dry-run --json >"$T/decoy-plan" 2>/dev/null; then "$T/contract" decoy-plan <"$T/decoy-plan"; else echo "skipped decoy plan: it is not for AI agents"; fi
if "$TW" decoy test >/dev/null 2>&1 && "$TW" alerts --json >"$T/alerts2" 2>/dev/null; then "$T/contract" alerts <"$T/alerts2"; fi
if "$TW" _plain >"$T/plain" 2>/dev/null; then "$T/contract" plain <"$T/plain"; else echo "skipped plain: it is not for AI agents"; fi

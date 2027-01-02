#!/bin/sh
# Verifies the GUI's Swift model decodes the CLI's JSON (the GUI<->CLI contract).
set -eu
cd "$(dirname "$0")/.."
T=$(mktemp -d)
# Text has four sizes and follows the Text size setting (Theme.swift, Font.ui). Only the toolbar is fixed.
if grep -nE 'Text\(("[^"]*"|[A-Za-z0-9_.]*)\)\.font\(\.(ui|mono)\(size: [0-9.]+' gui/Sources/*.swift | grep -vE 'size: (11\.5|13|17|24)[,)]'; then
	echo "FAILED: a text size that is not 11.5, 13, 17 or 24" >&2; exit 1
fi
if grep -nE '\.system\(size: [0-9]' gui/Sources/*.swift | grep -vE '^gui/Sources/(Frame|Layout).swift:'; then
	echo "FAILED: a fixed font size outside the toolbar; use .ui(size:)" >&2; exit 1
fi
# Every text has one of four sizes and every icon one of its own few, wherever on the line the size is said.
if grep -noE '\.(ui|mono)\(size: [0-9.]+' $(ls gui/Sources/*.swift) | grep -vE 'size: (10|11\.5|13|17|24)$'; then
	echo "FAILED: a size that is not 11.5, 13, 17 or 24 (10 for a small icon)" >&2; exit 1
fi
if grep -nE 'size: 10[,)]' gui/Sources/*.swift | grep -vE 'systemName|\.icon\.font'; then
	echo "FAILED: 10 is for a small icon; text is 11.5 at least" >&2; exit 1
fi
if grep -nE '\.tracking\(|\.textCase\(\.uppercase|[tT]itle\.uppercased\(\)|size: (17|24), weight: \.bold' gui/Sources/*.swift; then
	echo "FAILED: letter-spacing of its own, capitals for a label, or a bold heading" >&2; exit 1
fi
# One arrow on in the app, one out of it (Onward), and one sign for trouble.
if grep -nE '"[^"]* (→|\\u\{2192\})"|"exclamationmark\.(triangle|circle(\.fill)?|octagon(\.fill)?)"|"arrow\.up\.forward"' gui/Sources/*.swift; then
	echo "FAILED: an arrow or a warning sign of its own; use Onward or exclamationmark.triangle.fill" >&2; exit 1
fi
# Gaps, corners and edges come from one scale (Layout.swift, docs/DESIGN-SYSTEM.md). An indent over 32 lines something up.
pages=$(ls gui/Sources/*.swift | grep -vE '/(Layout|LanePreviews|LaneFixture|BrandIcons)\.swift')
if grep -nE '\b(HStack|VStack|LazyVStack|LazyVGrid|HStackLayout|VStackLayout|FlowRow|FlowLayout)\(.*spacing: [0-9]+[,)]|GridItem\(.*spacing: [0-9]+[,)]|\.padding\((\.[a-z]+, |\[[^]]*\], )?-?[0-9]+\)' $pages | grep -v '#Preview' |
	grep -E 'spacing: ([1357]|9|1[0134578]|19|2[0-35-9]|3[013-9]|[4-9][0-9])[,)]|padding\((\.[a-z]+, |\[[^]]*\], )?-?([1357]|9|1[0134578]|19|2[0-35-9]|3[01])\)'; then
	echo "FAILED: a gap that is not 2, 4, 6, 8, 12, 16, 24 or 32" >&2; exit 1
fi
if grep -nE 'RoundedRectangle\(cornerRadius: ([4-9]|[1-9][0-9])' $pages; then
	echo "FAILED: a corner of its own; use Palette.mark, .segment, .control or .card" >&2; exit 1
fi
if grep -nE 'Palette\.box, in: Palette\.card|Palette\.card\.fill\(Palette\.box\)' $pages | grep -v '/Settings.swift'; then
	echo "FAILED: a card drawn by hand; use .boxed()" >&2; exit 1
fi
CLANG_MODULE_CACHE_PATH="$T/modules"; export CLANG_MODULE_CACHE_PATH
# Everything but the app's own entry point.
swiftc -target "$(uname -m)-apple-macos14.0" -o "$T/contract" $(ls gui/Sources/*.swift | grep -v /App.swift) gui/ContractCheck/*.swift
TW="${OCLUSO:-build/ocluso}"
# An empty home: the real one is none of this script's business.
mkdir "$T/home"; HOME="$T/home" OCLUSO_HOME="$T/home/ocluso" OCLUSO_NO_SYSLOG=1 OCLUSO_OP=/usr/bin/false; export HOME OCLUSO_HOME OCLUSO_NO_SYSLOG OCLUSO_OP
unset XDG_CONFIG_HOME CLAUDE_CONFIG_DIR CODEX_HOME KUBECONFIG ZDOTDIR HISTFILE
"$TW" list --json | "$T/contract"
"$TW" log --json -n 500 | "$T/contract" log
echo '{"ref":"abcd","summary":"s","why":"w","who":"You","started_by":["zsh","newagent"],"unknown":"newagent","entries":[]}' | "$T/contract" agents
"$T/contract" conversations </dev/null
"$T/contract" alertkinds </dev/null
"$T/contract" breakin </dev/null
"$T/contract" home </dev/null
"$T/contract" earlier </dev/null
"$T/contract" sealed </dev/null
"$T/contract" who </dev/null
"$T/contract" scope </dev/null
"$T/contract" plainfix </dev/null
# Saving Settings > Rules changes no rule the app doesn't know, wherever it is.
mkdir -p "$OCLUSO_HOME"
cat >"$OCLUSO_HOME/rules.toml" <<'RULES'
watch = false

[key.B]
unknown = "deny"
[key.C]
read = "notify"
write = "touch-id 2h"
[provider.github]
admin = "approve"
[key.E]
enabled = true # was false
read = "deny"

# >>> Settings › Rules: edited by the Ocluso app
[[rule]]
who = "agents"
action = "clone"
rate = "7 repos / 10m"
decision = "deny"
then = "pause"
# rule: Changes with D by AI agents are refused.
[[rule]]
keys = ["D"]
class = "write"
who = "agents"
decision = "deny"
[[rule]]
keys = ["D"]
class = "admin"
who = "codex"
decision = "deny"
[[rule]]
keys = ["D"]
class = "admin"
who = "zed"
decision = "deny"
[[rule]]
keys = ["D"]
class = "read"
decision = "deny" # why
[key."A"]
enabled = false
[key."A".agents]
write = "deny"
[key."A".agents.codex]
write = "deny"
[key."A".nobody]
read = "deny"
[key."D"]
admin = "touch-id each"
# <<< Settings › Rules
RULES
"$TW" rules --json >"$T/rules" && "$T/contract" rules <"$T/rules"
"$TW" rules --json | sed 's/"line":[0-9]*,"end":[0-9]*//g; s/"enabled_line":[0-9]*//g; s/"number":[0-9]*//g' | tr '{' '\n' | sort >"$T/after"
sed 's/"line":[0-9]*,"end":[0-9]*//g; s/"enabled_line":[0-9]*//g; s/"number":[0-9]*//g' "$T/rules" | tr '{' '\n' | sort >"$T/before"
[ "$(tr -d ',]}\n' <"$T/before")" = "$(tr -d ',]}\n' <"$T/after")" ] || { echo "RULES FAILED: saving changed what the CLI reads"; diff "$T/before" "$T/after"; exit 1; }
rm "$OCLUSO_HOME/rules.toml"
# Which choice a project's key menu changes: for the variable, for a key, both, one made above, none.
mkdir -p "$T/home/above/p/.git" "$T/home/x/.git"
T1=$(cd "$T/home/x" && pwd -P); T2=$(cd "$T/home/above" && pwd -P)
uses() { # choices, the folder they are in, the folder asked about, what is planned
  rm -f "$OCLUSO_HOME/record.json" # a tokens.json written by hand, as a new install: no record to hold it to
  printf '{"version":1,"settings":{"repos":{"%s":{%s}}},"tokens":[%s]}\n' "$2" "$1" \
    '{"name":"personal","env":["GITHUB_TOKEN"],"commands":["gh"]},{"name":"work","env":["GITHUB_TOKEN"]},{"name":"third","env":["GITHUB_TOKEN"]}' >"$OCLUSO_HOME/tokens.json"
  GOT=$(cd "$3" && "$OCLUSO_CLI" use --json | "$T/contract" uses)
  [ "$GOT" = "$4" ] || { echo "USES FAILED: $1: $GOT"; exit 1; }
}
OCLUSO_CLI=$(cd "$(dirname "$TW")" && pwd)/$(basename "$TW")
uses '"GITHUB_TOKEN":"work"' "$T1" "$T1" 'use GITHUB_TOKEN=third | use GITHUB_TOKEN=personal | use --remove GITHUB_TOKEN'
uses '"personal":"work"' "$T1" "$T1" 'use personal=third | use --remove personal GITHUB_TOKEN=personal | use --remove personal'
uses '"GITHUB_TOKEN":"work","personal":"third"' "$T1" "$T1" 'use --remove personal GITHUB_TOKEN=third | use --remove personal GITHUB_TOKEN=personal | use --remove GITHUB_TOKEN --remove personal'
uses '"GITHUB_TOKEN":"work"' "$T2" "$T2/p" 'use GITHUB_TOKEN=third | use GITHUB_TOKEN=personal | use --remove GITHUB_TOKEN above'
uses '' "$T1" "$T1" 'use GITHUB_TOKEN=third | use GITHUB_TOKEN=personal | nothing'
echo "uses: a project's key menu changes the choice that holds there"
rm "$OCLUSO_HOME/tokens.json"
# The Vault's installer, run as the person here: what it would run as root, and what it refuses.
mkdir "$T/root" && cat >"$T/fake-ocluso" <<'FAKE'
#!/bin/sh
echo "args: $*"
echo "exe: $0"
echo "path: $PATH"
case "$2" in setup | export) echo "stdin: $(cat)" ;; esac
FAKE
chmod +x "$T/fake-ocluso"
"$T/contract" vault "$T/root" "$T/fake-ocluso" </dev/null
# Which program a command name is. Two remembered by hand: with no record to hold the file to, the CLI lists them.
"$TW" programs --json | "$T/contract" programs 0
rm -f "$OCLUSO_HOME/record.json"
printf '{"programs":[{"command":"gh","path":"/opt/homebrew/bin/gh","real":"/opt/homebrew/Cellar/gh/2.83.0/bin/gh","sum":"00","stamp":"1:1:1:1:1","at":"2026-12-01T00:00:00Z"},{"command":"terraform","path":"/usr/local/bin/terraform","real":"/usr/local/bin/terraform","sum":"00","signer":"ABCDE12345/terraform","stamp":"1:1:1:1:1","at":"2026-12-02T00:00:00Z","by_you":true}]}\n' >"$OCLUSO_HOME/programs.json"
"$TW" programs --json | "$T/contract" programs 2
rm -f "$OCLUSO_HOME/programs.json" "$OCLUSO_HOME/record.json"
mkdir -p "$T/A.app/Contents/Library/LaunchAgents" "$T/A.app/Contents/Resources"
"$T/contract" holder "$T/A.app" no </dev/null
touch "$T/A.app/Contents/Library/LaunchAgents/dev.ocluso.holder.plist" "$T/A.app/Contents/Resources/ocluso-holder"
"$T/contract" holder "$T/A.app" yes </dev/null
"$TW" programs --json | "$T/contract" programs
# With the variable set, so that this asks nobody. Under an AI agent it says nothing.
echo '{"on":false,"by_env":true,"current":"0.16.1","by":"cask","command":"brew upgrade --cask ocluso-app"}' | "$T/contract" updates
OCLUSO_NO_UPDATE_CHECK=1 "$TW" _update >"$T/updates"
if [ -s "$T/updates" ]; then "$T/contract" updates <"$T/updates"; else echo "skipped updates: it is not for AI agents"; fi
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
if "$TW" review --json >"$T/review" 2>/dev/null; then "$T/contract" review <"$T/review"; else echo "skipped review: it is not for AI agents"; fi
# Every field of an item, as review --json writes one (cmd_review.go reviewItem).
echo '{"items":[{"id":"scratch-1a2b3c4d","kind":"scratch","what":"Gemini CLI","why":"Gets keys in scratch folders without asking.","last_used":"2026-12-20T10:00:00.5Z","keys":["AWS_ACCESS_KEY_ID"],"count":2,"command":"ocluso lock --scratch --agents","argv":["lock","--scratch","--agents"],"action":"Ask each time"},{"id":"grant-0a0b0c0d","kind":"grant","what":"GITHUB_TOKEN","why":"Open for Codex.","who":"Codex","until":"2026-12-22T12:00:00Z"}],"kept":1,"last_done":"2026-11-18T09:00:00Z","next_review":"2026-12-18T09:00:00Z","due":true,"log_since":"2026-06-01T00:00:00Z"}' | "$T/contract" review
if "$TW" lock --list --json >"$T/lock" 2>/dev/null; then "$T/contract" ask-each <"$T/lock"; else echo "skipped lock --list: it is not for AI agents"; fi
for r in logins protect hacked alerts; do if "$TW" $r --json >"$T/$r" 2>/dev/null; then "$T/contract" $r <"$T/$r"; else echo "skipped $r: it is not for AI agents"; fi; done
if "$TW" decoy list --json >"$T/decoys" 2>/dev/null; then "$T/contract" decoys <"$T/decoys"; else echo "skipped decoys: it is not for AI agents"; fi
if "$TW" decoy plant projects history --dry-run --json >"$T/decoy-plan" 2>/dev/null; then "$T/contract" decoy-plan <"$T/decoy-plan"; else echo "skipped decoy plan: it is not for AI agents"; fi
if "$TW" decoy test >/dev/null 2>&1 && "$TW" alerts --json >"$T/alerts2" 2>/dev/null; then "$T/contract" alerts <"$T/alerts2"; fi
if "$TW" _plain >"$T/plain" 2>/dev/null; then "$T/contract" plain <"$T/plain"; else echo "skipped plain: it is not for AI agents"; fi

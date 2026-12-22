package broker

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"

	"github.com/DeeAjayi/ocluso/internal/keyring"
)

// Where a broker that runs as its own user lives. /var/db survives a restart
// (/var/run does not) and only root can add to it, so a process running as
// the person can neither remove the socket nor put a fake one in its place.
const (
	SystemDir    = "/var/db/ocluso-broker"
	SystemSocket = SystemDir + "/run/broker.sock"
	SystemPolicy = SystemDir + "/broker.json"
)

// InstallPlan describes running the broker as a separate macOS user: the
// boundary in docs/BROKER.md. The steps need administrator rights (create a
// user, create a keychain, load a LaunchDaemon), so ocluso prints a script for
// the user to review and run with sudo; it never performs them itself.
// Creating a user and loading a system daemon are changes only the person
// should make.
type InstallPlan struct {
	Label        string // launchd label, e.g. com.ocluso.broker
	DaemonUser   string // the service account, e.g. _ocluso
	UserHome     string // its home folder
	OwnerUID     int    // the human uid allowed to connect
	SourceExe    string // the ocluso binary to copy
	Exe          string // the root-owned copy the daemon runs
	StateDir     string // root-owned folder for everything below
	Socket       string // control socket, in a folder of the daemon's
	Policy       string // root-owned policy file
	Home         string // the daemon's OCLUSO_HOME: its audit log
	Keychain     string // dedicated keychain file for the daemon
	PasswordFile string // daemon-only file holding the keychain password
	PlistPath    string // where the LaunchDaemon plist is written
	Service      string // keychain service name the items are stored under
	Security     string // the security tool (/usr/bin/security; a fake in tests)
	// Names are the keys the migrate script moves to the broker, or the
	// uninstall script brings back to the login keychain. Only these: a
	// script never touches a key nobody named.
	Names []string
	// KeychainWatch: the install adds the keychain watch, a second
	// LaunchDaemon run as root that follows starts of security, op and
	// secret-tool with eslogger (docs/KEYCHAIN_WATCH.md). Off unless asked
	// for. Update and uninstall look for it themselves.
	KeychainWatch bool
	WatchLabel    string // its launchd label
	WatchExe      string // its own root-owned copy of ocluso: the one that gets Full Disk Access
	WatchDir      string // root-owned folder: what it found, and its status
	WatchPlist    string // its LaunchDaemon
	Eslogger      string // /usr/bin/eslogger
}

// DefaultPlan fills in the conventional paths for a daemon user named user,
// a human owner uid, and the ocluso binary at exe.
func DefaultPlan(user string, ownerUID int, exe string) InstallPlan {
	home := "/Users/" + user
	return InstallPlan{
		Label:        "com.ocluso.broker",
		DaemonUser:   user,
		UserHome:     home,
		OwnerUID:     ownerUID,
		SourceExe:    exe,
		Exe:          "/Library/PrivilegedHelperTools/com.ocluso.broker",
		StateDir:     SystemDir,
		Socket:       SystemSocket,
		Policy:       SystemPolicy,
		Home:         SystemDir + "/home",
		Keychain:     home + "/Library/Keychains/ocluso.keychain-db",
		PasswordFile: home + "/.ocluso-keychain-pw",
		PlistPath:    "/Library/LaunchDaemons/com.ocluso.broker.plist",
		Service:      "ocluso",
		Security:     "/usr/bin/security",
		WatchLabel:   "com.ocluso.keychain-watch",
		WatchExe:     "/Library/PrivilegedHelperTools/com.ocluso.keychain-watch",
		WatchDir:     "/var/db/ocluso-watch",
		WatchPlist:   "/Library/LaunchDaemons/com.ocluso.keychain-watch.plist",
		Eslogger:     "/usr/bin/eslogger",
	}
}

var (
	userRe  = regexp.MustCompile(`^_?[a-z][a-z0-9_-]{0,30}$`)
	labelRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// Validate refuses a plan whose values would not survive being written into a
// shell script, a property list and a `security -i` command line.
func (p InstallPlan) Validate() error {
	if !userRe.MatchString(p.DaemonUser) {
		return fmt.Errorf("%q is not a usable account name (lowercase letters, digits, _ and -)", p.DaemonUser)
	}
	if !labelRe.MatchString(p.Label) || !labelRe.MatchString(p.Service) || !labelRe.MatchString(p.WatchLabel) {
		return errors.New("the launchd label and keychain service may hold only letters, digits, '.', '_' and '-'")
	}
	if p.OwnerUID <= 0 {
		return errors.New("the broker is for a person's account, not root: run this as yourself, without sudo")
	}
	for _, n := range p.Names {
		if err := keyring.ValidateName(n); err != nil || strings.HasPrefix(n, "-") {
			return fmt.Errorf("%q can't be used in the script: not a key name", n)
		}
	}
	for _, path := range []string{p.UserHome, p.SourceExe, p.Exe, p.StateDir, p.Socket, p.Policy, p.Home, p.Keychain, p.PasswordFile, p.PlistPath, p.Security,
		p.WatchExe, p.WatchDir, p.WatchPlist, p.Eslogger} {
		if !filepath.IsAbs(path) || strings.ContainsFunc(path, func(r rune) bool { return r < ' ' || r == 0x7f || r == '"' || r == '\\' }) {
			return fmt.Errorf("%q can't be used in the install script: it must be a full path without quotes or backslashes", path)
		}
	}
	return nil
}

// shq quotes s for sh.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

var funcs = template.FuncMap{"sh": shq, "xml": xmlText, "dir": filepath.Dir, "words": words}

// words is one shell word holding names separated by spaces, for an unquoted
// "for NAME in $NAMES". Validate allows only key names (letters, digits, '_',
// '.', '-'), so splitting it gives back exactly the names.
func words(names []string) string { return shq(strings.Join(names, " ")) }

func render(t *template.Template, p InstallPlan) string {
	var b strings.Builder
	_ = t.Execute(&b, p)
	return b.String()
}

var plistTmpl = template.Must(template.New("plist").Funcs(funcs).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{{xml .Label}}</string>
  <key>UserName</key><string>{{xml .DaemonUser}}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{xml .Exe}}</string>
    <string>broker</string>
    <string>serve</string>
    <string>--socket</string><string>{{xml .Socket}}</string>
    <string>--owner</string><string>{{.OwnerUID}}</string>
    <string>--policy</string><string>{{xml .Policy}}</string>
    <string>--keychain</string><string>{{xml .Keychain}}</string>
    <string>--keychain-password-file</string><string>{{xml .PasswordFile}}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key><string>{{xml .UserHome}}</string>
    <key>OCLUSO_HOME</key><string>{{xml .Home}}</string>
  </dict>
  <key>StandardErrorPath</key><string>{{xml .Home}}/broker.log</string>
  <key>KeepAlive</key><true/>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
`))

// Plist is the LaunchDaemon that runs the broker as the daemon user.
func (p InstallPlan) Plist() string { return render(plistTmpl, p) }

// The keychain watch's LaunchDaemon: root, no UserName, as eslogger needs.
// It starts eslogger itself (not sh -c 'eslogger | ocluso': then the shell
// would be the program that needs Full Disk Access). Its copy of ocluso and
// the broker's are trusted by their path, which only root can change; the
// person's own ocluso only when its log backs a read up (eswatch.Trust).
var watchPlistTmpl = template.Must(template.New("watch").Funcs(funcs).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{{xml .WatchLabel}}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{xml .WatchExe}}</string>
    <string>_keychain-watch</string>
    <string>--eslogger</string><string>{{xml .Eslogger}}</string>
    <string>--spool</string><string>{{xml .WatchDir}}/keychain-reads.jsonl</string>
    <string>--status</string><string>{{xml .WatchDir}}/status.json</string>
    <string>--vault</string><string>{{xml .PlistPath}}</string>
    <string>--ocluso-path</string><string>{{xml .Exe}}</string>
    <string>--ocluso-path</string><string>{{xml .SourceExe}}</string>
    <string>--service</string><string>{{xml .Service}}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key><string>/var/root</string>
    <key>OCLUSO_HOME</key><string>{{xml .WatchDir}}/home</string>
  </dict>
  <key>StandardErrorPath</key><string>{{xml .WatchDir}}/watch.log</string>
  <key>KeepAlive</key><true/>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
`))

// WatchPlistText is the LaunchDaemon of the keychain watch.
func (p InstallPlan) WatchPlistText() string { return render(watchPlistTmpl, p) }

// vars is the head every script shares: each value quoted once, here.
const vars = `SVC={{sh .DaemonUser}}
HOMEDIR={{sh .UserHome}}
SRC={{sh .SourceExe}}
EXE={{sh .Exe}}
STATE={{sh .StateDir}}
SOCKET={{sh .Socket}}
POLICY={{sh .Policy}}
DATA={{sh .Home}}
KEYCHAIN={{sh .Keychain}}
PWFILE={{sh .PasswordFile}}
PLIST={{sh .PlistPath}}
LABEL={{sh .Label}}
SERVICE={{sh .Service}}
SECURITY={{sh .Security}}
OCLUSO={{sh .SourceExe}}
NAMES={{words .Names}}
WLABEL={{sh .WatchLabel}}
WEXE={{sh .WatchExe}}
WDIR={{sh .WatchDir}}
WPLIST={{sh .WatchPlist}}
`

var installTmpl = template.Must(template.New("install").Funcs(funcs).Parse(`#!/bin/sh
# ocluso broker: run the daemon as its own user. Run with sudo; review first.
#
# It creates the account {{.DaemonUser}}, a copy of ocluso only root can
# replace, a keychain only that account can read, an empty policy and a
# LaunchDaemon. Afterwards:
#   sudo nano {{.Policy}}     # which key may reach which host
#   ocluso broker migrate     # prints the script that copies your keys in
set -eu

` + vars + `
if [ "$(id -u)" != 0 ]; then echo "run this with sudo" >&2; exit 1; fi

echo "== user: the account $SVC"
# 1. The account: hidden, no shell. Its home is closed to everyone else.
if ! dscl . -read "/Users/$SVC" >/dev/null 2>&1; then
  sysadminctl -addUser "$SVC" -fullName "ocluso broker" -home "$HOMEDIR" -shell /usr/bin/false
  dscl . -create "/Users/$SVC" IsHidden 1
fi
# Nobody signs in as it: no password at all, not an empty one.
dscl . -delete "/Users/$SVC" AuthenticationAuthority 2>/dev/null || true
dscl . -delete "/Users/$SVC" ShadowHashData 2>/dev/null || true
dscl . -create "/Users/$SVC" Password '*'
if dscl . -authonly "$SVC" '' 2>/dev/null; then echo "$SVC can sign in without a password: stopped" >&2; exit 1; fi
install -d -o "$SVC" -g staff -m 700 "$HOMEDIR" "$HOMEDIR/Library" "$HOMEDIR/Library/Keychains"

echo "== files: ocluso's own copy and the daemon's folders"
# 2. A copy of ocluso that only root can replace. The daemon runs this one:
#    the copy in your own folders could be swapped by anything running as you.
#    Run this script again after you update ocluso.
install -d -o root -g wheel -m 755 "$(dirname "$EXE")"
install -o root -g wheel -m 755 "$SRC" "$EXE"

# 3. Where the daemon keeps things. The policy is root's: neither you nor the
#    daemon can widen it without sudo.
install -d -o root -g wheel -m 755 "$STATE"
install -d -o "$SVC" -g wheel -m 755 "$(dirname "$SOCKET")"
install -d -o "$SVC" -g wheel -m 700 "$DATA"
if [ ! -f "$POLICY" ]; then printf '{"tokens": {}}\n' > "$POLICY"; fi
chown root:wheel "$POLICY"
chmod 644 "$POLICY"

echo "== keychain: the daemon's keychain"
# 4. A random keychain password in a file only the daemon user can read.
if [ ! -f "$PWFILE" ]; then (umask 077; openssl rand -hex 32 > "$PWFILE"); fi
chown "$SVC" "$PWFILE"
chmod 600 "$PWFILE"

# 5. The keychain, created as the daemon user. The password goes to
#    "security -i" on stdin (printf is part of the shell), never on a command
#    line, where every user of this Mac could read it with ps.
if [ ! -f "$KEYCHAIN" ]; then
  printf 'create-keychain -p %s "%s"\n' "$(cat "$PWFILE")" "$KEYCHAIN" | sudo -H -u "$SVC" "$SECURITY" -i >/dev/null
  if [ ! -f "$KEYCHAIN" ]; then echo "could not create $KEYCHAIN" >&2; exit 1; fi
fi
sudo -H -u "$SVC" "$SECURITY" set-keychain-settings "$KEYCHAIN"   # no auto-lock timeout

echo "== daemon: the LaunchDaemon"
# 6. The LaunchDaemon, owned by root.
cat > "$PLIST" <<'OCLUSO_PLIST'
{{.Plist}}OCLUSO_PLIST
chown root:wheel "$PLIST"
chmod 644 "$PLIST"
launchctl bootout "system/$LABEL" 2>/dev/null || true
launchctl bootstrap system "$PLIST"
{{if .KeychainWatch}}
echo "keychain watch: a second LaunchDaemon, as root"
# 7. The keychain watch (docs/KEYCHAIN_WATCH.md): it follows every start of
#    security, op and secret-tool with eslogger, and tells you of the reads
#    ocluso didn't make. It only tells; it never stops anything. Its own copy
#    of ocluso, root's: that one alone gets Full Disk Access, not the broker.
install -o root -g wheel -m 755 "$SRC" "$WEXE"
install -d -o root -g wheel -m 755 "$WDIR"
cat > "$WPLIST" <<'OCLUSO_PLIST'
{{.WatchPlistText}}OCLUSO_PLIST
chown root:wheel "$WPLIST"
chmod 644 "$WPLIST"
launchctl bootout "system/$WLABEL" 2>/dev/null || true
launchctl bootstrap system "$WPLIST"
echo "keychain watch installed. It reads nothing until an administrator gives it Full Disk Access:"
echo "  System Settings > Privacy & Security > Full Disk Access, +, Cmd-Shift-G, $WEXE"
echo "  then: sudo launchctl kickstart -k system/$WLABEL, and ocluso broker status"
{{end}}
echo "broker installed: socket $SOCKET, for uid {{.OwnerUID}}"
echo "next: sudo nano $POLICY, then: ocluso broker migrate"
`))

// Script is a reviewable shell script that performs the privileged setup. It
// can be run again (after an update of ocluso, say). The user runs it with
// sudo; ocluso does not.
func (p InstallPlan) Script() string { return render(installTmpl, p) }

var updateTmpl = template.Must(template.New("update").Funcs(funcs).Parse(`#!/bin/sh
# ocluso broker: give the daemon this version of ocluso. Run with sudo; review
# first. An update of ocluso doesn't reach the daemon: it runs its own copy,
# which only root can replace, so that nothing running as you can swap it.
# This replaces that copy with {{.SourceExe}} and restarts the daemon. Keys,
# keychain and policy stay as they are.
set -eu

` + vars + `
if [ "$(id -u)" != 0 ]; then echo "run this with sudo" >&2; exit 1; fi
if [ ! -f "$PLIST" ]; then echo "no broker is installed here (no $PLIST): ocluso broker install" >&2; exit 1; fi
install -o root -g wheel -m 755 "$SRC" "$EXE"
launchctl kickstart -k "system/$LABEL"
if [ -f "$WPLIST" ]; then
  # The keychain watch's copy too. A Full Disk Access grant for a build that
  # isn't Developer ID signed is for that build only: give it again after this.
  install -o root -g wheel -m 755 "$SRC" "$WEXE"
  launchctl kickstart -k "system/$WLABEL"
  echo "keychain watch updated. If ocluso broker status says it has no Full Disk Access, give it again: $WEXE"
fi
echo "broker updated and restarted: ocluso broker status"
`))

// UpdateScript replaces the daemon's copy of ocluso with SourceExe and
// restarts it. The user runs it with sudo.
func (p InstallPlan) UpdateScript() string { return render(updateTmpl, p) }

var migrateTmpl = template.Must(template.New("migrate").Funcs(funcs).Parse(`#!/bin/sh
# ocluso broker: move the keys named below into the daemon's keychain. Run as
# yourself. Review first.
#
# For each key: its value is read from your login keychain and handed on
# stdin, never on a command line, to the daemon's side, which runs once with
# sudo (one password prompt for all the keys). There, as root, it reads the
# daemon's keychain password itself, writes the key into the daemon's
# keychain as {{.DaemonUser}} and checks that it is there. Only then is your
# copy removed ("ocluso broker handover", which first asks the broker whether
# it holds the key), so that programs running as you can no longer read it.
# A key that fails any step stays where it was. Keys not named here are not
# touched.
set -eu

` + vars + `
if [ "$(id -u)" = 0 ]; then echo "run this as yourself, not with sudo" >&2; exit 1; fi

# The daemon's side, run as root. Reads "NAME HEX" lines, answers "ok NAME".
DAEMON_SIDE=$(cat <<'OCLUSO_ROOT'
` + vars + `
` + daemonSideBody + `OCLUSO_ROOT
)

RESULTS=$(
  for NAME in $NAMES; do
    if VALUE=$("$SECURITY" find-generic-password -s "$SERVICE" -a "$NAME" -w 2>/dev/null); then
      printf '%s %s\n' "$NAME" "$(printf %s "$VALUE" | xxd -p | tr -d '\n')"
    else
      echo "skipped $NAME (not in your login keychain)" >&2
    fi
    unset VALUE
  done | sudo /bin/sh -c "$DAEMON_SIDE"
) || true

FAILED=0
for NAME in $NAMES; do
  if ! printf '%s\n' "$RESULTS" | grep -qxF "ok $NAME"; then
    echo "FAILED $NAME: not in the daemon's keychain; left where it was" >&2
    FAILED=1
    continue
  fi
  # Asks the broker whether it holds the key, then removes your copy.
  if "$OCLUSO" broker handover "$NAME"; then
    echo "moved $NAME"
  else
    echo "FAILED $NAME: copied, but your copy was kept (see above)" >&2
    FAILED=1
  fi
done
exit $FAILED
`))

// MigrateScript moves the keys in Names from the user's login keychain into
// the daemon's dedicated keychain. Values are read by the user (their login
// keychain) and written as the daemon user over stdin (never on argv); the
// login keychain's copy goes only once the broker says it holds the key. The
// user runs it; ocluso does not touch the daemon keychain itself.
func (p InstallPlan) MigrateScript() string { return render(migrateTmpl, p) }

var uninstallTmpl = template.Must(template.New("uninstall").Funcs(funcs).Parse(`#!/bin/sh
# ocluso broker: bring your keys back, then remove the daemon. Run as yourself.
# Review first. It asks for your password twice: once to read the keys, once
# to remove the daemon.
#
# First, every key in the daemon's keychain is read, as root, and handed to
# "ocluso broker restore" on stdin, which puts it back in your login keychain:
# the keys ocluso knows moved (named below), and any other that is there. Only
# if every one came back is the daemon removed, with its keychain; the part
# that removes it looks again, and stops if a key is left. If one fails,
# nothing is removed.
set -u

` + vars + `
if [ "$(id -u)" = 0 ]; then echo "run this as yourself, not with sudo: the keys go back to your login keychain" >&2; exit 1; fi

# Run as root: prints "NAME HEX" for each key the daemon's keychain has.
DAEMON_READ=$(cat <<'OCLUSO_ROOT'
` + vars + `
` + daemonReadBody + `OCLUSO_ROOT
)

# Run as root, and only once every key is back: those are its arguments.
DAEMON_REMOVE=$(cat <<'OCLUSO_ROOT'
` + vars + `
NAMES="$*"
` + daemonRemoveBody + `OCLUSO_ROOT
)

FAILED=0
BACK=
VALUES=$(sudo /bin/sh -c "$DAEMON_READ") || exit 1
STORED=$(printf '%s\n' "$VALUES" | awk '{ print $1 }')
for NAME in $STORED; do
  HEX=$(printf '%s\n' "$VALUES" | awk -v n="$NAME" '$1 == n { print $2; exit }')
  if [ -n "$HEX" ] && printf %s "$HEX" | xxd -r -p | "$OCLUSO" broker restore "$NAME"; then
    echo "brought back $NAME"
    BACK="$BACK $NAME"
  else
    echo "FAILED $NAME: still only in the daemon's keychain" >&2
    FAILED=1
  fi
  unset HEX
done
unset VALUES
for NAME in $NAMES; do
  printf '%s\n' "$STORED" | grep -qxF "$NAME" && continue
  case " ${WITHOUT:-} " in (*" $NAME "*) echo "going on without $NAME, which has no value"; continue;; esac
  echo "FAILED $NAME: the daemon's keychain has no value for it, so it can't come back. To go on without it, run this script with WITHOUT=\"$NAME\" in its environment" >&2
  FAILED=1
done
if [ "$FAILED" != 0 ]; then
  echo "Nothing was removed, so no key is lost. Fix the above and run this again." >&2
  exit 1
fi

sudo /bin/sh -c "$DAEMON_REMOVE" remove $BACK || exit 1

echo "broker daemon removed. Left in place: the policy and audit log in $STATE, what a keychain watch found in $WDIR,"
echo "and the account $SVC with its home. Remove them yourself if you want:"
echo "  sudo rm -r $STATE && sudo sysadminctl -deleteUser $SVC"
`))

// UninstallScript reverses Script. The user runs it with sudo.
func (p InstallPlan) UninstallScript() string { return render(uninstallTmpl, p) }

// The root parts of the migrate and uninstall scripts. Each runs as root,
// after the shared names (vars). The app's install runs them too, through
// Setup, ReadKeys and Remove: one copy of what root does.

// daemonSideBody reads "NAME HEX" lines and answers "ok NAME" for each key
// that is then in the daemon's keychain.
const daemonSideBody = `PW=$(cat "$PWFILE") || exit 1
while read -r NAME HEX; do
  printf 'unlock-keychain -p %s "%s"\nadd-generic-password -U -s %s -a %s -l "ocluso: %s" -X %s "%s"\n' \
    "$PW" "$KEYCHAIN" "$SERVICE" "$NAME" "$NAME" "$HEX" "$KEYCHAIN" | sudo -H -u "$SVC" "$SECURITY" -i >/dev/null 2>&1 || true
  # "security -i" reports success even when a command in it failed: look.
  if sudo -H -u "$SVC" "$SECURITY" find-generic-password -s "$SERVICE" -a "$NAME" "$KEYCHAIN" >/dev/null 2>&1; then
    echo "ok $NAME"
  fi
done
`

// daemonStored is the shell function stored: the names in the daemon's
// keychain, a line each, from the keychain itself. ocluso's own list of keys
// and the policy can both be behind it. "-" is an item without a name a key
// can have. It asks for attributes only, never a value. Fails if the keychain
// is there and can't be listed.
const daemonStored = `stored() {
  [ -e "$KEYCHAIN" ] || return 0
  if [ -f "$PWFILE" ]; then
    printf 'unlock-keychain -p %s "%s"\n' "$(cat "$PWFILE")" "$KEYCHAIN" | sudo -H -u "$SVC" "$SECURITY" -i >/dev/null 2>&1
  fi
  DUMP=$(sudo -H -u "$SVC" "$SECURITY" dump-keychain "$KEYCHAIN" 2>/dev/null) || return 1
  printf '%s\n' "$DUMP" | awk '
    function out() { if (open) print (name == "" ? "-" : name) }
    /^class: / { out(); open = 1; name = "" }
    /^ *"acct"<blob>="/ { v = $0; sub(/^ *"acct"<blob>="/, "", v); sub(/"$/, "", v); if (v ~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/) name = v }
    END { out() }'
}
`

// daemonReadBody prints "NAME HEX" for each key the daemon's keychain has,
// also one nobody asked for: whoever takes the daemon down must know them all.
const daemonReadBody = daemonStored + `LIST=$(stored) || { echo "the keychain of the daemon could not be listed" >&2; exit 1; }
for NAME in $LIST; do
  [ "$NAME" != - ] || continue
  if VALUE=$(sudo -H -u "$SVC" "$SECURITY" find-generic-password -w -s "$SERVICE" -a "$NAME" "$KEYCHAIN" 2>/dev/null); then
    printf '%s %s\n' "$NAME" "$(printf %s "$VALUE" | xxd -p | tr -d '\n')"
  fi
  unset VALUE
done
`

// daemonRemoveBody removes the daemon and its keychain, unless the keychain
// holds a key that isn't in $NAMES, the keys that are safely back. It checks
// twice: by the list, and then, with the named keys taken out, that nothing at
// all is left (44 is "no such item"). Any other answer stops it. These
// bodies are also in $(cat <<...) in the uninstall script, where macOS's sh
// trips over a lone ) or quote, so they have none.
const daemonRemoveBody = daemonStored + `LIST=$(stored) || { echo "the keychain of the daemon could not be listed, so nothing was removed" >&2; exit 1; }
LEFT=
for NAME in $LIST; do
  case " $NAMES " in (*" $NAME "*) continue;; esac
  if [ "$NAME" = - ]; then LEFT="$LEFT (one without a name)"; else LEFT="$LEFT $NAME"; fi
done
if [ -n "$LEFT" ]; then echo "not back yet, so nothing was removed:$LEFT" >&2; exit 1; fi
if [ -e "$KEYCHAIN" ]; then
  for NAME in $NAMES; do
    sudo -H -u "$SVC" "$SECURITY" delete-generic-password -s "$SERVICE" -a "$NAME" "$KEYCHAIN" >/dev/null 2>&1 || true
  done
  sudo -H -u "$SVC" "$SECURITY" find-generic-password "$KEYCHAIN" >/dev/null 2>&1
  if [ $? -ne 44 ]; then echo "the keychain of the daemon still holds something, so the daemon stays" >&2; exit 1; fi
fi
launchctl bootout "system/$LABEL" 2>/dev/null || true
launchctl bootout "system/$WLABEL" 2>/dev/null || true
rm -f "$PLIST" "$EXE" "$SOCKET" "$(dirname "$SOCKET")"/gh-*.sock "$WPLIST" "$WEXE" "$WDIR/status.json"
sudo -H -u "$SVC" "$SECURITY" delete-keychain "$KEYCHAIN" 2>/dev/null || true
rm -f "$KEYCHAIN" "$PWFILE"
`

var (
	daemonSideTmpl   = template.Must(template.New("side").Funcs(funcs).Parse("set -u\n" + vars + daemonSideBody))
	daemonReadTmpl   = template.Must(template.New("read").Funcs(funcs).Parse("set -u\n" + vars + daemonReadBody))
	daemonRemoveTmpl = template.Must(template.New("remove").Funcs(funcs).Parse("set -u\n" + vars + daemonRemoveBody))
)

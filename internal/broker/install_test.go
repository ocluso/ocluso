package broker

import (
	"encoding/xml"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func TestInstallPlan(t *testing.T) {
	p := DefaultPlan("_ocluso", 501, "/usr/local/bin/ocluso")
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}

	plist := p.Plist()
	for _, want := range []string{
		"<key>UserName</key><string>_ocluso</string>",
		"<string>" + p.Exe + "</string>",
		"<string>broker</string>",
		"<string>serve</string>",
		"<string>--owner</string><string>501</string>",
		"<string>--policy</string><string>" + p.Policy + "</string>",
		"<string>--keychain</string>",
		"<key>OCLUSO_HOME</key><string>" + p.Home + "</string>",
		p.Socket,
		p.Keychain,
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("plist missing %q:\n%s", want, plist)
		}
	}
	// The daemon must not run the copy in the person's folders: anything
	// running as them could replace it, and with it the daemon.
	if strings.Contains(plist, "/usr/local/bin/ocluso") {
		t.Error("the LaunchDaemon runs the user's own copy of ocluso")
	}

	script := p.Script()
	for _, want := range []string{
		"sysadminctl -addUser",
		"create-keychain",
		`install -o root -g wheel -m 755 "$SRC" "$EXE"`,
		"launchctl bootstrap system",
		p.PlistPath,
		p.PasswordFile,
		p.Policy,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install script missing %q", want)
		}
	}
	// The install script must embed the exact plist it loads.
	if !strings.Contains(script, plist) {
		t.Error("install script does not embed the plist")
	}

	p.Names = []string{"BROKER_TEST", "OTHER.KEY"}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	un := p.UninstallScript()
	for _, want := range []string{"bootout", "delete-keychain", `"$OCLUSO" broker restore "$NAME"`, "NAMES='BROKER_TEST OTHER.KEY'", "Nothing was removed"} {
		if !strings.Contains(un, want) {
			t.Errorf("uninstall script missing %q:\n%s", want, un)
		}
	}
	// Keys come back before anything is deleted, and a failure stops it.
	if strings.Index(un, "broker restore") > strings.Index(un, "delete-keychain") || !strings.Contains(un, `if [ "$FAILED" != 0 ]; then`) {
		t.Error("the uninstall script deletes the daemon's keychain before every key is back")
	}
	m := p.MigrateScript()
	for _, want := range []string{"NAMES='BROKER_TEST OTHER.KEY'", "sudo -H -u", `"$OCLUSO" broker handover "$NAME"`, "OCLUSO='/usr/local/bin/ocluso'"} {
		if !strings.Contains(m, want) {
			t.Errorf("migrate script missing %q:\n%s", want, m)
		}
	}
	// Values come from ocluso, which opens encrypted ones: never from security.
	if !strings.Contains(m, `"$OCLUSO" broker export --lines $NAMES`) || strings.Contains(m, `-a "$NAME" -w`) {
		t.Error("the migrate script reads values with security, which gives encrypted ones as they are")
	}
	// Every key, not only the ones named: what the old script did, and must not.
	if strings.Contains(m, "list --quiet") {
		t.Error("the migrate script goes through every key")
	}
	// The copy here goes only after the daemon's keychain is checked.
	if strings.Index(m, "find-generic-password -s \"$SERVICE\" -a \"$NAME\" \"$KEYCHAIN\"") > strings.Index(m, `"$OCLUSO" broker handover`) {
		t.Error("handover before the daemon's copy is checked")
	}
}

// An update replaces only the daemon's copy of ocluso and restarts it.
func TestUpdateScript(t *testing.T) {
	p := DefaultPlan("_ocluso", 501, "/opt/homebrew/bin/ocluso")
	u := p.UpdateScript()
	for _, want := range []string{`install -o root -g wheel -m 755 "$SRC" "$EXE"`, `launchctl kickstart -k "system/$LABEL"`, `"$(id -u)" != 0`, "SRC='/opt/homebrew/bin/ocluso'"} {
		if !strings.Contains(u, want) {
			t.Errorf("update script missing %q:\n%s", want, u)
		}
	}
	body := u[strings.Index(u, `if [ "$(id -u)"`):] // what runs, after the shared names
	for _, never := range []string{"KEYCHAIN", "sysadminctl", "POLICY", "rm "} {
		if strings.Contains(body, never) {
			t.Errorf("update script touches %q:\n%s", never, body)
		}
	}
}

// A script's names are key names, nothing a shell could take for more.
func TestPlanNames(t *testing.T) {
	for _, bad := range []string{"a b", "$(rm -rf ~)", "-rf", "a;b", ""} {
		p := DefaultPlan("_ocluso", 501, "/x")
		p.Names = []string{bad}
		if p.Validate() == nil {
			t.Errorf("Validate accepted the name %q", bad)
		}
	}
}

// A keychain password or a key on a command line can be read by every user of
// the machine with ps. They may only ever travel on stdin.
func TestScriptsKeepSecretsOffCommandLines(t *testing.T) {
	p := DefaultPlan("_ocluso", 501, "/usr/local/bin/ocluso")
	onArgv := regexp.MustCompile(`(?i)security"? +[a-z-]+ .*(-p|-w|-X) +"?\$`)
	for name, s := range map[string]string{"install": p.Script(), "update": p.UpdateScript(), "migrate": p.MigrateScript(), "uninstall": p.UninstallScript()} {
		for _, line := range strings.Split(s, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if onArgv.MatchString(line) {
				t.Errorf("%s script passes a secret as an argument: %s", name, line)
			}
		}
	}
}

func TestScriptsAreValidShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	// Names that would break out of an unquoted assignment.
	p := DefaultPlan("_ocluso", 501, "/Users/o'brien/My Apps/ocluso & co")
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Names = []string{"A", "B_2"}
	for name, s := range map[string]string{"install": p.Script(), "update": p.UpdateScript(), "migrate": p.MigrateScript(), "uninstall": p.UninstallScript()} {
		cmd := exec.Command(sh, "-n")
		cmd.Stdin = strings.NewReader(s)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s script is not valid sh: %v\n%s", name, err, out)
		}
	}
	if !strings.Contains(p.Script(), `SRC='/Users/o'\''brien/My Apps/ocluso & co'`) {
		t.Error("the path is not quoted for sh")
	}
	// And the plist stays XML whatever is in a path.
	p.Socket = "/var/db/a<b>&c/broker.sock"
	dec := xml.NewDecoder(strings.NewReader(p.Plist()))
	for {
		if _, err := dec.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("plist is not XML: %v\n%s", err, p.Plist())
		}
	}
}

func TestPlanValidate(t *testing.T) {
	bad := []InstallPlan{
		DefaultPlan("_ocluso; rm -rf /", 501, "/x"),
		DefaultPlan("", 501, "/x"),
		DefaultPlan("Root", 501, "/x"),
		DefaultPlan("_ocluso", 0, "/x"),       // sudo ocluso broker install: the owner would be root
		DefaultPlan("_ocluso", 501, "ocluso"), // not a full path
		DefaultPlan("_ocluso", 501, "/a\"b"),
		DefaultPlan("_ocluso", 501, "/a\nb"),
	}
	for _, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("Validate accepted user %q, uid %d, exe %q", p.DaemonUser, p.OwnerUID, p.SourceExe)
		}
	}
}

func TestDefaultPlanPaths(t *testing.T) {
	p := DefaultPlan("_ocluso", 501, "/x")
	if !strings.HasPrefix(p.Keychain, "/Users/_ocluso/Library/Keychains/") {
		t.Errorf("keychain path: %s", p.Keychain)
	}
	if p.OwnerUID != 501 {
		t.Errorf("owner: %d", p.OwnerUID)
	}
	if p.Socket != SystemSocket || p.Policy != SystemPolicy {
		t.Errorf("socket %s, policy %s", p.Socket, p.Policy)
	}
}

// The keychain watch is in the install only when asked for: a second
// LaunchDaemon, run as root, with its own copy of ocluso. Update and
// uninstall look for it themselves.
func TestKeychainWatchPlan(t *testing.T) {
	p := DefaultPlan("_ocluso", 501, "/usr/local/bin/ocluso")
	if s := p.Script(); strings.Contains(s, `"$WEXE"`) || strings.Contains(s, "eslogger") {
		t.Error("the watch is in the install without --keychain-watch")
	}
	p.KeychainWatch = true
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	plist := p.WatchPlistText()
	for _, want := range []string{
		"<key>Label</key><string>com.ocluso.keychain-watch</string>",
		"<string>" + p.WatchExe + "</string>\n    <string>_keychain-watch</string>",
		"<string>--eslogger</string><string>/usr/bin/eslogger</string>",
		"<string>--vault</string><string>" + p.PlistPath + "</string>",
		"<string>--ocluso-path</string><string>" + p.Exe + "</string>",
		"<string>--ocluso-path</string><string>/usr/local/bin/ocluso</string>",
		"<string>--spool</string><string>/var/db/ocluso-watch/keychain-reads.jsonl</string>",
		"<string>--status</string><string>/var/db/ocluso-watch/status.json</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("watch plist lacks %q:\n%s", want, plist)
		}
	}
	// Root: eslogger needs it. Not the broker's copy: that one runs as _ocluso,
	// and must not be the program with Full Disk Access.
	if strings.Contains(plist, "UserName") || p.WatchExe == p.Exe {
		t.Error("the watch must run as root, from its own copy")
	}
	dec := xml.NewDecoder(strings.NewReader(plist))
	for {
		if _, err := dec.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("not XML: %v", err)
		}
	}
	script := p.Script()
	for _, want := range []string{plist, `install -o root -g wheel -m 755 "$SRC" "$WEXE"`, `launchctl bootstrap system "$WPLIST"`, "Full Disk Access", "Cmd-Shift-G, $WEXE"} {
		if !strings.Contains(script, want) {
			t.Errorf("install script lacks %q", want)
		}
	}
	// The app's install reads "== step" lines; the watch adds none.
	if strings.Count(script, "\necho \"== ") != strings.Count(DefaultPlan("_ocluso", 501, "/usr/local/bin/ocluso").Script(), "\necho \"== ") {
		t.Error("the watch added a step the app doesn't know")
	}
	if u := p.UpdateScript(); !strings.Contains(u, `if [ -f "$WPLIST" ]`) || !strings.Contains(u, `launchctl kickstart -k "system/$WLABEL"`) {
		t.Errorf("update doesn't replace the watch's copy:\n%s", u)
	}
	if u := p.UninstallScript(); !strings.Contains(u, `launchctl bootout "system/$WLABEL"`) || !strings.Contains(u, `"$WPLIST" "$WEXE" "$WDIR/status.json"`) {
		t.Error("uninstall leaves the watch")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		return
	}
	cmd := exec.Command(sh, "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("not valid sh: %v\n%s", err, out)
	}
}

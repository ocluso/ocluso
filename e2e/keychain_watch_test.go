package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The keychain watch's fixture: hand-written eslogger lines, not captured
// (internal/eswatch/testdata/README.txt).
func watchFixture(t *testing.T) string {
	p, err := filepath.Abs("../internal/eswatch/testdata/handwritten.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var watchTrust = []string{"--ocluso-team", "ABCDE12345", "--ocluso-path", "/Users/jane/go/bin/ocluso"}

func (s *sandbox) auditLines(event string) (out []map[string]any) {
	b, _ := os.ReadFile(filepath.Join(s.home, ".config", "ocluso", "audit.log"))
	for _, l := range strings.Split(string(b), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["event"] == event {
			out = append(out, m)
		}
	}
	return out
}

func TestKeychainWatchFromFile(t *testing.T) {
	s := newSandbox(t)
	out, errb, code := s.tw("", nil, append([]string{"_keychain-watch", "--from", watchFixture(t)}, watchTrust...)...)
	must(t, code == 0, "watch: %d %s%s", code, out, errb)
	for _, w := range []string{"12 reads found", "2 by ocluso of its own keys", "2 that show no value", "1 repeats",
		"2 lines that aren't JSON", "2 events without a field", "3 events the system dropped", "schema_version 2", "16 lines written to the log"} {
		must(t, strings.Contains(out, w), "summary lacks %q:\n%s", w, out)
	}
	reads := s.auditLines("keychain-read")
	must(t, len(reads) == 12, "%d reads in the log", len(reads))
	all := ""
	for _, r := range reads {
		b, _ := json.Marshal(r)
		all += string(b) + "\n"
		must(t, r["via"] == "watch" && r["extra"] == true, "entry: %s", b)
	}
	// ocluso's own reads are in its log already, as uses of the key.
	must(t, !strings.Contains(all, "GITHUB_TOKEN") && !strings.Contains(all, `"pid":312`), "ocluso's own read was logged:\n%s", all)
	for _, w := range []string{"OPENAI_API_KEY", "dump-keychain -d", "op read op://Private/Stripe/credential", "secret-tool lookup", "OTHER_KEY",
		"Chrome Safe Storage", `"pid":314`, "Claude Code reads its own login", "gh:github.com", "security -i", "--reveal", "its arguments were not"} {
		must(t, strings.Contains(all, w), "log lacks %q:\n%s", w, all)
	}
	must(t, len(s.auditLines("keychain-watch")) == 4, "warnings: %v", s.auditLines("keychain-watch"))

	alerts, _, _ := s.tw("", nil, "alerts")
	for _, w := range []string{"python in /Users/jane/shop read a keychain item outside ocluso: service OPENAI_API_KEY", "dumped the keychain with its values",
		"ocluso started it because it was asked to run this command", "/tmp/x/ocluso read", "The keychain watch may miss reads", "started by python < zsh"} {
		must(t, strings.Contains(alerts, w), "alerts lack %q:\n%s", w, alerts)
	}
	must(t, !strings.Contains(alerts, "Claude Code-credentials"), "Claude Code's own login is no news:\n%s", alerts)

	// The same again: what was seen is in the log, and only dumps are news again.
	out, _, _ = s.tw("", nil, append([]string{"_keychain-watch", "--from", watchFixture(t)}, watchTrust...)...)
	must(t, strings.Contains(out, "15 lines written to the log, 6 alerts"), "again: %s", out)
	alerts, _, _ = s.tw("", nil, "alerts")
	must(t, strings.Contains(alerts, "dumped the keychain with its values: every item, at") && strings.Contains(alerts, "2 times") &&
		strings.Count(alerts, "service OPENAI_API_KEY") == 1, "again:\n%s", alerts)
}

// The root daemon writes to a file of its own; the person's ocluso reads it.
func TestKeychainWatchSpool(t *testing.T) {
	s := newSandbox(t)
	b, err := os.ReadFile(watchFixture(t))
	must(t, err == nil, "%v", err)
	lines := strings.ReplaceAll(string(b), `"ruid":501`, `"ruid":`+strconv.Itoa(os.Getuid()))
	spool := filepath.Join(s.root, "var", "ocluso-watch", "reads.jsonl")
	out, errb, code := s.tw(lines, nil, append([]string{"_keychain-watch", "--from", "-", "--spool", spool}, watchTrust...)...)
	must(t, code == 0 && strings.Contains(out, "12 reads found") && !strings.Contains(out, "written to the log"), "daemon side: %s%s", out, errb)
	must(t, len(s.auditLines("keychain-read")) == 0, "the daemon side writes no log of the person's")
	sp, _ := os.ReadFile(spool)
	must(t, strings.Count(string(sp), "\n") == 16 && strings.Contains(string(sp), `"warn":`), "spool:\n%s", sp)

	out, errb, code = s.tw("", nil, "_keychain-watch", "--collect", "--spool", spool)
	must(t, code == 0 && strings.Contains(out, "16 lines written to the log"), "collect: %s%s", out, errb)
	must(t, len(s.auditLines("keychain-read")) == 12, "reads: %d", len(s.auditLines("keychain-read")))
	out, _, _ = s.tw("", nil, "_keychain-watch", "--collect", "--spool", spool)
	must(t, strings.Contains(out, "0 lines written"), "nothing new: %s", out)

	// Without --spool it reads root's file, and nothing writes one yet.
	out, errb, code = s.tw("", nil, "_keychain-watch", "--collect")
	must(t, code != 0 && strings.Contains(errb, "nothing installs it yet"), "default: %d %s%s", code, out, errb)
	_, errb, code = s.tw("", nil, "_keychain-watch")
	must(t, code != 0 && strings.Contains(errb, "usage"), "usage: %s", errb)
	// An agent can't write what is news later.
	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "_keychain-watch", "--collect", "--spool", spool)
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent: %s", errb)
}

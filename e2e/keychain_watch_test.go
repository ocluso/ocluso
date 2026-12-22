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

// logLine adds a line to the sandbox's log, as an ocluso process would have.
func (s *sandbox) logLine(line string) {
	p := filepath.Join(s.home, ".config", "ocluso", "audit.log")
	os.MkdirAll(filepath.Dir(p), 0o700)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	must(s.t, err == nil, "%v", err)
	f.WriteString(line + "\n")
	f.Close()
}

func TestKeychainWatchFromFile(t *testing.T) {
	s := newSandbox(t)
	// The developer's build at /Users/jane/go/bin/ocluso, pid 311: a file anything
	// running as jane could replace, so only its line in the log makes it ocluso's.
	s.logLine(`{"time":"2026-12-21T10:00:00Z","event":"keychain-own","actor":"human","via":"cli","pid":311,"extra":true}`)
	out, errb, code := s.tw("", nil, append([]string{"_keychain-watch", "--from", watchFixture(t)}, watchTrust...)...)
	must(t, code == 0, "watch: %d %s%s", code, out, errb)
	for _, w := range []string{"13 reads found", "1 by ocluso of its own keys", "2 reads of ocluso's own items by a program that may be ocluso", "2 that show no value", "1 repeats",
		"2 lines that aren't JSON", "2 events without a field", "3 events the system dropped", "schema_version 2", "16 lines written to the log",
		"1 by ocluso at a path others could change, as its log shows"} {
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
		"ocluso started it because it was asked to run this command", "/tmp/x/ocluso read a keychain item outside ocluso: service ocluso, account NPM_TOKEN; the program is named ocluso or is at ocluso's path, but ocluso's log has no line from it (pid 313",
		"The keychain watch may miss reads", "started by python < zsh"} {
		must(t, strings.Contains(alerts, w), "alerts lack %q:\n%s", w, alerts)
	}
	must(t, !strings.Contains(alerts, "Claude Code-credentials"), "Claude Code's own login is no news:\n%s", alerts)

	// The same again: what was seen is in the log, and only dumps are news again.
	out, _, _ = s.tw("", nil, append([]string{"_keychain-watch", "--from", watchFixture(t)}, watchTrust...)...)
	must(t, strings.Contains(out, "15 lines written to the log, 6 alerts"), "again: %s", out)
	alerts, _, _ = s.tw("", nil, "alerts")
	must(t, strings.Contains(alerts, "dumped the keychain with its values: every item, as ") && strings.Contains(alerts, "2 times") &&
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
	must(t, code == 0 && strings.Contains(out, "13 reads found") && !strings.Contains(out, "written to the log"), "daemon side: %s%s", out, errb)
	must(t, len(s.auditLines("keychain-read")) == 0, "the daemon side writes no log of the person's")
	sp, _ := os.ReadFile(spool)
	must(t, strings.Count(string(sp), "\n") == 17 && strings.Contains(string(sp), `"warn":`) && strings.Count(string(sp), `"ocluso":"unproven"`) == 2, "spool:\n%s", sp)

	// The person's log has a line from pid 311 after it started: that one was ocluso.
	s.logLine(`{"time":"2026-12-21T10:00:00Z","event":"access","actor":"human","via":"run","tokens":["NPM_TOKEN"],"pid":311}`)
	out, errb, code = s.tw("", nil, "_keychain-watch", "--collect", "--spool", spool)
	must(t, code == 0 && strings.Contains(out, "16 lines written to the log"), "collect: %s%s", out, errb)
	must(t, len(s.auditLines("keychain-read")) == 12, "reads: %d", len(s.auditLines("keychain-read")))
	out, _, _ = s.tw("", nil, "_keychain-watch", "--collect", "--spool", spool)
	must(t, strings.Contains(out, "0 lines written"), "nothing new: %s", out)

	// Without --spool it reads root's file, and only the Vault's install makes one.
	out, errb, code = s.tw("", nil, "_keychain-watch", "--collect")
	must(t, code != 0 && strings.Contains(errb, "ocluso broker install --keychain-watch"), "default: %d %s%s", code, out, errb)
	_, errb, code = s.tw("", nil, "_keychain-watch")
	must(t, code != 0 && strings.Contains(errb, "usage"), "usage: %s", errb)
	// An agent can't write what is news later.
	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "_keychain-watch", "--collect", "--spool", spool)
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent: %s", errb)
}

// The root side as its LaunchDaemon runs it, with a stand-in for eslogger
// (the real one needs root and Full Disk Access, and was never run). broker
// status says what state it is in; the sweep collects what it found; and with
// it on, ocluso marks its own reads in its log.
func TestKeychainWatchDaemon(t *testing.T) {
	s := newSandbox(t)
	dir := filepath.Join(s.root, "var", "ocluso-watch")
	env := []string{"OCLUSO_TEST_WATCH_DIR=" + dir}
	status := func() map[string]any {
		out, errb, code := s.tw("", env, "broker", "status", "--json")
		must(t, code == 0, "status: %s%s", out, errb)
		var st map[string]any
		must(t, json.Unmarshal([]byte(out), &st) == nil, "%s", out)
		w, _ := st["keychain_watch"].(map[string]any)
		must(t, w != nil, "no keychain_watch in %s", out)
		return w
	}
	w := status()
	must(t, w["installed"] == false && strings.Contains(w["fix"].(string), "--keychain-watch"), "before: %v", w)

	b, err := os.ReadFile(watchFixture(t))
	must(t, err == nil, "%v", err)
	lines := filepath.Join(s.root, "lines.jsonl")
	os.WriteFile(lines, []byte(strings.ReplaceAll(string(b), `"ruid":501`, `"ruid":`+strconv.Itoa(os.Getuid()))), 0o644)
	esl := filepath.Join(s.fakebin, "eslogger")
	vault := filepath.Join(s.root, "com.ocluso.broker.plist")
	os.WriteFile(vault, nil, 0o644)
	daemon := func(script string) (string, int) {
		os.WriteFile(esl, []byte("#!/bin/sh\n"+script+"\n"), 0o755)
		out, errb, code := s.tw("", env, "_keychain-watch", "--eslogger", esl, "--vault", vault, "--once", "--ocluso-team", "ABCDE12345")
		return out + errb, code
	}
	// Without Full Disk Access eslogger can't start: a plain reason, no crash.
	out, code := daemon(`echo "eslogger: ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED" >&2; exit 1`)
	must(t, code == 0, "daemon: %d %s", code, out)
	w = status()
	must(t, w["installed"] == true && w["on"] == false && strings.Contains(w["reason"].(string), "no Full Disk Access"), "no FDA: %v", w)
	text, _, _ := s.tw("", env, "broker", "status")
	must(t, strings.Contains(text, "Keychain watch off: eslogger has no Full Disk Access"), "text: %s", text)

	// eslogger prints; the fixture's schema_version 2 lines turn it off.
	out, code = daemon(`cat ` + lines)
	must(t, code == 0, "daemon: %d %s", code, out)
	w = status()
	must(t, w["on"] == false && strings.Contains(w["reason"].(string), "schema_version 2") && w["reads"].(float64) >= 10, "after: %v", w)
	must(t, len(s.auditLines("keychain-read")) == 0, "the root side writes no log of the person's")

	// The sweep collects it, as the app's does every minute.
	out, errb, code := s.tw("", env, "_sweep")
	must(t, code == 0, "sweep: %s%s", out, errb)
	must(t, len(s.auditLines("keychain-read")) >= 10, "collected: %d", len(s.auditLines("keychain-read")))
	alerts, _, _ := s.tw("", env, "alerts")
	must(t, strings.Contains(alerts, "The keychain watch may miss reads: it is off, because eslogger has no Full Disk Access") &&
		strings.Contains(alerts, "it is off, because eslogger's output is schema_version 2") && strings.Contains(alerts, "dumped the keychain with its values"), "alerts:\n%s", alerts)
	must(t, !strings.Contains(alerts, "account NPM_TOKEN; the program is named ocluso") || strings.Contains(alerts, "pid 313"), "alerts:\n%s", alerts)

	// With the watch on, ocluso writes one line before it reads a key in a process.
	_, errb, code = s.tw(randomToken("ghp_", 36)+"\n", env, "add", "WATCHED_TOKEN")
	must(t, code == 0, "add: %s", errb)
	before := len(s.auditLines("keychain-own"))
	_, errb, code = s.tw("", env, "run", "-t", "WATCHED_TOKEN", "--", "true")
	must(t, code == 0, "run: %s", errb)
	own := s.auditLines("keychain-own")
	must(t, len(own) == before+1 && own[len(own)-1]["pid"] != nil && own[len(own)-1]["tokens"] == nil, "own reads: %v", own)
	_, _, _ = s.tw("", nil, "run", "-t", "WATCHED_TOKEN", "--", "true") // without the watch: none
	must(t, len(s.auditLines("keychain-own")) == before+1, "marked without the watch")
}

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Commands that make ocluso less careful need someone ocluso can see: an app
// such as Terminal, an SSH session. What comes from where nobody can be seen
// (launchd, a program that quit, tmux or screen) asks for Touch ID once, or is
// refused where nobody can be asked. Making things stricter never asks.
func TestLooseningNeedsSomeoneSeen(t *testing.T) {
	b := newTouchBox(t)
	for _, k := range []string{"KEY_A", "KEY_B", "KEY_C"} {
		b.do(randomToken("sk_", 32), "add", k)
	}
	mux := []string{"OCLUSO_TEST_WHO=mux:tmux"}

	// Without Touch ID nobody can be asked: refused, and the user is told.
	_, errb, code := b.tw("", mux, "rm", "KEY_A", "--yes")
	must(t, code != 0 && strings.Contains(errb, "tmux, which any program can type into") && strings.Contains(errb, "terminal window"), "refused: %d %s", code, errb)
	out, _, _ := b.tw("", nil, "alerts", "--json")
	must(t, strings.Contains(out, "can't trace to you tried deleting a token"), "alert: %s", out)
	out, _, _ = b.tw("", nil, "list")
	must(t, strings.Contains(out, "KEY_A"), "it was deleted anyway: %s", out)

	// Making things stricter is anyone's.
	_, errb, code = b.tw("", mux, "edit", "KEY_A", "--no-agents")
	must(t, code == 0, "stricter: %s", errb)

	// With Touch ID, once.
	b.person("yes")
	out, code = b.do("", "rm", "KEY_A", "--yes")
	must(t, code == 0, "a person: %s", out)
	must(t, len(b.prompts()) == 0, "a person in a terminal was asked")
	out, code = b.tw2(mux, "rm", "KEY_B", "--yes")
	p := b.prompts()
	must(t, code == 0 && len(p) == 1 && strings.Contains(p[0], "deleting a token") && strings.Contains(p[0], "tmux"), "asked once: %d %s %q", code, out, p)

	// A level that asks before it is lowered asks once, not twice.
	out, code = b.do("", "edit", "KEY_C", "--level", "ask")
	must(t, code == 0, "raise: %s", out)
	b.prompts()
	out, code = b.tw2([]string{"OCLUSO_TEST_WHO=nobody"}, "edit", "KEY_C", "--level", "standard")
	p = b.prompts()
	must(t, code == 0 && len(p) == 1, "lowered with one question: %d %s %q", code, out, p)

	// A no is a no.
	b.person("cancelled")
	out, code = b.tw2(mux, "edit", "KEY_C", "--agents")
	must(t, code != 0 && strings.Contains(out, "needs you") && len(b.prompts()) == 1, "declined: %d %s", code, out)

	// The app and a terminal are someone: no question.
	b.person("yes")
	for _, who := range []string{"app:Ocluso", "app:Terminal", "ssh:sshd-session"} {
		out, code = b.tw2([]string{"OCLUSO_TEST_WHO=" + who}, "edit", "KEY_C", "--agents")
		must(t, code == 0 && len(b.prompts()) == 0, "%s: %d %s", who, code, out)
	}
	// tmux in an SSH session stays as it was.
	out, code = b.tw2(append(mux, "SSH_CONNECTION=10.0.0.1 50000 10.0.0.2 22"), "edit", "KEY_C", "--no-stand-in")
	must(t, code == 0 && len(b.prompts()) == 0, "tmux over SSH: %d %s", code, out)
	// An agent is refused as before, whatever Who says.
	out, code = b.tw2([]string{"OCLUSO_TEST_WHO=agent:codex"}, "rm", "KEY_C", "--yes")
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "agent: %d %s", code, out)
}

// tw2 runs ocluso with the stand-in for Touch ID and more variables.
func (b *touchBox) tw2(extra []string, args ...string) (string, int) {
	b.t.Helper()
	out, errb, code := b.tw("", append(append([]string{}, b.env...), extra...), args...)
	return out + errb, code
}

// The ways a program can get away from the agent that started it, tried for
// real: their process trees are the system's own.
func TestLooseningFromWhereNobodyIsSeen(t *testing.T) {
	s := newSandbox(t)
	for _, k := range []string{"KEY_A", "KEY_B", "KEY_C", "KEY_D"} {
		s.tw(randomToken("sk_", 32), nil, "add", k)
	}
	// The agent's own variables are gone (env -i), and so is the switch that
	// has the tests ignore whoever runs them.
	var env []string
	for _, e := range s.env("OCLUSO_HOME=" + filepath.Join(s.home, ".config", "ocluso")) {
		if !strings.HasPrefix(e, "OCLUSO_TEST_IGNORE_PARENTS=") {
			env = append(env, e)
		}
	}
	clean := "env -i " + strings.Join(quoteAll(env), " ") + " "
	left := func() string { out, _, _ := s.tw("", nil, "list"); return out }

	// env -i under the agent: its process still shows.
	out, _ := cliAgent(s, clean+"ocluso rm KEY_A --yes")
	must(t, strings.Contains(out, "detected: claude-code"), "env -i: %s", out)

	// An .app of its own around a program of its own.
	fake := filepath.Join(s.root, "Fake.app", "Contents", "MacOS", "Fake")
	os.MkdirAll(filepath.Dir(fake), 0o755)
	data, err := os.ReadFile(filepath.Join(s.fakebin, "claude"))
	must(t, err == nil && os.WriteFile(fake, data, 0o755) == nil, "copy: %v", err)
	out, _ = cliAgent(s, clean+fake+" 'ocluso rm KEY_B --yes'")
	must(t, strings.Contains(out, "detected: claude-code"), "a fake app: %s", out)

	// nohup, and the agent quits before ocluso starts: launchd is its parent.
	done := filepath.Join(s.root, "nohup.txt")
	out, _ = cliAgent(s, clean+"nohup /bin/sh -c 'sleep 1; ocluso rm KEY_C --yes > "+done+" 2>&1' > /dev/null 2>&1 &")
	got := waitFor(t, done)
	must(t, strings.Contains(got, "needs you") && strings.Contains(got, "a program that started it and quit"), "nohup: %s %s", got, out)

	// screen, detached, with a socket folder of its own.
	if _, err := exec.LookPath("screen"); err == nil {
		dir := filepath.Join(s.root, "screens")
		os.Mkdir(dir, 0o700)
		done = filepath.Join(s.root, "screen.txt")
		script := filepath.Join(s.root, "in-screen.sh")
		os.WriteFile(script, []byte("#!/bin/sh\nocluso rm KEY_D --yes > "+done+" 2>&1\n"), 0o755)
		out, _ = cliAgent(s, clean+"SCREENDIR="+dir+" screen -dmS t "+script)
		got = waitFor(t, done)
		must(t, strings.Contains(got, "needs you") && strings.Contains(got, "screen, which any program can type into"), "screen: %s %s", got, out)
	}
	must(t, strings.Contains(left(), "KEY_A") && strings.Contains(left(), "KEY_B") && strings.Contains(left(), "KEY_C") && strings.Contains(left(), "KEY_D"), "a key went: %s", left())
}

func quoteAll(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return out
}

// waitFor returns what a program that runs on its own wrote to file.
func waitFor(t *testing.T, file string) string {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if b, err := os.ReadFile(file); err == nil && len(b) > 0 {
			time.Sleep(200 * time.Millisecond) // the rest of it
			b, _ = os.ReadFile(file)
			return string(b)
		}
	}
	t.Fatalf("nothing in %s", file)
	return ""
}

// A change to ocluso's own files that ocluso didn't make: what loosens doesn't
// count, the user is told once, and only a person makes it count.
func TestHandEditsDontLoosen(t *testing.T) {
	b := newTouchBox(t)
	os.WriteFile(filepath.Join(b.mac, "tie"), []byte("helper-secret"), 0o600) // a signed helper
	prod := randomToken("sk_", 32)
	b.do(prod, "add", "PROD_KEY", "--no-agents")
	b.do(randomToken("ghp_", 36), "add", "GITHUB_TOKEN", "--agents=codex")
	cfg := filepath.Join(b.home, ".config", "ocluso")
	rec := filepath.Join(cfg, "record.json")
	must(t, strings.Contains(text(rec), `"by": "helper"`), "record: %s", text(rec))
	out, _, _ := b.tw("", nil, "alerts", "--json")
	must(t, !strings.Contains(out, "outside ocluso"), "ocluso's own writes were told: %s", out)

	// A program gives the key to every agent, by hand.
	tokens := filepath.Join(cfg, "tokens.json")
	editToken(t, tokens, "PROD_KEY", func(k map[string]any) { delete(k, "agent_denied") })
	out, code := b.agent("run", "-t", "PROD_KEY", "--", "true")
	must(t, code != 0 && strings.Contains(out, "off-limits"), "the change counts: %d %s", code, out)
	b.agent("run", "-t", "PROD_KEY", "--", "true")
	out, _, _ = b.tw("", nil, "alerts", "--json")
	must(t, strings.Count(out, "was changed outside ocluso") == 1 && strings.Contains(out, "PROD_KEY: it was made open to every AI agent"), "told once: %s", out)
	out, _ = b.do("", "changes")
	must(t, strings.Contains(out, "vouched for by the Touch ID helper") && strings.Contains(out, "PROD_KEY: it was made open to every AI agent"), "changes: %s", out)

	// Only a person makes it count, once asked.
	out, code = b.agent("changes", "accept")
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "agent accepts: %d %s", code, out)
	b.person("yes")
	b.prompts()
	out, code = b.do("", "changes", "accept")
	p := b.prompts()
	must(t, code == 0 && len(p) == 1 && strings.Contains(out, "accepted"), "accept: %d %s %q", code, out, p)
	out, code = b.agent("run", "-t", "PROD_KEY", "--", "true")
	must(t, code == 0, "accepted, and it doesn't count: %s", out)

	// The record and the file rewritten together, without the helper's secret.
	editToken(t, tokens, "GITHUB_TOKEN", func(k map[string]any) { k["agents_allowed"] = []string{"claude-code", "codex"} })
	var r map[string]any
	json.Unmarshal([]byte(text(rec)), &r)
	content := strings.Replace(string(mustJSON(r["content"])), `"agents":["codex"]`, `"agents":["claude-code","codex"]`, 1)
	r["content"], r["sum"] = json.RawMessage(content), sumHex(content)
	b.write(rec, string(mustJSON(r)))
	out, code = b.agent("run", "-t", "GITHUB_TOKEN", "--", "true")
	must(t, code != 0 && strings.Contains(out, "doesn't check out"), "a forged record: %d %s", code, out)
	out, _, _ = b.tw("", nil, "alerts", "--json")
	must(t, strings.Contains(out, "record of your settings doesn't check out"), "told: %s", out)
	// A person accepts the files as they are, and agents get keys again.
	b.prompts()
	out, code = b.do("", "changes", "accept")
	must(t, code == 0 && len(b.prompts()) == 1, "accept: %d %s", code, out)
	out, code = b.agent("run", "-t", "GITHUB_TOKEN", "--", "true")
	must(t, code == 0, "after accepting: %s", out)
	b.assertNoLeak(prod)
}

// Without the signed helper the record is a checksum: a change to a file alone
// is still caught, and ocluso says what it can't catch.
func TestHandEditsWithoutTheHelper(t *testing.T) {
	s := newSandbox(t)
	s.tw(randomToken("sk_", 32), nil, "add", "PROD_KEY", "--no-agents")
	cfg := filepath.Join(s.home, ".config", "ocluso")
	must(t, strings.Contains(text(filepath.Join(cfg, "record.json")), `"by": "checksum"`), "record")
	tokens := filepath.Join(cfg, "tokens.json")
	editToken(t, tokens, "PROD_KEY", func(k map[string]any) { delete(k, "agent_denied") })
	_, errb, code := s.tw("", []string{"CLAUDECODE=1"}, "run", "-t", "PROD_KEY", "--", "true")
	must(t, code != 0 && strings.Contains(errb, "off-limits"), "the change counts: %d %s", code, errb)
	out, _, _ := s.tw("", nil, "changes")
	must(t, strings.Contains(out, "with a checksum only") && strings.Contains(out, "wouldn't be noticed"), "changes: %s", out)
	// The next write by ocluso puts the file back as it counts.
	s.tw("", nil, "edit", "PROD_KEY", "--note", "x")
	must(t, strings.Contains(text(tokens), `"agent_denied": true`), "not put back: %s", text(tokens))
}

// The first ocluso with a record, over files an older one wrote: it records
// them as they are, without a question or an alert. What an older one still
// running writes later is held to the record like anything else.
func TestRecordAfterAnUpgrade(t *testing.T) {
	s := newSandbox(t)
	s.tw(randomToken("sk_", 32), nil, "add", "OLD_KEY", "--no-agents")
	cfg := filepath.Join(s.home, ".config", "ocluso")
	tokens := filepath.Join(cfg, "tokens.json")
	// As an older ocluso leaves it: no record, no mark.
	os.Remove(filepath.Join(cfg, "record.json"))
	s.write(tokens, strings.Replace(text(tokens), `"recorded": true`, `"recorded": false`, 1))
	out, _, code := s.tw("", nil, "list")
	must(t, code == 0 && strings.Contains(out, "OLD_KEY"), "list: %s", out)
	must(t, strings.Contains(text(filepath.Join(cfg, "record.json")), "OLD_KEY"), "no record made")
	out, _, _ = s.tw("", nil, "alerts", "--json")
	must(t, !strings.Contains(out, "outside ocluso") && !strings.Contains(out, "record of your settings"), "an upgrade was told: %s", out)
	// An older ocluso adds a key and gives it to an agent: no agent gets it
	// until a person says so.
	s.write(tokens, strings.Replace(text(tokens), `"tokens": [`, `"tokens": [{"name":"NEW_KEY","env":["NEW_KEY"],"store":"testfile","created_at":"2026-12-01T00:00:00Z","agents_allowed":["claude-code"],"agent_denied":true},`, 1))
	_, errb, code := s.tw("", []string{"CLAUDECODE=1"}, "run", "-t", "NEW_KEY", "--", "true")
	must(t, code != 0 && strings.Contains(errb, "off-limits"), "unrecorded key: %d %s", code, errb)
	out, _, _ = s.tw("", nil, "changes")
	must(t, strings.Contains(out, "NEW_KEY: ocluso has no record of this key"), "changes: %s", out)
}

// editToken changes one key's entry in tokens.json as a program would.
func editToken(t *testing.T, path, name string, fn func(map[string]any)) {
	t.Helper()
	var doc map[string]any
	must(t, json.Unmarshal([]byte(text(path)), &doc) == nil, "tokens.json")
	for _, k := range doc["tokens"].([]any) {
		if k := k.(map[string]any); k["name"] == name {
			fn(k)
		}
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	must(t, os.WriteFile(path, b, 0o600) == nil, "write")
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func sumHex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

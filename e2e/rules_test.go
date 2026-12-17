package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Rules in watch mode: every use of a key with rules is decided and logged,
// and nothing is stopped.
func TestRulesWatch(t *testing.T) {
	s := newSandbox(t)
	v := randomToken("ghp_", 36)
	_, errb, code := s.tw(v+"\n", nil, "add", "GITHUB_TOKEN", "--for", "gh")
	must(t, code == 0, "add: %s", errb)
	// A stand-in for gh that shows it got the key and its arguments.
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte("#!/bin/sh\n[ -n \"$GH_TOKEN$GITHUB_TOKEN\" ] && echo \"gh ran with a key: $*\"\n"), 0o755)

	// No rules: nothing is logged, as before.
	out, errb, code := s.tw("", nil, "run", "-t", "GITHUB_TOKEN", "--", "gh", "secret", "set", "X")
	must(t, code == 0 && strings.Contains(out, "gh ran with a key"), "run without rules: %d %s %s", code, out, errb)
	must(t, len(ruleEntries(s)) == 0, "rules logged without a rules file")

	out, errb, code = s.tw("", nil, "rules", "init")
	must(t, code == 0 && strings.Contains(out, "watch mode"), "init: %d %s %s", code, out, errb)
	_, _, code = s.tw("", nil, "rules", "init")
	must(t, code != 0, "init twice should refuse")

	// Admin through `run` and through the shim: logged, still run.
	out, errb, code = s.tw("", nil, "run", "-t", "GITHUB_TOKEN", "--", "gh", "secret", "set", "DEPLOY_KEY")
	must(t, code == 0 && strings.Contains(out, "gh ran with a key: secret set DEPLOY_KEY"), "watch mode stopped the command: %d %s %s", code, out, errb)
	out, errb, code = s.tw("", nil, "shim-exec", "gh", "-R", "o/r", "release", "create", "v1")
	must(t, code == 0 && strings.Contains(out, "gh ran with a key"), "shim: %d %s %s", code, out, errb)
	// Read: allowed, so not logged.
	s.tw("", nil, "shim-exec", "gh", "pr", "list")
	// An AI agent's write: denied by [key.GITHUB_TOKEN.agents], still run.
	out, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "shim-exec", "gh", "pr", "create", "--title", "x")
	must(t, code == 0 && strings.Contains(out, "gh ran with a key"), "agent: %d %s %s", code, out, errb)

	es := ruleEntries(s)
	all := ""
	for _, e := range es {
		all += e.Result + "\n"
	}
	must(t, len(es) == 3, "want 3 rules entries (secret set, release create, agent pr create), got %d:\n%s", len(es), all)
	must(t, strings.Contains(all, "would touch-id each: admin, gh secret set"), "secret set: %s", all)
	must(t, strings.Contains(all, "would touch-id each: admin, gh release create"), "release with -R: %s", all)
	must(t, strings.Contains(all, "would deny: write, gh pr create") && strings.Contains(all, "agents.write"), "agent write: %s", all)
	must(t, !strings.Contains(all, "pr list"), "a read was logged: %s", all)

	out, _, code = s.tw("", nil, "rules", "report")
	must(t, code == 0 && strings.Contains(out, "would have asked 2 times") && strings.Contains(out, "refused 1 times"), "report: %s", out)

	out, _, code = s.tw("", nil, "rules", "test", "--", "gh", "api", "-X", "PUT", "repos/o/r/actions/secrets/X", "-f", "encrypted_value=e")
	must(t, code == 0 && strings.Contains(out, "is admin") && strings.Contains(out, "GITHUB_TOKEN: touch-id each"), "test: %s", out)
	out, _, _ = s.tw("", nil, "rules", "test", "--ssh", "--", "gh", "pr", "list")
	must(t, strings.Contains(out, "refuse"), "over SSH a read asks, so it is refused: %s", out)
	out, _, _ = s.tw("", nil, "rules", "explain", "GITHUB_TOKEN")
	must(t, strings.Contains(out, "admin = touch-id each") && strings.Contains(out, "agents write = deny"), "explain: %s", out)

	// A broken file: a warning, and the command still runs (this version only watches).
	os.WriteFile(filepath.Join(s.home, ".config", "ocluso", "rules.toml"), []byte("[key.GITHUB_TOKEN]\nread = \"maybe\"\n"), 0o600)
	out, errb, code = s.tw("", nil, "run", "-t", "GITHUB_TOKEN", "--", "gh", "pr", "list")
	must(t, code == 0 && strings.Contains(out, "gh ran with a key") && strings.Contains(errb, "line 2"), "broken file: %d %s %s", code, out, errb)
	_, errb, code = s.tw("", nil, "rules", "explain")
	must(t, code != 0, "explain should fail on a broken file")

	// AI agents can't write the file through ocluso.
	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "rules", "init", "--force")
	must(t, code != 0, "an agent wrote the rules: %s", errb)
	s.assertNoLeak(v)
}

type ruleEntry struct {
	Result string   `json:"result"`
	Tokens []string `json:"tokens"`
	Actor  string   `json:"actor"`
}

func ruleEntries(s *sandbox) []ruleEntry {
	s.t.Helper()
	out, errb, code := s.tw("", nil, "log", "--json", "--event", "rules")
	var l struct {
		Entries []ruleEntry `json:"entries"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &l) != nil {
		s.t.Fatalf("log: %d %s %s", code, out, errb)
	}
	return l.Entries
}

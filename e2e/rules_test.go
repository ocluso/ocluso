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
	// A stand-in for gh that shows it got the key and its arguments. It
	// comes first: a gh of the machine's own would be the one that is remembered.
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte("#!/bin/sh\n[ -n \"$GH_TOKEN$GITHUB_TOKEN\" ] && echo \"gh ran with a key: $*\"\n"), 0o755)
	_, errb, code := s.tw(v+"\n", nil, "add", "GITHUB_TOKEN", "--for", "gh")
	must(t, code == 0, "add: %s", errb)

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

	// A broken file stops the key: a rule skipped silently is worse than none.
	os.WriteFile(filepath.Join(s.home, ".config", "ocluso", "rules.toml"), []byte("[key.GITHUB_TOKEN]\nread = \"maybe\"\n"), 0o600)
	out, errb, code = s.tw("", nil, "run", "-t", "GITHUB_TOKEN", "--", "gh", "pr", "list")
	must(t, code != 0 && !strings.Contains(out, "gh ran with a key") && strings.Contains(errb, "line 2"), "broken file: %d %s %s", code, out, errb)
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

// Signed rules: apply asks for Touch ID; afterwards the file counts only
// where it is stricter; a tampered copy makes everything ask; the lock makes a
// deleted copy ask too.
func TestRulesSigned(t *testing.T) {
	b := newTouchBox(t)
	policyDir := filepath.Join(b.root, "policy")
	os.MkdirAll(policyDir, 0o755)
	b.env = append(b.env, "OCLUSO_TEST_POLICY="+filepath.Join(policyDir, "policy.json"))
	v := randomToken("ghp_", 36)
	out, code := b.do(v+"\n", "add", "GITHUB_TOKEN", "--for", "gh")
	must(t, code == 0, "add: %s", out)
	os.WriteFile(filepath.Join(b.fakebin, "gh"), []byte("#!/bin/sh\necho \"gh ran: $*\"\n"), 0o755)
	rulesFile := filepath.Join(b.home, ".config", "ocluso", "rules.toml")
	applied := filepath.Join(b.home, ".config", "ocluso", "rules.applied.json")
	last := func() string {
		es := ruleEntries(b.sandbox)
		if len(es) == 0 {
			return ""
		}
		return es[len(es)-1].Result
	}

	b.do("", "rules", "init")
	out, _ = b.do("", "rules", "explain")
	must(t, strings.Contains(out, "not applied yet"), "explain before apply: %s", out)

	// An agent can't apply; a person can, with Touch ID.
	out, code = b.agent("rules", "apply")
	must(t, code != 0, "an agent applied the rules: %s", out)
	b.person("cancelled")
	out, code = b.do("", "rules", "apply")
	_, err := os.Stat(applied)
	must(t, code != 0 && os.IsNotExist(err), "applied without Touch ID: %s", out)
	b.prompts()
	b.person("yes")
	out, code = b.do("", "rules", "apply")
	must(t, code == 0 && strings.Contains(out, "+ admin   = \"touch-id each\"") && strings.Contains(out, "Applied"), "apply: %d %s", code, out)
	p := b.prompts()
	must(t, len(p) == 1 && strings.Contains(p[0], "apply new rules"), "prompts: %v", p)
	out, _ = b.do("", "rules", "apply")
	must(t, strings.Contains(out, "Nothing changed"), "apply again: %s", out)

	// Loosening the file doesn't count until it is applied.
	os.WriteFile(rulesFile, []byte("watch = true\n[key.GITHUB_TOKEN]\nadmin = \"allow\"\n"), 0o600)
	out, code = b.do("", "shim-exec", "gh", "secret", "set", "X")
	must(t, code == 0 && strings.Contains(last(), "would touch-id each: admin, gh secret set"), "loosened: %s / %s", out, last())
	out, _ = b.do("", "rules", "explain")
	must(t, strings.Contains(out, "changed since it was applied"), "explain after a change: %s", out)
	// Tightening counts at once.
	os.WriteFile(rulesFile, []byte(rules0+"\n[key.GITHUB_TOKEN.ssh]\nwrite = \"deny\"\n[[key.GITHUB_TOKEN.rule]]\ncommand = \"gh pr list\"\ndo = \"deny\"\n"), 0o600)
	b.do("", "shim-exec", "gh", "pr", "list")
	must(t, strings.Contains(last(), "would deny: read, gh pr list"), "tightened: %s", last())
	// Deleting the file doesn't remove the rules.
	os.Remove(rulesFile)
	b.do("", "shim-exec", "gh", "release", "create", "v1")
	must(t, strings.Contains(last(), "would touch-id each: admin, gh release create"), "file deleted: %s", last())

	// A tampered copy: everything asks, and the user is told.
	raw, _ := os.ReadFile(applied)
	var rec map[string]any
	json.Unmarshal(raw, &rec)
	rec["content"] = "watch = true\n[key.GITHUB_TOKEN]\nadmin = \"allow\"\n"
	raw, _ = json.Marshal(rec)
	os.WriteFile(applied, raw, 0o600)
	b.prompts()
	out, code = b.do("", "shim-exec", "gh", "issue", "list")
	must(t, code == 0 && strings.Contains(out, "doesn't match its signature"), "tampered: %s", out)
	p = b.prompts()
	must(t, len(p) == 1 && strings.Contains(p[0], "gh issue list"), "tampered: a read didn't ask: %q", p)

	// Lock, then delete the copy: everything asks.
	os.WriteFile(rulesFile, []byte(rules0), 0o600)
	out, code = b.do("", "rules", "apply")
	must(t, code == 0, "re-apply: %s", out)
	out, code = b.agent("rules", "lock")
	must(t, code != 0, "an agent locked: %s", out)
	out, code = b.do("", "rules", "lock")
	must(t, code == 0 && strings.Contains(out, "Locked"), "lock: %s", out)
	os.Remove(applied)
	b.prompts()
	out, _ = b.do("", "shim-exec", "gh", "pr", "view", "1")
	p = b.prompts()
	must(t, strings.Contains(out, "rules are locked") && len(p) == 1 && strings.Contains(p[0], "gh pr view"), "locked, copy deleted: %s / %q", out, p)
	// Without the record of its key, apply can't sign for the lock.
	out, code = b.do("", "rules", "apply")
	must(t, code != 0 && strings.Contains(out, "lock --off"), "apply with a lost key: %s", out)
	out, code = b.do("", "rules", "lock", "--off")
	must(t, code == 0, "unlock: %s", out)
	out, code = b.do("", "rules", "apply")
	must(t, code == 0, "apply after unlock: %s", out)
	b.assertNoLeak(v)
}

// rules0 is the example's rules, without comments.
const rules0 = `watch = true
[key.GITHUB_TOKEN]
read    = "allow"
write   = "touch-id 15m"
admin   = "touch-id each"
unknown = "touch-id each"
[key.GITHUB_TOKEN.agents]
write = "deny"
`

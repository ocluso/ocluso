package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Keys that "Yes, and don't ask again" left in Claude Code's settings.
func TestSavedCommands(t *testing.T) {
	s := newSandbox(t)
	r := s.newRepo("home/app")
	gh, old, other, pw := randomToken("ghp_", 36), randomToken("ts_", 32), randomToken("ghp_", 36), randomToken("Pw", 24)
	s.tw(gh, nil, "add", "GITHUB_TOKEN")
	s.tw(old, nil, "add", "ACME_KEY")
	_, errb, code := s.tw(randomToken("ts_", 32), nil, "rotate", "ACME_KEY")
	must(t, code == 0, "rotate: %s", errb)

	s.put(".claude.json", `{"projects":{"`+r.dir+`":{},"`+s.home+`/gone":{}}}`)
	keep := []string{`"Bash(npm run test:*)"`, `"Bash(GITHUB_TOKEN=$GITHUB_TOKEN gh pr list)"`, `"WebFetch(domain:x.io)"`}
	stored := []string{`"Bash(curl -H \"Authorization: Bearer ` + gh + `\" https://api.github.com/user)"`, `"Bash(acme --token ` + old + `:*)"`}
	unknown := []string{`"Bash(GH_TOKEN=` + other + ` gh api user)"`, `"Bash(PGPASSWORD=` + pw + ` psql -h db.acme.com -c 'select 1')"`}
	file := func(l ...[]string) string {
		var all []string
		for _, x := range l {
			all = append(all, x...)
		}
		return "{\n  \"permissions\": {\n    \"allow\": [\n      " + strings.Join(all, ",\n      ") + "\n    ]\n  },\n  \"model\": \"x\"\n}\n"
	}
	full := file(keep[:1], stored, keep[1:2], unknown, keep[2:])
	r.write(".claude/settings.local.json", full)
	local := filepath.Join(r.dir, ".claude", "settings.local.json")
	os.Chmod(local, 0o600)
	user := s.put(".claude/settings.json", `{"permissions":{"allow":["Bash(deploy `+gh+`)"],"deny":["Bash(rm:*)"]}}`)
	r.git("add", "-f", ".claude")
	r.git("commit", "-qm", "x")

	// The report finds them, also when a company asks, and shows no key.
	out, errb, code := s.tw("", nil, "report")
	// A password in a command is a possible key; an old value of a stored key a sure one.
	must(t, code == 0 && strings.Contains(out, "don't ask again\": 3") && strings.Contains(out, "--token (line 6)") && strings.Contains(out, "Fix: ocluso cleanup") &&
		strings.Contains(out, "Possible keys: 1 (not counted)") && strings.Contains(out, "PGPASSWORD (line 9) (password in a command)"), "report: %s %s", out, errb)
	out, _, _ = s.tw("", nil, "report", "--summary", "--json")
	must(t, strings.Contains(out, `"saved_commands":3`) && strings.Contains(out, `"possible_keys":1`) && !strings.Contains(out, "PGPASSWORD"), "summary: %s", out)

	out, errb, code = s.tw("", nil, "cleanup", "--dry-run")
	must(t, code == 0 && strings.Contains(out, "remove  ~/app/.claude/settings.local.json:5  curl to api.github.com  (stored as GITHUB_TOKEN)") &&
		strings.Contains(out, "settings.local.json:6  acme  (stored as ACME_KEY)") && strings.Contains(out, "ask     ~/app/.claude/settings.local.json:9  psql  (holds a key that is not in ocluso: PGPASSWORD)") &&
		strings.Contains(out, "Not in ocluso: 2 keys, in 2 commands") && strings.Contains(out, "Git has ~/app/.claude/settings.local.json") && strings.Contains(out, "remove  ~/.claude/settings.json:1  deploy"), "dry run: %s %s", out, errb)
	_, errb, code = s.tw("", nil, "cleanup")
	must(t, code != 0 && strings.Contains(errb, "--yes"), "no tty: %s", errb)
	_, _, code = s.tw("", []string{"CLAUDECODE=1"}, "cleanup", "--yes")
	must(t, code != 0 && text(local) == full, "changed without a yes")

	// No to both, then --yes: only keys that ocluso has may go without a question.
	out, _ = s.tty("n\nn\n", "cleanup")
	must(t, strings.Contains(out, "Remove 3 saved commands") && strings.Contains(out, "Also remove 2 saved commands") && text(local) == full, "said no: %s", out)
	out, errb, code = s.tw("", nil, "cleanup", "--yes", "--json")
	var res struct {
		Applied bool
		Saved   []struct{ Action string } `json:"saved_commands"`
	}
	must(t, code == 0 && json.Unmarshal([]byte(out), &res) == nil && res.Applied && len(res.Saved) == 5, "yes: %s %s", out, errb)
	must(t, text(local) == file(keep[:2], unknown, keep[2:]), "other bytes changed:\n%s", strings.ReplaceAll(strings.ReplaceAll(text(local), other, "<other>"), pw, "<pw>"))
	must(t, text(user) == `{"permissions":{"allow":[],"deny":["Bash(rm:*)"]}}`, "user settings: %s", text(user))
	fi, _ := os.Stat(local)
	must(t, fi.Mode().Perm() == 0o600, "mode %v", fi.Mode())

	out, _ = s.tty("y\n", "cleanup")
	must(t, strings.Contains(out, "Removed 2 saved commands") && strings.Contains(out, "replace each at its provider") && text(local) == file(keep), "said yes: %s", out)
	out, _, _ = s.tw("", nil, "cleanup", "--dry-run")
	must(t, strings.Contains(out, "No stored keys in your shell files or history, or in commands Claude Code saved"), "clean: %s", out)
	out, _, _ = s.tw("", nil, "log", "--event", "cleanup")
	must(t, strings.Contains(out, "GITHUB_TOKEN"), "audit: %s", out)
	os.RemoveAll(filepath.Join(r.dir, ".git"))
	for _, v := range []string{gh, old, other, pw} {
		s.assertNoLeak(v)
	}
}

// Files Claude Code didn't write, or that can't be read, are left alone.
func TestSavedCommandsOddFiles(t *testing.T) {
	s := newSandbox(t)
	gh := randomToken("ghp_", 36)
	s.tw(gh, nil, "add", "GITHUB_TOKEN")
	s.put(".claude.json", `{"projects":{"`+s.home+`/bad":{},"`+s.home+`/ro":{},"`+s.home+`/ro/sub":{}}}`)
	bad := s.put("bad/.claude/settings.local.json", `{"permissions":{"allow":["Bash(x `+gh+`)"`)
	ro := s.put("ro/.claude/settings.local.json", `{"permissions":{"allow":["Bash(x `+gh+`)"]}}`)
	was := text(ro)
	os.MkdirAll(s.home+"/ro/sub", 0o755)
	os.Symlink("../.claude", s.home+"/ro/sub/.claude") // the same file again
	os.Chmod(ro, 0o400)
	out, errb, code := s.tw("", nil, "cleanup", "--yes")
	must(t, code != 0 && strings.Count(out, "(stored as GITHUB_TOKEN)") == 1 && strings.Contains(errb, "read-only") && text(ro) == was, "read-only: %s %s", out, errb)
	must(t, strings.Contains(out, "Not checked: ~/bad/.claude/settings.local.json could not be read") && text(bad) != "", "broken: %s", out)
	out, _, code = s.tw("", nil, "report")
	must(t, code == 0 && strings.Contains(out, "don't ask again\": 1"), "report: %s", out)
}

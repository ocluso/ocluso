package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type replayJSON struct {
	Rules    string `json:"rules"`
	Uses     int    `json:"uses"`
	Refused  int    `json:"refused"`
	Asked    int    `json:"asked"`
	Covered  int    `json:"covered"`
	Paused   int    `json:"paused"`
	Notified int    `json:"notified"`
	Watch    bool   `json:"watch"`
	Groups   []struct {
		Outcome  string   `json:"outcome"`
		Decision string   `json:"decision"`
		Command  string   `json:"command"`
		Class    string   `json:"class"`
		Key      string   `json:"key"`
		Who      []string `json:"who"`
		Times    int      `json:"times"`
	} `json:"groups"`
	Notes []string `json:"notes"`
}

func (x *rulesBox) replay(stdin string, args ...string) (replayJSON, string) {
	x.t.Helper()
	out, errb, code := x.run(x.proj, stdin, x.sandbox.env(x.env...), twBin, append([]string{"rules", "test", "--replay", "7d", "--json"}, args...)...)
	must(x.t, code == 0, "replay %v: %d %s %s", args, code, out, errb)
	var r replayJSON
	must(x.t, json.Unmarshal([]byte(out), &r) == nil, "replay json: %s", out)
	return r, out
}

func (r replayJSON) times(outcome, command string) int {
	n := 0
	for _, g := range r.Groups {
		if g.Outcome == outcome && g.Command == command {
			n += g.Times
		}
	}
	return n
}

// A replay runs rules over the log already kept, and changes nothing.
func TestRulesReplay(t *testing.T) {
	x := newRulesBox(t)
	// A week of use with no rules: everything goes through and is logged.
	for _, c := range [][]string{{"gh", "pr", "list"}, {"gh", "pr", "create", "--title", "a"}, {"gh", "pr", "edit", "1", "--title", "b"}, {"gh", "secret", "set", "X"}} {
		out, got := x.with(x.proj, nil, c...)
		must(t, got, "%v: %s", c, out)
	}
	for _, c := range [][]string{{"gh", "secret", "set", "Y"}, {"gh", "issue", "list"}, {"aws", "secretsmanager", "get-secret-value", "--secret-id", "db"}} {
		out, got := x.with(x.proj, claude1, c...)
		must(t, got, "agent %v: %s", c, out)
	}
	for _, u := range []string{"https://github.com/o/a", "https://github.com/o/b", "https://github.com/o/c", "https://github.com/o/d"} {
		out, got := x.with(x.home, claude2, "git", "clone", u)
		must(t, got, "clone %s: %s", u, out)
	}
	_, got := x.with(x.home, claude2, "gh", "pr", "list")
	must(t, got, "after the clones")

	// The whole rules.toml, in watch mode: what it would do in force.
	src := `watch = true
[key.API_KEY]
read  = "allow"
write = "touch-id 1h"
admin = "touch-id each"

[key.API_KEY.agents]
admin = "deny"

[[rule]]
keys = ["API_KEY"]
command = "gh issue *"
decision = "notify"

[[rule]]
who = "agents"
action = "clone"
rate = "2 repos / 10m"
decision = "deny"
then = "pause"
`
	x.rules(src)
	before, _ := x.do("", "alerts", "--json")
	r, raw := x.replay("")
	must(t, r.Rules == "rules.toml" && r.Watch && r.Uses >= 12, "header: %s", raw)
	must(t, r.times("refuse", "gh secret set") == 1, "an agent's admin is refused: %s", raw)
	must(t, r.times("ask", "gh secret set") == 1, "a person's admin asks every time: %s", raw)
	must(t, r.times("ask", "gh pr create") == 1 && r.times("ask", "gh pr edit") == 0 && r.Covered == 1, "the write window covers the second write: %s", raw)
	must(t, r.times("notify", "gh issue list") == 1, "notify: %s", raw)
	must(t, r.times("refuse", "git clone") == 2 && r.Paused == 1 && r.times("pause", "git clone") == 1, "the rate trips at the third repository and pauses: %s", raw)
	must(t, r.times("refuse", "gh pr list") == 1, "the paused conversation's next use is refused: %s", raw)
	must(t, r.times("ask", "gh pr list") == 0, "reads pass: %s", raw)

	// Text: grouped, with the counts, and nothing changed.
	out, _ := x.do("", "rules", "test", "--replay", "7d")
	t.Logf("%s", out)
	must(t, strings.Contains(out, "watch mode") && strings.Contains(out, "Refused") && strings.Contains(out, "Asked for Touch ID") &&
		strings.Contains(out, "gh secret set") && strings.Contains(out, "Nothing was changed"), "text: %s", out)

	// One rule from standard input, alone.
	r, raw = x.replay("[[rule]]\nwho = \"agents\"\naction = \"read-secret\"\ndecision = \"deny\"\n", "--file", "-")
	must(t, r.Refused == 1 && r.times("refuse", "aws secretsmanager get-secret-value") == 1 && len(r.Groups) == 1 && r.Groups[0].Who[0] == "claude-code", "read-secret: %s", raw)

	// A draft file; -t keeps to one key.
	draft := filepath.Join(x.home, "draft.toml")
	os.WriteFile(draft, []byte("[key.PROD]\nread = \"deny\"\n"), 0o600)
	r, raw = x.replay("", "--file", draft)
	must(t, len(r.Groups) == 0 && r.Refused == 0, "PROD was never used: %s", raw)
	r, raw = x.replay("", "-t", "PROD")
	must(t, r.Uses == 0, "-t: %s", raw)

	// It only reads.
	cur, _ := os.ReadFile(filepath.Join(x.conf, "rules.toml"))
	must(t, string(cur) == src, "rules.toml changed")
	_, err := os.Stat(filepath.Join(x.conf, "rules-rates.json"))
	must(t, os.IsNotExist(err), "a rate count was kept")
	after, _ := x.do("", "alerts", "--json")
	must(t, after == before, "an alert was raised")
	must(t, len(x.prompts()) == 0, "Touch ID was asked")

	// Bad windows are refused.
	_, errb, code := x.run(x.proj, "", x.sandbox.env(x.env...), twBin, "rules", "test", "--replay", "200d")
	must(t, code != 0 && strings.Contains(errb, "90d"), "200d: %s", errb)
	_, errb, code = x.run(x.proj, "", x.sandbox.env(x.env...), twBin, "rules", "test", "--replay", "7d", "--", "gh", "pr", "list")
	must(t, code != 0 && strings.Contains(errb, "not both"), "both: %s", errb)
}

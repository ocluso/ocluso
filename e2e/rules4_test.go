package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The rules as data, and a switch on each.

type ruleJSON struct {
	Kind        string            `json:"kind"`
	Table       string            `json:"table"`
	Number      int               `json:"number"`
	Line        int               `json:"line"`
	End         int               `json:"end"`
	EnabledLine int               `json:"enabled_line"`
	Enabled     bool              `json:"enabled"`
	OffBy       string            `json:"off_by"`
	Keys        []string          `json:"keys"`
	Who         string            `json:"who"`
	Class       []string          `json:"class"`
	When        []string          `json:"when"`
	Decision    string            `json:"decision"`
	Then        string            `json:"then"`
	Sentence    string            `json:"sentence"`
	Decisions   map[string]string `json:"decisions"`
}

type rulesJSON struct {
	Path    string     `json:"path"`
	State   string     `json:"state"`
	Error   string     `json:"error"`
	Watch   bool       `json:"watch"`
	Project string     `json:"project"`
	Rules   []ruleJSON `json:"rules"`
}

func (x *rulesBox) list(args ...string) (l rulesJSON) {
	x.t.Helper()
	out, _ := x.do("", append(append([]string{"rules"}, args...), "--json")...)
	must(x.t, json.Unmarshal([]byte(out), &l) == nil && l.Rules != nil, "rules --json: %s", out)
	return l
}

// flip sets a rule's switch the way the app does: from its place in the
// listing alone.
func (x *rulesBox) flip(r ruleJSON, on bool) {
	x.t.Helper()
	path := filepath.Join(x.conf, "rules.toml")
	b, _ := os.ReadFile(path)
	lines := strings.Split(string(b), "\n")
	set := "enabled = false"
	if on {
		set = "enabled = true"
	}
	if r.EnabledLine > 0 {
		lines[r.EnabledLine-1] = set
	} else {
		lines = slices.Insert(lines, r.Line, set)
	}
	x.rules(strings.Join(lines, "\n"))
}

func TestRulesSwitch(t *testing.T) {
	x := newRulesBox(t)
	must(t, x.list().State == "none", "no file: %+v", x.list())
	x.rules(`watch = false
[key.API_KEY]
read = "allow"

[key.API_KEY.agents]
write = "deny"

[[rule]]
keys = ["API_KEY"]
class = "admin"
when = ["weekends", "weekdays"]
decision = "deny"

[[rule]]
keys = ["OTHER"]
who = "agents"
class = "admin"
decision = "deny"
then = "pause"
`)
	l := x.list()
	must(t, l.State == "unsigned" && !l.Watch && l.Project == "ask" && l.Path == filepath.Join(x.conf, "rules.toml") && len(l.Rules) == 4, "%+v", l)
	a, r := l.Rules[1], l.Rules[2]
	must(t, a.Kind == "decisions" && a.Table == "key.API_KEY.agents" && a.Who == "agents" && a.Enabled && a.Decisions["write"] == "deny" && a.Line == 5 && a.End == 6, "%+v", a)
	must(t, r.Kind == "rule" && r.Number == 1 && r.Table == "rule" && slices.Equal(r.Keys, []string{"API_KEY"}) && slices.Equal(r.Class, []string{"admin"}) && len(r.When) == 2 && r.Decision == "deny" &&
		r.Line == 8 && r.End == 12 && r.EnabledLine == 0 && r.Enabled && strings.HasPrefix(r.Sentence, "Everyone, you included, may not use API_KEY"), "%+v", r)
	must(t, l.Rules[3].Then == "pause", "%+v", l.Rules[3])
	must(t, len(x.list("explain", "API_KEY").Rules) == 3 && len(x.list("explain", "OTHER").Rules) == 1, "one key: %+v", x.list("explain", "API_KEY"))

	// Off, the rule and the table count for nothing; on again, they do.
	admin, write := []string{"gh", "secret", "set", "X"}, []string{"gh", "pr", "create"}
	_, got := x.with(x.proj, nil, admin...)
	must(t, !got, "the rule doesn't hold")
	x.flip(r, false)
	out, got := x.with(x.proj, nil, admin...)
	must(t, got, "a rule that is off refused: %s", out)
	l = x.list()
	must(t, !l.Rules[2].Enabled && l.Rules[2].EnabledLine == 9 && l.Rules[2].Sentence == r.Sentence, "%+v", l.Rules[2])
	x.flip(l.Rules[2], true)
	_, got = x.with(x.proj, nil, admin...)
	must(t, !got && x.list().Rules[2].Enabled, "on again doesn't hold")
	_, got = x.with(x.proj, claude1, write...)
	must(t, !got, "the agents' table doesn't hold")
	x.flip(x.list().Rules[1], false)
	out, got = x.with(x.proj, claude1, write...)
	must(t, got, "a table that is off refused: %s", out)
	out, _ = x.do("", "rules", "explain", "API_KEY")
	must(t, strings.Contains(out, "agents write = deny (off)"), "explain: %s", out)
	out, _ = x.do("", "rules", "report")
	must(t, strings.Contains(out, "Off now") && strings.Contains(out, "[key.API_KEY.agents]: write = deny"), "report: %s", out)
	out, _ = x.do("", "rules", "report", "--json")
	must(t, strings.Contains(out, `"off":["[key.API_KEY.agents]: write = deny"]`), "report --json: %s", out)

	// [key.X] off takes the tables under it with it.
	x.rules("watch = false\n[key.API_KEY]\nenabled = false\nread = \"deny\"\n[key.API_KEY.agents]\nread = \"deny\"\n")
	_, got = x.with(x.proj, claude1, "gh", "pr", "list")
	l = x.list()
	must(t, got && !l.Rules[0].Enabled && l.Rules[1].Enabled && l.Rules[1].OffBy == "key.API_KEY", "%+v", l)
	out, _ = x.do("", "rules", "test", "--", "gh", "pr", "list")
	must(t, strings.Contains(out, "the rules for this key are off"), "test: %s", out)

	// A file that can't be read: said, with its line.
	x.rules("watch = false\n[[rule]]\nenabled = maybe\n")
	l = x.list()
	must(t, l.State == "broken" && strings.Contains(l.Error, "line 3") && len(l.Rules) == 0, "%+v", l)

	// Off for the guard's read-secret alerts takes a rule that is on.
	x.rules("watch = false\n[[rule]]\nenabled = false\nwho = \"agents\"\naction = \"read-secret\"\ndecision = \"allow\"\n")
	in := `{"session_id":"11111111-aaaa-4aaa-8aaa-111111111111","tool_name":"Bash","tool_input":{"command":"security find-generic-password -s x -w"},"cwd":"` + x.proj + `"}`
	x.run(x.proj, in, x.sandbox.env(append(append([]string{}, x.env...), claude1...)...), twBin, "hook", "claude-pre-tool-use")
	out, _ = x.do("", "alerts", "--json")
	must(t, strings.Contains(out, `guard: keychain-cli`), "no alert: %s", out)
}

func TestRulesSwitchSigned(t *testing.T) {
	x := newRulesBox(t)
	signed := "watch = false\n[[rule]]\nkeys = [\"API_KEY\"]\nclass = \"admin\"\ndecision = \"deny\"\n"
	x.rules(signed)
	out, code := x.do("", "rules", "apply")
	must(t, code == 0 && x.list().State == "signed", "apply: %s", out)
	admin := []string{"gh", "secret", "set", "X"}

	// Turned off in the file, it still holds until it is signed.
	x.flip(x.list().Rules[0], false)
	l := x.list()
	must(t, l.State == "changed" && !l.Rules[0].Enabled, "%+v", l)
	_, got := x.with(x.proj, nil, admin...)
	must(t, !got, "turned off without a signature")
	out, _ = x.do("", "rules", "report", "--json")
	must(t, strings.Contains(out, `"off":[]`), "report says off, and it still holds: %s", out)
	// Applying says which rule, not only "+ enabled = false".
	out, code = x.do("", "rules", "apply")
	must(t, code == 0 && strings.Contains(out, "Turned off, so no longer in force:\n  [[rule]] 1: Everyone, you included, may not use API_KEY for admin actions."), "apply: %s", out)
	_, got = x.with(x.proj, nil, admin...)
	must(t, got, "still refused after signing it off")
	// On again counts at once: it is stricter.
	x.flip(x.list().Rules[0], true)
	_, got = x.with(x.proj, nil, admin...)
	must(t, !got, "on again waits for a signature")

	// The file gone: the applied copy, which has no place in a file.
	os.Remove(filepath.Join(x.conf, "rules.toml"))
	l = x.list()
	must(t, l.State == "missing" && len(l.Rules) == 1 && l.Rules[0].Line == 0 && !l.Rules[0].Enabled, "%+v", l)

	// An agent can propose a rule off only in the place of one, and it waits.
	x.rules(signed)
	off := "enabled = false\nkeys = [\"API_KEY\"]\nclass = \"admin\"\ndecision = \"deny\"\n"
	out, code = x.propose(claude1, off)
	must(t, code != 0 && strings.Contains(out, "is off changes nothing"), "a new rule, off: %s", out)
	out, code = x.propose(claude1, off, "--replaces", "1")
	p := x.proposals()[0]
	must(t, code == 0 && p.State == "waiting" && strings.HasPrefix(p.Sentence, "Off, so it holds for nothing: ") && strings.Contains(p.Rule, "enabled = false"), "replace: %s %+v", out, p)
	_, got = x.with(x.proj, nil, admin...)
	must(t, !got, "a waiting proposal turned a rule off")
	out, code = x.do("", "rules", "accept", p.ID)
	must(t, code == 0, "accept: %s", out)
	_, got = x.with(x.proj, nil, admin...)
	must(t, got, "accepted, and it still holds: %s", out)
}

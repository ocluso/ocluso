package rules

import (
	"strings"
	"testing"
)

func TestOneAgent(t *testing.T) {
	s := mustParse(t, `watch = false
[key.A]
read = "allow"
write = "allow"
[key.A.agents]
write = "touch-id 15m"
[key.A.agents.codex]
write = "deny"
[key.A.agents."mcp:my-tool"]
read = "deny"
[[rule]]
who = "Claude Code"
keys = ["A"]
class = "read"
decision = "notify"
`)
	do := func(cmd string, w Who) Result {
		f := strings.Fields(cmd)
		return Decide([]*Set{s}, Use{Key: "A", Action: Classify(f[0], f[1:]), Who: w})
	}
	for _, c := range []struct {
		cmd  string
		who  Who
		want string
	}{
		{"gh pr create", Who{Agent: "codex"}, "deny"},
		{"gh pr create", Who{Agent: "claude-code"}, "touch-id 15m"},
		{"gh pr create", Who{}, "allow"},
		{"gh pr list", Who{Agent: "codex"}, "allow"},
		{"gh pr list", Who{Agent: "claude-code"}, "notify"},
		{"gh pr list", Who{Agent: "mcp:my-tool"}, "deny"},
		// Another spelling in a variable is the same agent.
		{"gh pr create", Who{Agent: "CODEX"}, "deny"},
		// A variable that says another name: the running program still counts.
		{"gh pr create", Who{Agent: "zed", Tree: "codex"}, "deny"},
	} {
		if r := do(c.cmd, c.who); r.Decision.String() != c.want {
			t.Errorf("%s by %+v: %v, want %s (%v)", c.cmd, c.who, r.Decision, c.want, r.Because)
		}
	}
	r := do("gh pr create", Who{Agent: "codex"})
	if got := Sentence("A", Classify("gh", []string{"pr", "create"}), r); !strings.HasPrefix(got, "A is closed for write actions to Codex, such as gh pr create (rules.toml: key.A.agents.codex.write") {
		t.Errorf("sentence: %s", got)
	}
	if x := s.Rules[0]; x.Who != "claude-code" || !x.AgentsOnly() || !strings.HasPrefix(x.Describe(), "Claude Code may, with an alert, use A") || !strings.Contains(x.TOML(""), `who = "claude-code"`) {
		t.Errorf("%+v %s", x, x.Describe())
	}

	// The switch of .agents is one for the agents under it too.
	off := mustParse(t, "[key.A.agents]\nenabled = false\n[key.A.agents.codex]\nwrite = \"deny\"\n")
	if off.Entries[1].OffBy() != "key.A.agents" || Decide([]*Set{off}, Use{Key: "A", Action: Classify("gh", []string{"pr", "create"}), Who: Who{Agent: "codex"}}).Ruled {
		t.Errorf("off by %q", off.Entries[1].OffBy())
	}
	if l := strings.Join(Explain([]*Set{off}, "A", ""), "\n"); !strings.Contains(l, "codex write = deny (off, as [key.A.agents] is)") {
		t.Errorf("explain: %s", l)
	}
	one := mustParse(t, "[key.A.agents]\nwrite = \"deny\"\n[key.A.agents.codex]\nenabled = false\nread = \"deny\"\n")
	if r := Decide([]*Set{one}, Use{Key: "A", Action: Classify("gh", []string{"pr", "create"}), Who: Who{Agent: "codex"}}); r.Decision.Kind != Deny {
		t.Errorf("one agent's switch turned off the table for all: %v", r.Decision)
	}
}

func TestNobody(t *testing.T) {
	s := mustParse(t, `watch = false
[key.A]
read = "allow"
write = "touch-id 15m"
[key.A.nobody]
write = "deny"
[[rule]]
who = "nobody"
keys = ["A"]
class = "admin"
decision = "touch-id each"
`)
	do := func(cmd string, w Who) Result {
		f := strings.Fields(cmd)
		return Decide([]*Set{s}, Use{Key: "A", Action: Classify(f[0], f[1:]), Who: w})
	}
	for _, c := range []struct {
		cmd  string
		who  Who
		want string
	}{
		{"gh pr create", Who{}, "touch-id 15m"},
		{"gh pr create", Who{Nobody: true}, "deny"},
		{"gh pr create", Who{Nobody: true, Agent: "claude-code"}, "deny"}, // an agent run by cron
		{"gh pr create", Who{Remote: true}, "touch-id 15m"},               // SSH has its own
		{"gh secret set X", Who{Nobody: true}, "touch-id each"},
		{"gh secret set X", Who{}, "allow"},
	} {
		if r := do(c.cmd, c.who); r.Decision.String() != c.want {
			t.Errorf("%s by %s: %v, want %s", c.cmd, c.who, r.Decision, c.want)
		}
	}
	// It may still ask: the Mac's screen may have somebody in front of it.
	if r := do("gh secret set X", Who{Nobody: true}); r.RemoteRefused {
		t.Error("a background job's question is refused unasked")
	}
	if got := Sentence("A", Classify("gh", []string{"pr", "create"}), do("gh pr create", Who{Nobody: true})); !strings.Contains(got, "with nobody at the Mac") {
		t.Errorf("sentence: %s", got)
	}
	if got := s.Rules[0].Describe(); got != "Commands with nobody at the Mac need Touch ID every time to use A for admin actions." || s.Rules[0].AgentsOnly() {
		t.Errorf("describe: %s", got)
	}
}

func TestWhoRefuses(t *testing.T) {
	for _, src := range []string{
		"[key.A.agents.codx]\nread = \"deny\"\n", // a typo would hold for nobody
		"[key.A.codex]\nread = \"deny\"\n",
		"[key.A.agents.nobody]\nread = \"deny\"\n",
		"[key.A.ssh.codex]\nread = \"deny\"\n",
		"[[key.A.agents.codex]]\nread = \"deny\"\n",
		"[key.A.agents.claude]\nread = \"deny\"\n[key.A.agents.claude-code]\nread = \"deny\"\n", // the same one twice
		"[[rule]]\nwho = \"codx\"\nkeys = [\"A\"]\nclass = \"read\"\ndecision = \"deny\"\n",
		"[[rule]]\nwho = \"nobody\"\nkeys = [\"A\"]\nclass = \"read\"\ndecision = \"deny\"\nthen = \"pause\"\n",
	} {
		if _, err := Parse(src, "rules.toml", ""); err == nil {
			t.Errorf("accepted:\n%s", src)
		}
	}
	mustParse(t, "[[rule]]\nwho = \"codex\"\naction = \"clone\"\nrate = \"5 repos / 10m\"\ndecision = \"deny\"\nthen = \"pause\"\n")
}

// A table of decisions is said in words, for whom and how, like a rule.
func TestTableSentence(t *testing.T) {
	s, err := Parse(`
[key.A.agents.codex]
write = "deny"
admin = "deny"
[key.A.nobody]
read = "deny"
[key.B]
unknown = "deny"
[key.C.ssh]
read = "notify"
write = "touch-id 2h"
admin = "touch-id each"
[provider.github]
admin = "approve"
[key.D]
enabled = false
`, "", "")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"key.A.agents.codex": "Codex may not use A for write or admin actions.",
		"key.A.nobody":       "Commands with nobody at the Mac may not use A for read actions.",
		"key.B":              "Everyone, you included, may not use B for unknown actions.",
		"key.C.ssh":          "Anyone over SSH may, with an alert, use C for read actions. Anyone over SSH needs Touch ID (2h at a time) to use C for write actions. Anyone over SSH needs Touch ID every time to use C for admin actions.",
		"provider.github":    "Everyone, you included, needs the company's approval to use any github key for admin actions.",
		"key.D":              "No decisions about D.",
	}
	for _, e := range s.Entries {
		if got := e.Sentence(); got != want[e.Name] {
			t.Errorf("%s: %q, want %q", e.Name, got, want[e.Name])
		}
	}
}

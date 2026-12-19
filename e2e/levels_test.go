package e2e

import (
	"encoding/json"
	"strings"
	"testing"
)

type levelRow struct {
	Name, Level, SetBy, Enforced, Why, Reach, Chosen string
	Falls                                            bool
}

func (b *touchBox) levels() (floor string, rows map[string]levelRow) {
	b.t.Helper()
	out, code := b.do("", "level", "--json")
	var got struct {
		Floor string
		Keys  []struct {
			Name     string
			Level    string
			SetBy    string `json:"set_by"`
			Chosen   string
			Enforced string
			Why      string
			Reach    string
			Falls    bool `json:"falls_back"`
		}
	}
	must(b.t, code == 0 && json.Unmarshal([]byte(out), &got) == nil, "level --json: %d %s", code, out)
	rows = map[string]levelRow{}
	for _, k := range got.Keys {
		rows[k.Name] = levelRow{Name: k.Name, Level: k.Level, SetBy: k.SetBy, Enforced: k.Enforced, Why: k.Why, Reach: k.Reach, Chosen: k.Chosen, Falls: k.Falls}
	}
	return got.Floor, rows
}

func (b *touchBox) logged(what string) bool {
	b.t.Helper()
	out, _ := b.do("", "log", "--json", "--event", "edit")
	return strings.Contains(strings.ReplaceAll(out, `\u003e`, ">"), what) // JSON spells > so
}

// The flags people know are levels, and stay working.
func TestLevelsFromFlags(t *testing.T) {
	b := newTouchBox(t)
	b.do(randomToken("ghp_", 36), "add", "GITHUB_TOKEN")
	b.do(randomToken("sk-proj-", 48), "add", "OPENAI_API_KEY")
	b.do(randomToken("prod_", 36), "add", "PROD_KEY", "--no-touch-id", "--agents")
	b.person("yes")
	out, code := b.do("", "edit", "PROD_KEY", "--touch-id")
	must(t, code == 0, "%s", out)
	out, code = b.do("", "edit", "OPENAI_API_KEY", "--stand-in")
	must(t, code == 0, "%s", out)
	b.prompts()

	floor, rows := b.levels()
	must(t, floor == "standard", "floor %q", floor)
	must(t, rows["GITHUB_TOKEN"].Level == "standard" && rows["GITHUB_TOKEN"].SetBy == "default", "%+v", rows["GITHUB_TOKEN"])
	must(t, rows["PROD_KEY"].Level == "ask" && rows["PROD_KEY"].SetBy == "settings" && rows["PROD_KEY"].Enforced == "ask", "--touch-id is Ask: %+v", rows["PROD_KEY"])
	must(t, rows["OPENAI_API_KEY"].Level == "never-handed-out" && rows["OPENAI_API_KEY"].Enforced == "never-handed-out", "--stand-in is Never handed out: %+v", rows["OPENAI_API_KEY"])
	must(t, rows["GITHUB_TOKEN"].Reach == "ask", "a GitHub token has no stand-in: %+v", rows["GITHUB_TOKEN"])

	out, _ = b.do("", "level")
	must(t, strings.Contains(out, "Every key is at least Standard") && strings.Contains(out, "not Never handed out"), "%s", out)
}

// A key whose level has no mechanism asks before it is handed out.
func TestLevelsFallBackToAsk(t *testing.T) {
	b := newTouchBox(t)
	v := randomToken("ghp_", 36)
	b.do(v, "add", "GITHUB_TOKEN")

	// An agent may raise it. It isn't sealed then: that takes the person.
	out, code := b.agent("edit", "GITHUB_TOKEN", "--level", "never-handed-out")
	must(t, code == 0 && strings.Contains(out, "falls back to Ask") && strings.Contains(out, "ocluso edit GITHUB_TOKEN --touch-id"), "%d %s", code, out)
	must(t, len(b.prompts()) == 0 && b.stored("ocluso", "GITHUB_TOKEN"), "an agent's raise sealed the key")
	_, rows := b.levels()
	must(t, rows["GITHUB_TOKEN"].Falls && rows["GITHUB_TOKEN"].Enforced == "ask" && strings.Contains(rows["GITHUB_TOKEN"].Why, "stand-in"), "%+v", rows["GITHUB_TOKEN"])
	must(t, b.logged("level standard -> never-handed-out"), "the raise was not logged")

	// Every use asks now, and "no" refuses it.
	must(t, b.gives("GITHUB_TOKEN", v), "the key no longer works")
	b.do("", "run", "-t", "GITHUB_TOKEN", "--", "true")
	p := b.prompts()
	must(t, len(p) == 1 && strings.HasPrefix(p[0], "give GITHUB_TOKEN to "), "asked first: %q", p)
	b.person("cancelled")
	out, code = b.do("", "run", "-t", "GITHUB_TOKEN", "--", "echo", "RAN")
	must(t, code != 0 && !strings.Contains(out, "RAN"), "a declined key was handed out: %s", out)
	b.person("yes")
	b.prompts()

	// Nothing that only looks around asks.
	for _, c := range [][]string{{"list"}, {"level"}, {"check"}, {"seen"}, {"where"}} {
		out, _ = b.do("", c...)
		must(t, len(b.prompts()) == 0, "%v asked: %s", c, out)
	}
}

// Lowering: people only, Touch ID from Ask up, logged with both levels.
func TestLevelsLowering(t *testing.T) {
	b := newTouchBox(t)
	v := randomToken("ghp_", 36)
	b.do(v, "add", "GITHUB_TOKEN")
	b.do(randomToken("sk-proj-", 48), "add", "OPENAI_API_KEY", "--stand-in")

	// A person's Ask seals the key.
	b.person("yes")
	out, code := b.do("", "edit", "GITHUB_TOKEN", "--level", "ask")
	must(t, code == 0 && !b.stored("ocluso", "GITHUB_TOKEN") && b.stored("ocluso-touch-id", "GITHUB_TOKEN"), "%d %s", code, out)
	b.prompts()

	out, code = b.agent("edit", "GITHUB_TOKEN", "--level", "standard")
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "an agent lowered a level: %s", out)
	out, code = b.agent("edit", "OPENAI_API_KEY", "--no-stand-in")
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "an agent took the stand-in away: %s", out)

	// "No" leaves it as it was.
	b.person("cancelled")
	out, code = b.do("", "edit", "OPENAI_API_KEY", "--level", "standard")
	_, rows := b.levels()
	must(t, code != 0 && rows["OPENAI_API_KEY"].Level == "never-handed-out", "lowered after a no: %s %+v", out, rows["OPENAI_API_KEY"])
	b.prompts()
	b.person("yes")
	out, code = b.do("", "edit", "OPENAI_API_KEY", "--no-stand-in")
	p := b.prompts()
	must(t, code == 0 && len(p) == 1 && strings.Contains(p[0], "lower OPENAI_API_KEY from Never handed out to Standard"), "--no-stand-in: %s %q", out, p)
	must(t, b.logged("level never-handed-out -> standard"), "not logged")

	// Out of its seal: opening it is the question.
	out, code = b.do("", "edit", "GITHUB_TOKEN", "--level", "standard")
	p = b.prompts()
	must(t, code == 0 && len(p) == 1 && b.stored("ocluso", "GITHUB_TOKEN") && !b.stored("ocluso-touch-id", "GITHUB_TOKEN"), "%s %q", out, p)
	must(t, b.logged("level ask -> standard"), "not logged")
	must(t, b.gives("GITHUB_TOKEN", v), "the key no longer works")
	b.do("", "run", "-t", "GITHUB_TOKEN", "--", "true")
	must(t, len(b.prompts()) == 0, "Standard still asks")

	// A level asked for without a seal: lowering it asks too.
	b.agent("edit", "GITHUB_TOKEN", "--level", "ask")
	b.person("cancelled")
	out, code = b.do("", "edit", "GITHUB_TOKEN", "--level", "standard")
	must(t, code != 0 && len(b.prompts()) == 1, "lowered without Touch ID: %s", out)
	b.person("yes")
	out, code = b.do("", "edit", "GITHUB_TOKEN", "--level", "standard")
	p = b.prompts()
	must(t, code == 0 && len(p) == 1 && strings.Contains(p[0], "lower GITHUB_TOKEN from Ask to Standard"), "%s %q", out, p)
}

// The floor: every key at least, new keys start there, lowering it is a person's.
func TestLevelsFloor(t *testing.T) {
	b := newTouchBox(t)
	v := randomToken("ghp_", 36)
	b.do(v, "add", "GITHUB_TOKEN")

	out, code := b.agent("level", "--floor", "ask")
	must(t, code == 0 && strings.Contains(out, "at least Ask") && strings.Contains(out, "1 key"), "an agent may raise the floor: %d %s", code, out)
	_, rows := b.levels()
	must(t, rows["GITHUB_TOKEN"].Level == "ask" && rows["GITHUB_TOKEN"].SetBy == "floor", "%+v", rows["GITHUB_TOKEN"])
	must(t, b.gives("GITHUB_TOKEN", v), "the key no longer works")
	b.do("", "run", "-t", "GITHUB_TOKEN", "--", "true")
	must(t, len(b.prompts()) == 1, "a key at the floor of Ask didn't ask")

	b.do(randomToken("npm_", 36), "add", "NPM_TOKEN")
	_, rows = b.levels()
	must(t, rows["NPM_TOKEN"].Chosen == "ask", "a new key starts at the floor: %+v", rows["NPM_TOKEN"])
	out, code = b.do("", "edit", "NPM_TOKEN", "--level", "standard")
	must(t, code != 0 && strings.Contains(out, "--floor"), "below the floor: %s", out)

	out, code = b.agent("level", "--floor", "standard")
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "an agent lowered the floor: %s", out)
	b.person("cancelled")
	out, code = b.do("", "level", "--floor", "standard")
	floor, _ := b.levels()
	must(t, code != 0 && floor == "ask", "lowered after a no: %s", out)
	b.prompts()
	b.person("yes")
	out, code = b.do("", "level", "--floor", "standard")
	p := b.prompts()
	floor, rows = b.levels()
	must(t, code == 0 && floor == "standard" && len(p) == 1 && strings.Contains(p[0], "lower every key from Ask to Standard"), "%s %q", out, p)
	must(t, b.logged("floor ask -> standard"), "not logged")
	must(t, rows["GITHUB_TOKEN"].Level == "standard" && rows["NPM_TOKEN"].Level == "ask", "the floor took keys down with it: %+v", rows)
}

package e2e

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// A use that nobody was asked about, because an approval was still open, is
// marked in the log, and `ocluso log --earlier-yes` lists exactly those: not
// what was asked about, and not what never asks.
func TestEarlierYes(t *testing.T) {
	x, _, _ := newTimedBox(t)
	out, code := x.do("", "lock", x.proj, "--every", "1h")
	must(t, code == 0, "%s", out)
	type entry struct {
		Event, Earlier, Ref string
		Tokens              []string
	}
	list := func() []entry {
		t.Helper()
		var l struct{ Entries []entry }
		js, _, _ := x.run(x.home, "", x.sandbox.env(x.env...), twBin, "log", "--earlier-yes", "--json", "-n", "0")
		must(t, json.Unmarshal([]byte(js), &l) == nil, "log --json: %s", js)
		return l.Entries
	}

	// Asked: that use is yours. Nothing to list.
	out, got := x.uses(x.proj, nil, "API_KEY")
	must(t, got && len(x.prompts()) == 1, "the first use: %s", out)
	must(t, len(list()) == 0, "a use that was asked about is listed: %v", list())
	lg, _ := x.do("", "log", "--earlier-yes")
	must(t, strings.Contains(lg, "Nothing went through on an earlier yes"), "nothing yet: %s", lg)

	// Inside the hour: no question, and the log says which yes it was.
	out, got = x.uses(filepath.Join(x.proj, "src"), nil, "API_KEY")
	must(t, got && len(x.prompts()) == 0, "the second use: %s", out)
	l := list()
	must(t, len(l) == 1 && l[0].Event == "access" && l[0].Tokens[0] == "API_KEY" &&
		strings.HasPrefix(l[0].Earlier, "yes for ") && strings.Contains(l[0].Earlier, "shop, open until "), "the second use in the log: %+v", l)
	lg, _ = x.do("", "log", "--earlier-yes")
	must(t, strings.Contains(lg, "on your yes for ") && strings.Contains(lg, "API_KEY") && strings.Count(strings.TrimSpace(lg), "\n") == 0, "as a table: %s", lg)
	tr, _ := x.do("", "log", "--trace", l[0].Ref)
	must(t, strings.Contains(tr, "Nobody was asked this time: it went through on your yes for "), "its trace: %s", tr)

	// Outside the folder the key never asks: that is no earlier yes.
	out, got = x.uses(x.other, nil, "API_KEY")
	must(t, got && len(x.prompts()) == 0 && len(list()) == 1, "a key that doesn't ask there: %s %v", out, list())

	// Another asker is asked itself; its next use goes through on its own yes.
	out, got = x.uses(x.proj, claude1, "API_KEY", "PROD")
	must(t, got && len(x.prompts()) == 1 && len(list()) == 1, "an agent's first use: %s %v", out, list())
	out, got = x.uses(x.proj, claude1, "PROD")
	l = list()
	must(t, got && len(x.prompts()) == 0 && len(l) == 2, "an agent's second use: %s %+v", out, l)
	agents, _, _ := x.run(x.home, "", x.sandbox.env(x.env...), twBin, "log", "--earlier-yes", "--agents", "--json", "-n", "0")
	must(t, strings.Count(agents, `"earlier"`) == 1 && strings.Contains(agents, "PROD"), "only the agent's: %s", agents)

	// Closed: asked again, so nothing new in the list.
	x.do("", "lock")
	out, got = x.uses(x.proj, nil, "API_KEY")
	must(t, got && len(x.prompts()) == 1 && len(list()) == 2, "after ocluso lock: %s %v", out, list())

	// A Touch ID key with a time of its own, outside the folder.
	out, code = x.do("", "edit", "PROD", "--every", "15m")
	must(t, code == 0, "%s", out)
	out, got = x.uses(x.other, nil, "PROD")
	must(t, got && len(x.prompts()) == 1 && len(list()) == 2, "the key's first use: %s", out)
	out, got = x.uses(x.other, nil, "PROD")
	l = list()
	must(t, got && len(x.prompts()) == 0 && len(l) == 3, "the key's second use: %s %+v", out, l)
	must(t, strings.Contains(l[0].Earlier+l[1].Earlier+l[2].Earlier, "yes for PROD, open until "), "which yes: %+v", l)
}

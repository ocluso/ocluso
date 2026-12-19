package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Ask each time: AI agents in a folder ask for Touch ID at every use of a
// key; the person in a terminal is not asked; no window lasts, even where a
// timed folder would keep one; agents can't turn it off.
func TestAgentsAskEachTime(t *testing.T) {
	x, _, _ := newTimedBox(t)
	out, code := x.agent("lock", x.proj, "--agents")
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "an agent chose where agents ask: %s", out)
	out, code = x.do("", "lock", x.proj, "--agents", "--every", "1h")
	must(t, code != 0 && strings.Contains(out, "every use"), "--agents took --every: %s", out)
	out, code = x.do("", "lock", x.proj, "--agents")
	must(t, code == 0 && strings.Contains(out, "every use") && strings.Contains(out, "--agents --off"), "%s", out)
	x.prompts()

	// You in a terminal: not asked, here or below.
	out, got := x.uses(filepath.Join(x.proj, "src"), nil, "API_KEY")
	must(t, got && len(x.prompts()) == 0, "a person was asked: %s", out)

	// An agent: asked at every use, here and below, never elsewhere.
	for i := range 2 {
		out, got = x.uses(filepath.Join(x.proj, "src"), claude1, "API_KEY")
		must(t, got, "use %d refused after yes: %s", i, out)
		p := x.prompts()
		must(t, len(p) == 1 && strings.Contains(p[0], "claude") && strings.Contains(p[0], "shop"), "use %d prompts: %q", i, p)
	}
	_, got = x.uses(x.other, claude1, "API_KEY")
	must(t, got && len(x.prompts()) == 0, "an agent was asked outside the folder")

	// A Touch ID key and a plain one: one prompt opens both.
	out, got = x.uses(x.proj, claude1, "API_KEY", "PROD")
	must(t, got, "%s", out)
	must(t, len(x.prompts()) == 1, "two keys, more than one prompt")

	// A timed folder there keeps a window for the person, never for agents.
	out, code = x.do("", "lock", x.proj, "--every", "1h")
	must(t, code == 0, "%s", out)
	_, got = x.uses(x.proj, nil, "API_KEY")
	must(t, got && len(x.prompts()) == 1, "the timed folder stopped asking the person")
	for i := range 2 {
		out, got = x.uses(x.proj, claude1, "API_KEY")
		must(t, got && len(x.prompts()) == 1, "use %d: an agent got a window: %s", i, out)
	}
	x.do("", "lock", x.proj, "--off")
	x.do("", "lock")
	x.prompts()

	// Declined: refused, and logged with the reason.
	x.person("cancelled")
	out, got = x.uses(x.proj, claude2, "API_KEY")
	must(t, !got, "used after no: %s", out)
	must(t, strings.Contains(out, "every use"), "the refusal didn't say why: %s", out)
	x.prompts()
	x.person("yes")
	out, got = x.uses(x.proj, claude1, "API_KEY")
	must(t, !got && strings.Contains(out, "declined a moment ago") && len(x.prompts()) == 0, "an agent asked again right after a no: %s", out)
	os.Remove(filepath.Join(x.conf, "touch-id-declined")) // as if the pause were over
	log, _ := x.do("", "log", "--json", "--event", "denied")
	must(t, strings.Contains(log, "AI agents ask for Touch ID at every use in ~/shop"), "no denied entry with the reason: %s", log)
	log, _ = x.do("", "log", "--json", "--event", "unlock")
	must(t, strings.Contains(log, "at every use in ~/shop; approved for this command only"), "no unlock entry with the reason: %s", log)

	// Listed, for the app and for people.
	js, _, _ := x.run(x.home, "", x.sandbox.env(x.env...), twBin, "lock", "--list", "--json")
	var l struct {
		AgentsEach    []string `json:"agents_each"`
		AgentsScratch bool     `json:"agents_scratch"`
		Scratch       []string `json:"scratch_folders"`
	}
	must(t, json.Unmarshal([]byte(js), &l) == nil && len(l.AgentsEach) == 1 && l.AgentsEach[0] == x.proj && !l.AgentsScratch && len(l.Scratch) > 0, "%s", js)
	out, _ = x.do("", "lock", "--list")
	must(t, strings.Contains(out, "AI agents ask for Touch ID at every use") && strings.Contains(out, "shop"), "%s", out)

	// Off: never by an agent, and by a person only with Touch ID.
	out, code = x.agent("lock", x.proj, "--agents", "--off")
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "an agent turned it off: %s", out)
	x.person("cancelled")
	out, code = x.do("", "lock", x.proj, "--agents", "--off")
	must(t, code != 0 && strings.Contains(out, "nothing was changed"), "turned off without Touch ID: %s", out)
	x.prompts()
	x.person("yes")
	out, got = x.uses(x.proj, claude1, "API_KEY")
	p := x.prompts()
	must(t, got && len(p) == 1, "a declined --off changed the setting: %s %q", out, p)
	out, code = x.do("", "lock", x.proj, "--agents", "--off")
	must(t, code == 0 && strings.Contains(out, "no longer"), "%s", out)
	must(t, len(x.prompts()) == 1, "--off didn't ask for Touch ID")
	_, got = x.uses(x.proj, claude1, "API_KEY")
	must(t, got && len(x.prompts()) == 0, "an agent was asked after --off")
}

// Scratch folders are one choice, for agents only.
func TestAgentsAskEachTimeScratch(t *testing.T) {
	x, _, _ := newTimedBox(t)
	scratch, err := os.MkdirTemp("/tmp", "scr")
	must(t, err == nil, "%v", err)
	t.Cleanup(func() { os.RemoveAll(scratch) })
	out, code := x.do("", "lock", "--scratch")
	must(t, code != 0 && strings.Contains(out, "--agents"), "%s", out)
	out, code = x.do("", "lock", "--scratch", "--agents")
	must(t, code == 0 && strings.Contains(out, "scratch folders") && strings.Contains(out, "/tmp"), "%s", out)
	x.prompts()

	_, got := x.uses(scratch, nil, "API_KEY")
	must(t, got && len(x.prompts()) == 0, "a person was asked in a scratch folder")
	for i := range 2 {
		out, got = x.uses(scratch, claude1, "API_KEY")
		must(t, got, "%s", out)
		p := x.prompts()
		must(t, len(p) == 1 && strings.Contains(p[0], "scratch folders"), "use %d prompts: %q", i, p)
	}
	_, got = x.uses(x.proj, claude1, "API_KEY")
	must(t, got && len(x.prompts()) == 0, "an agent was asked in a project")

	out, _ = x.do("", "lock", "--list")
	must(t, strings.Contains(out, "scratch folders"), "%s", out)
	out, code = x.agent("lock", "--scratch", "--agents", "--off")
	must(t, code != 0, "an agent turned it off: %s", out)
	out, code = x.do("", "lock", "--scratch", "--agents", "--off")
	must(t, code == 0, "%s", out)
	x.prompts()
	_, got = x.uses(scratch, claude1, "API_KEY")
	must(t, got && len(x.prompts()) == 0, "asked after --off")
}

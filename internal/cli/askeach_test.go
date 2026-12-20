package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAgentScratch(t *testing.T) {
	home := t.TempDir()
	if r, err := filepath.EvalSymlinks(home); err == nil {
		home = r
	}
	t.Setenv("HOME", home)
	for dir, want := range map[string]bool{
		"/tmp":                                  true,
		"/tmp/x/y":                              true,
		"/private/tmp/claude-501/s":             true,
		"/var/folders/ab/T/go-build":            true,
		"/var/tmp/z":                            true,
		"/tmpfoo":                               false, // a name that starts the same
		"/Users/someone/Projects/x":             false,
		"relative/tmp":                          false,
		home:                                    false,
		filepath.Join(home, "Projects", "shop"): false,
		filepath.Join(home, ".gemini", "tmp", "abc"): true, // an agent's scratch space in your home
	} {
		if got := agentScratch(dir); got != want {
			t.Errorf("agentScratch(%q) = %v, want %v", dir, got, want)
		}
	}
	// A home in a temporary folder is still yours.
	inTmp, err := os.MkdirTemp("/tmp", "home")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(inTmp)
	inTmp = physical(inTmp)
	t.Setenv("HOME", inTmp)
	if agentScratch(filepath.Join(inTmp, "proj")) {
		t.Errorf("a folder in a home under /tmp counted as scratch")
	}
	if !agentScratch(filepath.Join(inTmp, ".gemini", "tmp", "x")) {
		t.Errorf("Gemini's scratch in a home under /tmp did not count")
	}
	// A relative folder is never scratch, even when ocluso runs in /tmp.
	t.Setenv("HOME", home)
	cwd, err := os.MkdirTemp("/tmp", "cwd")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(cwd)
	t.Chdir(cwd)
	if agentScratch("relative/tmp") {
		t.Errorf("agentScratch(%q) run from %s = true, want false", "relative/tmp", cwd)
	}
}

func TestEachPlace(t *testing.T) {
	home := t.TempDir()
	home = physical(home)
	t.Setenv("HOME", home)
	proj := filepath.Join(home, "shop")
	sub := filepath.Join(proj, "src", "deep")
	other := filepath.Join(home, "shopping") // shares the start of the name
	for _, d := range []string{sub, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ts := timedSettings{AgentsEach: []string{proj, sub}}
	cases := []struct {
		dir, want string
	}{
		{proj, "~/shop"},
		{filepath.Join(proj, "src"), "~/shop"},
		{sub, "~/shop/src/deep"}, // the deepest wins
		{other, ""},
		{"/tmp", ""}, // scratch is off
	}
	for _, c := range cases {
		if got := eachPlace(ts, c.dir); got != c.want {
			t.Errorf("eachPlace(%q) = %q, want %q", c.dir, got, c.want)
		}
	}
	ts.AgentsScratch = true
	if got := eachPlace(ts, "/tmp/x"); got != scratchMark {
		t.Errorf("eachPlace(/tmp/x) with scratch = %q", got)
	}
	if got := eachPlace(ts, other); got != "" {
		t.Errorf("a project counted as scratch: %q", got)
	}
}

func TestAsksEachTimeOnlyAgents(t *testing.T) {
	ts := timedSettings{AgentsScratch: true}
	a := &App{}
	if got := a.asksEachTime(ts, "/tmp/x"); got != "" {
		t.Errorf("a person was asked each time: %q", got)
	}
	a.Agent = true
	if got := a.asksEachTime(ts, "/tmp/x"); got != scratchMark {
		t.Errorf("an agent was not asked: %q", got)
	}
	a.checking = true
	if got := a.asksEachTime(ts, "/tmp/x"); got != "" {
		t.Errorf("a check was asked: %q", got)
	}
}

func TestEachOffCmd(t *testing.T) {
	if got := eachOffCmd(scratchMark); got != "ocluso lock --scratch --agents --off" {
		t.Error(got)
	}
	if got := eachOffCmd("~/shop"); got != "ocluso lock ~/shop --agents --off" {
		t.Error(got)
	}
}

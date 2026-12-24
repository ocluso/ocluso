package running

import (
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/procscan"
)

var t0 = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

func want(n string) bool { return strings.HasSuffix(n, "_TOKEN") || n == "STRIPE_KEY" }

func kinds(hs []Holder) map[int]Holder {
	m := map[int]Holder{}
	for _, h := range hs {
		m[h.PID] = h
	}
	return m
}

func TestClassify(t *testing.T) {
	procs := []procscan.Process{
		{PID: 10, PPID: 1, Name: "zsh", Start: t0.Add(-time.Hour), Shell: true, Env: []string{"HOME", "PATH"}},
		// ocluso run, and the program it started with the key it logged
		{PID: 20, PPID: 10, Name: "ocluso", Start: t0},
		{PID: 21, PPID: 20, Name: "node", Start: t0.Add(time.Second), Env: []string{"GH_TOKEN", "HOME"}, Marked: true},
		// a helper of node, started later, still counts
		{PID: 22, PPID: 21, Name: "node", Start: t0.Add(time.Minute), Env: []string{"GH_TOKEN"}, Marked: true},
		// started by that ocluso, but also with a key from the shell around it
		{PID: 23, PPID: 20, Name: "make", Start: t0.Add(time.Second), Env: []string{"GH_TOKEN", "NPM_TOKEN"}, Marked: true},
		// a copied mark, and no ocluso above it
		{PID: 30, PPID: 10, Name: "python3", Start: t0, Env: []string{"GH_TOKEN"}, Marked: true},
		// no mark at all
		{PID: 40, PPID: 10, Name: "ruby", Start: t0, Env: []string{"STRIPE_KEY", "LANG"}},
		// nothing of interest
		{PID: 50, PPID: 10, Name: "less", Start: t0, Env: []string{"LANG"}},
		// PID 60 is used again: the log's entry for 60 is from before this process started
		{PID: 60, PPID: 10, Name: "ocluso", Start: t0.Add(time.Hour)},
		{PID: 61, PPID: 60, Name: "go", Start: t0.Add(time.Hour + time.Second), Env: []string{"GH_TOKEN"}, Marked: true},
		// ocluso became the program (--no-mask, mcp-run): the entry has its own PID
		{PID: 70, PPID: 10, Name: "github-mcp", Start: t0, Env: []string{"GITHUB_PERSONAL_ACCESS_TOKEN"}, Marked: true},
		// a child started before the entry was written can't have got it
		{PID: 80, PPID: 1, Name: "ocluso", Start: t0},
		{PID: 81, PPID: 80, Name: "sh", Start: t0.Add(time.Second), Env: []string{"GH_TOKEN"}, Marked: true},
		// a name ocluso wrote in OCLUSO_INJECTED, for a key that a project's file called otherwise
		{PID: 90, PPID: 20, Name: "rails", Start: t0.Add(time.Second), Env: []string{"STRIPE_KEY"}, Marked: true, Injected: []string{"STRIPE_KEY"}},
		// started without ocluso: the reference, where the key should be
		{PID: 95, PPID: 10, Name: "node", Start: t0, Env: []string{"LANG"}, Refs: []string{"STRIPE_KEY", "OCLUSO_X"}},
		// the same list, forged, with no log entry: not trusted
		{PID: 91, PPID: 10, Name: "rails", Start: t0, Env: []string{"STRIPE_KEY"}, Marked: true, Injected: []string{"STRIPE_KEY"}},
	}
	uses := []Use{
		{PID: 20, Time: t0.Add(500 * time.Millisecond), Vars: map[string]bool{"GH_TOKEN": true}},
		{PID: 60, Time: t0.Add(-24 * time.Hour), Vars: map[string]bool{"GH_TOKEN": true}},
		{PID: 70, Time: t0.Add(100 * time.Millisecond), Vars: map[string]bool{"GITHUB_PERSONAL_ACCESS_TOKEN": true}},
		{PID: 80, Time: t0.Add(time.Minute), Vars: map[string]bool{"GH_TOKEN": true}},
	}
	got := kinds(Classify(procs, uses, func(n string) bool { return want(n) || n == "GITHUB_PERSONAL_ACCESS_TOKEN" }))
	if h := got[95]; strings.Join(h.Refs, ",") != "STRIPE_KEY" || len(h.Vars) != 0 {
		t.Errorf("started without ocluso: %+v", h)
	}
	for pid, k := range map[int]string{10: Shell, 21: Given, 22: Given, 23: NotGiven, 30: Claims, 40: NotGiven, 61: Claims, 70: Given, 81: Claims, 90: Given, 91: Claims, 95: Unfilled} {
		if got[pid].Kind != k {
			t.Errorf("pid %d: %q, want %q (%+v)", pid, got[pid].Kind, k, got[pid])
		}
	}
	for _, pid := range []int{20, 50, 60, 80} {
		if _, ok := got[pid]; ok {
			t.Errorf("pid %d holds nothing: %+v", pid, got[pid])
		}
	}
	if h := got[23]; strings.Join(h.Vars, ",") != "NPM_TOKEN" || strings.Join(h.Given, ",") != "GH_TOKEN" || h.By != 20 {
		t.Errorf("split: %+v", h)
	}
	if h := got[40]; strings.Join(h.Vars, ",") != "STRIPE_KEY" {
		t.Errorf("only wanted names: %+v", h)
	}
}

func TestParseInspect(t *testing.T) {
	out := "abc123\t/web\trunning\t2026-12-21T10:00:00.5Z\t/Users/me/shop\tSTRIPE_KEY PATH OCLUSO_ACTIVE bad=name \n" +
		"def456\t/old-job\texited\t2026-12-20T09:00:00Z\t\tGH_TOKEN \n" +
		"garbage line\n"
	cs := ParseInspect([]byte(out))
	if len(cs) != 2 {
		t.Fatalf("%+v", cs)
	}
	if c := cs[0]; c.Name != "web" || !c.Running() || c.Dir != "/Users/me/shop" || strings.Join(c.Vars, ",") != "PATH,STRIPE_KEY" || !c.Created.Equal(t0.Add(500*time.Millisecond)) {
		t.Errorf("%+v", c)
	}
	if c := cs[1]; c.Running() || c.Dir != "" || strings.Join(c.Vars, ",") != "GH_TOKEN" {
		t.Errorf("%+v", c)
	}
}

func TestThrough(t *testing.T) {
	c := Container{Name: "web", Created: t0, Vars: []string{"STRIPE_KEY"}}
	use := func(cmd string, at time.Time) []Use {
		return []Use{{PID: 5, Time: at, Command: cmd, Vars: map[string]bool{"STRIPE_KEY": true}}}
	}
	for cmd, ok := range map[string]bool{"docker run -e STRIPE_KEY shop": true, "docker compose -f x.yml up -d": true, "/usr/local/bin/docker create shop": true,
		"docker ps": false, "npm run dev": false} {
		if Through(c, use(cmd, t0.Add(-time.Minute))) != ok {
			t.Errorf("%q: want %v", cmd, ok)
		}
	}
	if Through(c, use("docker run shop", t0.Add(time.Minute))) || Through(c, use("docker run shop", t0.Add(-48*time.Hour))) {
		t.Error("the time must fit")
	}
	c.Vars = append(c.Vars, "GH_TOKEN")
	if Through(c, use("docker run shop", t0.Add(-time.Minute))) {
		t.Error("a key the run didn't hand out")
	}
}

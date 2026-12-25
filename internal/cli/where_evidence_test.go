package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/store"
)

func TestNormalRepo(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/o/r.git":                    "github.com/o/r",
		"https://x-access-token:ghp_abc@GitHub.com/o/r": "github.com/o/r",
		"git@github.com:o/r.git":                        "github.com/o/r",
		"ssh://git@gitlab.example.com:2222/g/s/r/":      "gitlab.example.com/g/s/r",
		"github.com:o/r":                                "github.com/o/r",
		"/srv/git/r.git":                                "",
		"./r":                                           "",
		"../r":                                          "",
		"file:///srv/git/r.git":                         "",
		"https://github.com":                            "",
		"":                                              "",
	} {
		if got := normalRepo(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestRepoAddressOfWorktree(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "main")
	wt := filepath.Join(root, "wt")
	for _, d := range []string{filepath.Join(main, ".git", "worktrees", "wt"), wt} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(main, ".git", "config"), "[core]\n\tbare = false\n[remote \"ORIGIN\"]\n\turl = https://github.com/wrong/case\n[remote \"upstream\"]\n\turl = https://github.com/other/r\n[Remote \"origin\"]\n\turl = \"git@github.com:o/r.git\" # the main one\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n")
	write(filepath.Join(main, ".git", "worktrees", "wt", "commondir"), "../..\n")
	write(filepath.Join(wt, ".git"), "gitdir: ../main/.git/worktrees/wt\n")
	if got := repoAddress(main); got != "github.com/o/r" {
		t.Errorf("main: %q", got)
	}
	if got := repoAddress(wt); got != "github.com/o/r" {
		t.Errorf("worktree: %q", got)
	}
	if got := repoAddress(root); got != "" {
		t.Errorf("not a repository: %q", got)
	}
}

// `where --json` says how it knows each place, which ones went quiet, and
// which copies still have an old value.
func TestWhereEvidence(t *testing.T) {
	a, out, errb := testApp(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	a.Now = func() time.Time { return now }
	real := func(d string) string { p, _ := filepath.EvalSymlinks(d); return p }
	quiet, busy, chosen := real(t.TempDir()), real(t.TempDir()), real(t.TempDir())
	rotated := now.Add(-48 * time.Hour)
	f, err := store.Load(config.TokensFile())
	if err != nil {
		t.Fatal(err)
	}
	f.Put(&store.Token{Name: "GH", Env: []string{"GH"}, CreatedAt: now.Add(-365 * 24 * time.Hour), RotatedAt: &rotated, Copies: []store.Copy{
		{Place: "github:o/r", Secret: "GH", At: now.Add(-24 * time.Hour)},
		{Place: "the CI box", At: now.Add(-72 * time.Hour)},
	}})
	f.Settings.Repos = map[string]map[string]string{chosen: {"github": "GH"}}
	if err := store.Save(config.TokensFile(), f); err != nil {
		t.Fatal(err)
	}
	dir := config.Dir()
	audit.SetPath(filepath.Join(dir, "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	var lines []byte
	for _, e := range []audit.Entry{
		{Time: now.Add(-100 * 24 * time.Hour), Event: "access", Actor: "human", Tokens: []string{"GH"}, Command: "gh pr list", Cwd: quiet},
		{Time: now.Add(-time.Hour), Event: "access", Actor: "human", Tokens: []string{"GH"}, Command: "gh pr list", Cwd: busy},
		{Time: now.Add(-time.Hour), Event: "access", Actor: "human", Tokens: []string{"GH"}, Command: "gh pr list", Cwd: chosen},
	} {
		l, _ := json.Marshal(e)
		lines = append(append(lines, l...), '\n')
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), lines, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := a.Run([]string{"where", "--json"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	var got struct {
		Tokens []whereView `json:"tokens"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || len(got.Tokens) != 1 {
		t.Fatalf("%v: %s", err, out)
	}
	at := map[string]*place{}
	for _, p := range got.Tokens[0].Places {
		at[p.Folder] = p
	}
	for folder, want := range map[string][]string{quiet: {"seen"}, busy: {"seen"}, chosen: {"declared", "seen"}} {
		if p := at[folder]; p == nil || !slices.Equal(p.Evidence, want) {
			t.Errorf("%s: %+v, want %v", folder, p, want)
		}
	}
	if !at[quiet].Stale || at[busy].Stale || at[chosen].Stale {
		t.Errorf("stale: quiet %v, busy %v, chosen %v", at[quiet].Stale, at[busy].Stale, at[chosen].Stale)
	}
	c := got.Tokens[0].Copies
	if len(c) != 2 || c[0].Behind || c[0].ByHand || !c[1].Behind || !c[1].ByHand {
		t.Errorf("copies: %+v", c)
	}

	out.Reset()
	if code := a.Run([]string{"where", "GH"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	if !strings.Contains(out.String(), "not seen for 100 days") {
		t.Errorf("text: %s", out)
	}
}

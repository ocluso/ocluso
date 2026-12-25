package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/store"
)

// impactSetup stores tokens and writes the log, all relative to a fixed now.
func impactSetup(t *testing.T, tokens []*store.Token, log []audit.Entry) (*App, func(args ...string) (string, int)) {
	t.Helper()
	a, out, errb := testApp(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	a.Now = func() time.Time { return now }
	f, err := store.Load(config.TokensFile())
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range tokens {
		f.Put(tk)
	}
	if err := store.Save(config.TokensFile(), f); err != nil {
		t.Fatal(err)
	}
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	var b []byte
	for _, e := range log {
		l, _ := json.Marshal(e)
		b = append(append(b, l...), '\n')
	}
	if err := os.WriteFile(audit.Path(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return a, func(args ...string) (string, int) {
		out.Reset()
		errb.Reset()
		code := a.Run(args)
		return out.String() + errb.String(), code
	}
}

func TestImpact(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	real := func(d string) string { p, _ := filepath.EvalSymlinks(d); return p }
	busy, quiet := real(t.TempDir()), real(t.TempDir())
	rotated, exp := now.Add(-48*time.Hour), now.Add(7*24*time.Hour)
	gh := &store.Token{Name: "GH", Provider: "github", Env: []string{"GH"}, Commands: []string{"gh", "docker"}, CreatedAt: now.AddDate(-1, 0, 0), RotatedAt: &rotated, ExpiresAt: &exp,
		LastCheck: &store.CheckResult{At: now, Status: "valid", Identity: "octocat"},
		Copies:    []store.Copy{{Place: "github:o/r", Secret: "GH", At: now.Add(-time.Hour)}, {Place: "the CI box", At: now.Add(-72 * time.Hour)}}}
	lab := &store.Token{Name: "LAB", Provider: "gitlab", Env: []string{"LAB"}, CreatedAt: now}
	aws := &store.Token{Name: "AWSP", AWSProfile: "dev", CreatedAt: now}
	lone := &store.Token{Name: "LONE", Provider: "custom", Env: []string{"LONE"}, CreatedAt: now}
	use := func(ago time.Duration, cwd string) audit.Entry {
		return audit.Entry{Time: now.Add(-ago), Event: "access", Actor: "human", Tokens: []string{"GH"}, Command: "gh pr list", Cwd: cwd}
	}
	_, run := impactSetup(t, []*store.Token{gh, lab, aws, lone}, []audit.Entry{use(200*24*time.Hour, quiet), use(time.Hour, busy)})

	text, code := run("impact", "GH")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, text)
	}
	for _, want := range []string{
		"GH (github, as octocat, expires in 7 days)",
		"may not need it any more", // the quiet folder
		"github:o/r (GH)   ocluso updates it when you rotate",
		"the CI box        yours to change; has an OLDER value now",
		"Also goes to docker, not used yet.",
		"1. Make the new key: https://github.com/settings/",
		"ocluso rotate GH --check",
		"ocluso then updates 1 copy itself",
		"Change 1 copy by hand, then: ocluso send GH --by-hand PLACE",
		"Restart anything still running in " + folderLabel(busy) + "\n", // not the quiet one
		"If the old key still works, revoke it: https://github.com/settings/",
		impactCoverage,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}

	js, _ := run("impact", "GH", "--json")
	var v impactView
	if err := json.Unmarshal([]byte(js), &v); err != nil {
		t.Fatalf("%v: %s", err, js)
	}
	if v.Identity != "octocat" || len(v.Places) != 2 || len(v.Copies) != 2 || len(v.Idle) != 1 || v.Coverage == "" || len(v.Steps) < 5 {
		t.Errorf("json: %+v", v)
	}

	if text, _ := run("impact", "LAB"); !strings.Contains(text, "ocluso rotate LAB --auto") || !strings.Contains(text, "Otherwise make a new one: https://gitlab.com/") ||
		!strings.Contains(text, "If you made the new one by hand") || !strings.Contains(text, "No use of LAB is known.") {
		t.Errorf("gitlab:\n%s", text)
	}
	if text, _ := run("impact", "AWSP"); !strings.Contains(text, "sign in again with: ocluso login AWSP") || strings.Contains(text, "revoke") {
		t.Errorf("aws profile:\n%s", text)
	}
	if text, _ := run("impact", "LONE"); !strings.Contains(text, "Make the new key where you made this one") || strings.Contains(text, "Restart") || strings.Contains(text, "copy") {
		t.Errorf("custom:\n%s", text)
	}
	if _, code := run("impact"); code != exitUsage {
		t.Errorf("no name: exit %d", code)
	}
	if text, code := run("impact", "NOPE"); code == 0 || !strings.Contains(text, "NOPE") {
		t.Errorf("unknown key: %d %s", code, text)
	}
}

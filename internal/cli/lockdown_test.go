package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/lockdown"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// A key marked --locked-agents goes to an agent only while it is locked down
// and tested; it stops the moment the agent's settings loosen, with an alert;
// people and other keys are not affected.
func TestLockedAgentsOnly(t *testing.T) {
	a, out, errb := testApp(t)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	if err := a.update(func(f *store.File) error {
		f.Put(&store.Token{Name: "DEPLOY"})
		f.Put(&store.Token{Name: "OTHER"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if code := a.Run([]string{"edit", "DEPLOY", "--locked-agents"}); code != 0 {
		t.Fatalf("edit: %d %s", code, errb)
	}
	f, _ := a.load()
	if !f.Get("DEPLOY").LockedOnly || f.Get("OTHER").LockedOnly {
		t.Fatal("--locked-agents was not kept")
	}

	refused := func(want string) {
		t.Helper()
		err := a.allow("DEPLOY")
		var na notApproved
		if want == "" {
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			return
		}
		if !errors.As(err, &na) || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v, want %q", err, want)
		}
	}
	refused("") // a person
	a.Agent, a.AgentName = true, "codex"
	refused("Codex is not locked down")
	if err := a.allow("OTHER"); err != nil {
		t.Fatalf("another key: %v", err)
	}
	l, _ := audit.Read(audit.Filter{Event: "denied"})
	if len(l) == 0 || !strings.HasPrefix(l[len(l)-1].Result, "lockdown: only for locked agents") {
		t.Errorf("refusal not logged: %+v", l)
	}

	// An agent can't lock, test or unlock, nor take the mark off.
	for _, argv := range [][]string{{"lockdown", "codex", "--yes"}, {"lockdown", "test", "codex"}, {"lockdown", "off", "codex", "--yes"}, {"edit", "DEPLOY", "--no-locked-agents"}} {
		if code := a.Run(argv); code == 0 {
			t.Errorf("an agent ran %v", argv)
		}
	}

	// Locked by a person, not tested: still refused.
	a.Agent, a.AgentName = false, ""
	out.Reset()
	if code := a.Run([]string{"lockdown", "codex", "--yes"}); code != 0 {
		t.Fatalf("lock: %d %s", code, errb)
	}
	a.Agent, a.AgentName = true, "codex"
	refused("locked but not tested")

	// Tested: given.
	e := lockdownEnv()
	pass := []lockdown.Result{{ID: "keychain", OK: true}, {ID: "folder", OK: true}, {ID: "settings", OK: true}, {ID: "socket", OK: true}, {ID: "ocluso", OK: true}}
	if err := lockdown.Update(e, func(s *lockdown.State) bool {
		s.Agents["codex"].Probe = &lockdown.Pending{Nonce: "n", At: time.Now()}
		return s.Accept("codex", lockdown.Report{V: 1, Agent: "codex", Nonce: "n", Checks: pass}, time.Now(), time.Hour) == nil
	}); err != nil {
		t.Fatal(err)
	}
	refused("")
	// Claude Code isn't locked: the same key stays closed to it.
	a.AgentName = "claude-code"
	refused("Claude Code is not locked down")
	a.AgentName = "codex"

	// Loosened by hand: refused at once, and the user is told.
	cfg := e.SettingsFile("codex")
	b, _ := os.ReadFile(cfg)
	if err := os.WriteFile(cfg, []byte(strings.Replace(string(b), `approval_policy = "never"`, `approval_policy = "on-request"`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	refused("Codex is not locked: approval_policy")
	st, _ := alerts.Load(alertsFile())
	found := false
	for _, it := range st.Items {
		found = found || it.Kind == "protection" && strings.Contains(it.Why, "Codex is not locked") && strings.Contains(it.Why, "DEPLOY")
	}
	if !found {
		t.Errorf("no alert: %+v", st.Items)
	}

	// Put right again, it waits for a new test.
	if err := os.WriteFile(cfg, b, 0o644); err != nil {
		t.Fatal(err)
	}
	refused("locked but not tested")

	// Status, for the app.
	a.Agent, a.AgentName = false, ""
	out.Reset()
	if code := a.Run([]string{"lockdown", "--json"}); code != 0 || !strings.Contains(out.String(), `"locked_only_keys":["DEPLOY"]`) || !strings.Contains(out.String(), `"state":"not_tested"`) {
		t.Errorf("status: %d %s", code, out)
	}
	// Unlocked: its file is as it was (here: none), and the key stays closed.
	if code := a.Run([]string{"lockdown", "off", "codex", "--yes"}); code != 0 {
		t.Fatalf("off: %d %s", code, errb)
	}
	if _, err := os.Stat(cfg); err == nil {
		t.Error("unlock left the file lock down made")
	}
	a.Agent, a.AgentName = true, "codex"
	refused("Codex is not locked down")
}

func TestLockdownRefusesOthers(t *testing.T) {
	a, _, errb := testApp(t)
	if code := a.Run([]string{"lockdown", "cursor"}); code != exitUsage || !strings.Contains(errb.String(), "Claude Code (claude) and Codex (codex) only") {
		t.Errorf("cursor: %d %s", code, errb)
	}
}

// The mark survives a save and load, and an old ocluso that doesn't know it
// sees the entry as incomplete.
func TestLockedOnlyStored(t *testing.T) {
	testApp(t)
	if err := store.Update(config.TokensFile(), func(f *store.File) error {
		f.Put(&store.Token{Name: "K", LockedOnly: true, CreatedAt: time.Now()})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f, err := store.Load(config.TokensFile())
	if err != nil || !f.Get("K").LockedOnly || f.Get("K").Incomplete() {
		t.Fatalf("%v %+v", err, f.Get("K"))
	}
	b, _ := os.ReadFile(config.TokensFile())
	if strings.Contains(string(b), `"store": ""`) || !strings.Contains(string(b), `"locked_only": true`) {
		t.Errorf("tokens.json: %s", b)
	}
}

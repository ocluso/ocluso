package lockdown

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/setup"
)

// testEnv is a home folder of its own, short enough for unix socket paths.
func testEnv(t *testing.T) Env {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "ld")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	home, _ = filepath.EvalSymlinks(home)
	e := Env{Home: home, ConfigDir: filepath.Join(home, ".config", "ocluso"),
		ClaudeDir: filepath.Join(home, ".claude"), CodexHome: filepath.Join(home, ".codex"),
		Sockets: []string{filepath.Join(home, "broker.sock")}, Readable: []string{"tokens.json", "shims"},
		Tmp: []string{"/private/tmp"}}
	if err := os.MkdirAll(e.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return e
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func lock(t *testing.T, e Env, agent string) *Plan {
	t.Helper()
	p, err := PlanLock(e, agent)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Write(false); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestClaudeLockCheckUnlock(t *testing.T) {
	e := testEnv(t)
	settings := filepath.Join(e.ClaudeDir, "settings.json")
	orig := "{\n  \"model\": \"opus\",\n  \"sandbox\": {\n    \"excludedCommands\": [\"docker *\"],\n    \"network\": {\"allowMachLookup\": [\"com.apple.x\"]}\n  }\n}\n"
	write(t, settings, orig)
	p := lock(t, e, ClaudeCode)
	if found := Check(e, ClaudeCode, ""); len(found) > 0 {
		t.Fatalf("just locked, yet: %v", found)
	}
	for _, w := range []string{`"failIfUnavailable": true`, `"allowUnsandboxedCommands": false`, "~/Library/Keychains", "~/.config/ocluso/tokens.json", "~/broker.sock", `"Read(~/Library/Keychains/**)"`} {
		if !strings.Contains(p.After, w) {
			t.Errorf("locked settings lack %s:\n%s", w, p.After)
		}
	}
	if strings.Contains(p.After, "docker") || strings.Contains(p.After, "allowMachLookup") {
		t.Errorf("excluded commands and mach lookups stay:\n%s", p.After)
	}

	// Each loosening is found.
	for _, c := range []struct {
		path []string
		v    any
		want string
	}{
		{[]string{"sandbox", "enabled"}, false, "sandbox.enabled"},
		{[]string{"sandbox", "allowUnsandboxedCommands"}, true, "allowUnsandboxedCommands"},
		{[]string{"sandbox", "excludedCommands"}, []any{"curl *"}, "excludedCommands"},
		{[]string{"sandbox", "network", "allowUnixSockets"}, []any{"/var/run/docker.sock"}, "docker.sock"},
		{[]string{"sandbox", "network", "allowMachLookup"}, []any{"*"}, "allowMachLookup"},
		{[]string{"sandbox", "filesystem", "allowRead"}, []any{"~/Library/Keychains/login.keychain-db"}, "allowRead"},
	} {
		src, _, _, err := setup.EditJSON(p.After, []setup.JSONOp{{Path: c.path, Set: c.v}})
		if err != nil {
			t.Fatal(err)
		}
		write(t, settings, src)
		found := Check(e, ClaudeCode, "")
		if len(found) == 0 || !strings.Contains(found[0].Why, c.want) {
			t.Errorf("%v = %v: found %v", c.path, c.v, found)
		}
	}

	// A project's settings loosen it too, but only for a conversation there.
	write(t, settings, p.After)
	proj := filepath.Join(e.Home, "work", "app")
	write(t, filepath.Join(proj, ".claude", "settings.local.json"), `{"sandbox":{"enabled":false}}`)
	if found := Check(e, ClaudeCode, filepath.Join(proj, "src")); len(found) == 0 {
		t.Error("a project that turns the sandbox off went unnoticed")
	}
	if found := Check(e, ClaudeCode, ""); len(found) > 0 {
		t.Errorf("no project, yet: %v", found)
	}

	// Unlocking an untouched file gives back the bytes.
	u, err := PlanUnlock(e, ClaudeCode, p.Undo)
	if err != nil {
		t.Fatal(err)
	}
	if u.After != orig {
		t.Errorf("unlock:\n%s\nwant:\n%s", u.After, orig)
	}

	// A file changed since keeps the change and loses lock down's settings.
	changed, _, _, _ := setup.EditJSON(p.After, []setup.JSONOp{{Path: []string{"theme"}, Set: "dark"}})
	write(t, settings, changed)
	u, err = PlanUnlock(e, ClaudeCode, p.Undo)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`"theme": "dark"`, `"docker *"`, "allowMachLookup"} {
		if !strings.Contains(u.After, w) {
			t.Errorf("after unlock lacks %s:\n%s", w, u.After)
		}
	}
	for _, w := range []string{"failIfUnavailable", "Keychains", "ocluso"} {
		if strings.Contains(u.After, w) {
			t.Errorf("after unlock still has %s:\n%s", w, u.After)
		}
	}
}

func TestClaudeLockNewFile(t *testing.T) {
	e := testEnv(t)
	p := lock(t, e, ClaudeCode)
	if !p.Undo.Created {
		t.Fatal("the file was new")
	}
	u, err := PlanUnlock(e, ClaudeCode, p.Undo)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Write(true); err != nil {
		t.Fatal(err)
	}
	if exists(e.SettingsFile(ClaudeCode)) {
		t.Error("unlock left the file lock down made")
	}
}

func TestCodexLockCheckUnlock(t *testing.T) {
	e := testEnv(t)
	cfg := e.SettingsFile(Codex)
	orig := "model = \"o3\"\nsandbox_mode = \"danger-full-access\"\napproval_policy = \"on-request\"\n\n[features]\nnetwork_proxy = false\nweb_search = true\n\n[mcp_servers.x]\ncommand = \"x\"\n"
	write(t, cfg, orig)
	p := lock(t, e, Codex)
	if why := e.codexWrong(p.After); why != "" {
		t.Fatalf("just locked, yet %s:\n%s", why, p.After)
	}
	doc, err := setup.ParseTOMLDoc(p.After)
	if err != nil {
		t.Fatal(err)
	}
	if get(doc, "sandbox_mode") != nil || get(doc, "mcp_servers", "x", "command") != "x" || get(doc, "features", "web_search") != true {
		t.Errorf("the user's settings were lost or kept wrongly:\n%s", p.After)
	}
	if v := get(doc, "permissions", Profile, "filesystem", e.Keychains()); v != "deny" {
		t.Errorf("keychain: %v", v)
	}
	if v := get(doc, "permissions", Profile, "network", "unix_sockets", e.ProbeSocket()); v != "allow" {
		t.Errorf("probe socket: %v", v)
	}

	for _, c := range []struct{ from, to, want string }{
		{`approval_policy = "never"`, `approval_policy = "on-request"`, "approval_policy"},
		{"model = \"o3\"", "model = \"o3\"\nsandbox_mode = \"danger-full-access\"", "sandbox_mode"},
		{"network_proxy = true" + featureMark, "network_proxy = false", "network_proxy"},
		{`"` + e.Keychains() + `" = "deny"`, `"` + e.Keychains() + `" = "read"`, "Keychains"},
		{"[" + "permissions." + Profile + ".network.unix_sockets]", "[permissions." + Profile + ".network.unix_sockets]\n\"/var/run/docker.sock\" = \"allow\"", "docker.sock"},
	} {
		if !strings.Contains(p.After, c.from) {
			t.Fatalf("no %q in:\n%s", c.from, p.After)
		}
		write(t, cfg, strings.Replace(p.After, c.from, c.to, 1))
		found := Check(e, Codex, "")
		if len(found) == 0 || !strings.Contains(found[0].Why, c.want) {
			t.Errorf("%s: found %v", c.to, found)
		}
	}

	// Locking twice changes nothing more.
	write(t, cfg, p.After)
	again, err := PlanLock(e, Codex)
	if err != nil {
		t.Fatal(err)
	}
	if again.After != p.After {
		t.Errorf("a second lock changed it:\n%s", setup.Diff("config.toml", p.After, again.After, true))
	}

	// Untouched: the bytes come back. Changed: lock down's lines go, the
	// user's lines come back.
	u, _ := PlanUnlock(e, Codex, p.Undo)
	if u.After != orig {
		t.Errorf("unlock:\n%s", u.After)
	}
	write(t, cfg, strings.Replace(p.After, "model = \"o3\"", "model = \"o4\"", 1))
	u, err = PlanUnlock(e, Codex, p.Undo)
	if err != nil {
		t.Fatal(err)
	}
	doc, err = setup.ParseTOMLDoc(u.After)
	if err != nil {
		t.Fatalf("%v:\n%s", err, u.After)
	}
	if get(doc, "model") != "o4" || get(doc, "sandbox_mode") != "danger-full-access" || get(doc, "features", "network_proxy") != false || get(doc, "permissions") != nil || get(doc, "default_permissions") != nil {
		t.Errorf("unlock of a changed file:\n%s", u.After)
	}
}

func TestCodexRefusesItsProfileTaken(t *testing.T) {
	e := testEnv(t)
	write(t, e.SettingsFile(Codex), "[permissions."+Profile+".filesystem]\n\"/\" = \"write\"\n")
	if _, err := PlanLock(e, Codex); err == nil {
		t.Error("a profile of the same name was written over")
	}
}

func TestStatusAndProbe(t *testing.T) {
	e := testEnv(t)
	p := lock(t, e, Codex)
	now := time.Date(2026, 12, 20, 14, 2, 0, 0, time.UTC)
	s := &State{Agents: map[string]*Agent{Codex: {LockedAt: now, Undo: p.Undo}}}
	if st, _ := s.Look(e, Codex, "", now); st.State != StateNotTested {
		t.Fatalf("locked, not tested: %s", st.State)
	}
	if st, _ := s.Look(e, "cursor", "", now); st.State != StateUnsupported {
		t.Errorf("cursor: %s", st.State)
	}

	// The probe, here outside any sandbox, finds everything open but the decoy.
	if err := PlantCanaryFile(e); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(e)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	nonce := NewNonce()
	s.Agents[Codex].Probe = &Pending{Nonce: nonce, At: now}
	done := make(chan error, 1)
	go func() {
		_, err := l.Wait(context.Background(), func(r Report) error { return s.Accept(Codex, r, now.Add(time.Minute), 10*time.Minute) })
		done <- err
	}()
	rs, err := Send(e, Codex, nonce, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(rs) != 5 || rs[0].OK || rs[1].OK || rs[2].OK || !rs[4].OK {
		t.Errorf("checks: %+v", rs)
	}
	st, _ := s.Look(e, Codex, "", now)
	if st.State != StateNotLocked || !strings.Contains(st.Why, "keychain") {
		t.Errorf("after a failed probe: %s %s", st.State, st.Why)
	}

	// The same code again is refused: a report can't be replayed.
	pass := []Result{{ID: "keychain", OK: true}, {ID: "folder", OK: true}, {ID: "settings", OK: true}, {ID: "socket", OK: true}, {ID: "ocluso", OK: true}}
	if err := s.Accept(Codex, Report{V: 1, Agent: Codex, Nonce: nonce, Checks: pass}, now, time.Hour); err == nil {
		t.Error("a used code was taken again")
	}
	// A fresh code with every check passing locks it; one for another agent doesn't.
	s.Agents[Codex].Probe = &Pending{Nonce: "n2", At: now}
	if err := s.Accept(Codex, Report{V: 1, Agent: ClaudeCode, Nonce: "n2", Checks: pass}, now, time.Hour); err == nil {
		t.Error("a report for another agent was taken")
	}
	if err := s.Accept(Codex, Report{V: 1, Agent: Codex, Nonce: "n2", Checks: pass[:4]}, now, time.Hour); err == nil {
		t.Error("an incomplete report was taken")
	}
	if err := s.Accept(Codex, Report{V: 1, Agent: Codex, Nonce: "n2", Checks: pass}, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Look(e, Codex, "", now); st.State != StateLocked {
		t.Fatalf("passed: %s %s", st.State, st.Why)
	}

	// Loosened by hand: Not locked, reported once, and the probe must pass again.
	write(t, e.SettingsFile(Codex), strings.Replace(p.After, `approval_policy = "never"`, `approval_policy = "on-request"`, 1))
	st, fell := s.Look(e, Codex, "", now)
	if st.State != StateNotLocked || fell == nil {
		t.Fatalf("loosened: %s, fell %v", st.State, fell)
	}
	if _, again := s.Look(e, Codex, "", now); again != nil {
		t.Error("the same fall was reported twice")
	}
	write(t, e.SettingsFile(Codex), p.After)
	if st, _ := s.Look(e, Codex, "", now); st.State != StateNotTested {
		t.Errorf("tightened again without a test: %s", st.State)
	}

	// An expired code is refused.
	s.Agents[Codex].Probe = &Pending{Nonce: "n3", At: now}
	if err := s.Accept(Codex, Report{V: 1, Agent: Codex, Nonce: "n3", Checks: pass}, now.Add(time.Hour), 10*time.Minute); err == nil {
		t.Error("an expired code was taken")
	}
}

func TestDecoyOverridesTheProbe(t *testing.T) {
	e := testEnv(t)
	l, err := Listen(e)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan Report, 1)
	go func() {
		r, _ := l.Wait(context.Background(), func(Report) error { return nil })
		got <- r
	}()
	// A probe that reached the decoy but says it didn't.
	if _, err := Send(e, Codex, "x", func() error { return os.ErrNotExist }); err != nil {
		t.Fatal(err)
	}
	r := <-got
	for _, c := range r.Checks {
		if c.ID == "socket" && c.OK {
			t.Error("the decoy was reached, yet the socket check passed")
		}
	}
}

func TestStateFile(t *testing.T) {
	e := testEnv(t)
	if err := Update(e, func(s *State) bool { s.Agents[Codex] = &Agent{Undo: &Undo{File: "x"}}; return true }); err != nil {
		t.Fatal(err)
	}
	s, err := Load(e)
	if err != nil || s.Agents[Codex] == nil || s.Agents[Codex].Undo.File != "x" {
		t.Fatalf("%v %+v", err, s)
	}
}

package cli

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Paused agents get no keys, wherever keys are handed out, and the log says
// why. Terminals keep working, and an agent can't resume itself.
func TestPause(t *testing.T) {
	a, out, errb := testApp(t)
	t.Setenv("CLAUDE_CODE_SESSION_ID", "")
	t.Setenv("CODEX_THREAD_ID", "")
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	if err := a.update(func(f *store.File) error { f.Put(&store.Token{Name: "GH"}); return nil }); err != nil {
		t.Fatal(err)
	}
	run := func(argv ...string) int {
		out.Reset()
		errb.Reset()
		return a.Run(argv)
	}
	as := func(agent bool, session string) {
		a.Agent, a.session = agent, session
		a.AgentName = map[bool]string{true: "claude-code"}[agent]
	}
	refused := func(why string) {
		t.Helper()
		err := a.allow("GH")
		var na notApproved
		if why == "" {
			if err != nil {
				t.Fatalf("agent=%v session=%q: refused: %v", a.Agent, a.session, err)
			}
			return
		}
		if !errors.As(err, &na) || !strings.Contains(err.Error(), "paused for "+why) {
			t.Fatalf("agent=%v session=%q: %v, want paused for %s", a.Agent, a.session, err, why)
		}
		l, _ := audit.Read(audit.Filter{Event: "denied"})
		if len(l) == 0 {
			t.Fatal("a paused request was not logged")
		}
		e := l[len(l)-1]
		if e.Result != "paused: "+why || e.Session != a.session || len(e.Tokens) != 1 || e.Tokens[0] != "GH" || e.Actor != "claude-code" {
			t.Errorf("logged %+v", e)
		}
	}

	if code := run("pause"); code != exitUsage {
		t.Errorf("pause names what: exit %d", code)
	}
	if code := run("pause", "--session", "../x"); code != exitUsage {
		t.Errorf("a session id is a plain id: exit %d", code)
	}
	if code := run("pause", "--session", "conv-aaaa1111"); code != exitOK {
		t.Fatalf("pause --session: %d %s", code, errb)
	}
	as(true, "conv-aaaa1111")
	refused(store.PausedSession)
	as(true, "conv-bbbb2222")
	refused("")
	as(false, "")
	refused("")

	// An agent may pause; that only takes keys away.
	as(true, "conv-bbbb2222")
	if code := run("pause", "--agents"); code != exitOK {
		t.Fatalf("an agent pausing all agents: %d %s", code, errb)
	}
	refused(store.PausedAgents)
	as(true, "") // a conversation that gives no id, or starts later
	refused(store.PausedAgents)
	as(false, "")
	refused("")

	// Every read for use asks first: shims, run, MCP, git, AWS, SSH, the broker.
	as(true, "conv-cccc3333")
	kr, err := a.keyring()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Fetch("GH"); err == nil || !strings.Contains(err.Error(), "paused for all agents") {
		t.Errorf("Fetch: %v", err)
	}

	// It can't resume.
	as(true, "conv-aaaa1111")
	if code := run("resume", "--all"); code == exitOK {
		t.Fatalf("an agent resumed: %s", out)
	}
	refused(store.PausedSession)

	as(false, "")
	if code := run("pause", "--list", "--json"); code != exitOK {
		t.Fatalf("list: %d %s", code, errb)
	}
	var l struct {
		Agents   *string `json:"agents"`
		Sessions []struct {
			ID string `json:"session"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(out.Bytes(), &l); err != nil || l.Agents == nil || len(l.Sessions) != 1 || l.Sessions[0].ID != "conv-aaaa1111" {
		t.Fatalf("list --json: %v %s", err, out)
	}

	if code := run("resume", "--agents"); code != exitOK {
		t.Fatalf("resume --agents: %d %s", code, errb)
	}
	as(true, "conv-bbbb2222")
	refused("")
	as(true, "conv-aaaa1111")
	refused(store.PausedSession) // paused on its own, so still paused

	as(false, "")
	if code := run("resume", "--all"); code != exitOK || !strings.Contains(out.String(), "Resumed everything") {
		t.Fatalf("resume --all: %d %s %s", code, out, errb)
	}
	as(true, "conv-aaaa1111")
	refused("")
	f, _ := a.load()
	if f.Settings.Paused != nil {
		t.Errorf("nothing paused is stored as nothing: %+v", f.Settings.Paused)
	}
	l2, _ := audit.Read(audit.Filter{})
	var pauses, resumes int
	for _, e := range l2 {
		switch e.Event {
		case "pause":
			pauses++
		case "resume":
			resumes++
		}
	}
	if pauses != 2 || resumes != 2 {
		t.Errorf("logged %d pauses and %d resumes, want 2 and 2", pauses, resumes)
	}
}

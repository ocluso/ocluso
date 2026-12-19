package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPausedWhy(t *testing.T) {
	var p *Paused
	if p.Why("s1") != "" || !p.Empty() {
		t.Fatal("nothing is paused without a pause")
	}
	p = &Paused{}
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	if !p.PauseSession("s1", now) || p.PauseSession("s1", now.Add(time.Hour)) {
		t.Fatal("pausing again must change nothing")
	}
	if !p.Sessions["s1"].Equal(now) {
		t.Errorf("a second pause moved the first time: %v", p.Sessions["s1"])
	}
	if p.Why("s1") != PausedSession || p.Why("s2") != "" || p.Why("") != "" {
		t.Errorf("one conversation: %q %q %q", p.Why("s1"), p.Why("s2"), p.Why(""))
	}
	p.PauseAgents(now)
	if p.Why("s2") != PausedAgents || p.Why("") != PausedAgents || p.Why("s1") != PausedSession {
		t.Errorf("all agents, also without a session: %q %q %q", p.Why("s2"), p.Why(""), p.Why("s1"))
	}
	if !p.ResumeAgents() || p.ResumeAgents() || p.Why("s1") != PausedSession {
		t.Errorf("resuming agents must keep a conversation paused on its own")
	}
	p.PauseSession("s0", now.Add(-time.Minute))
	if got := strings.Join(p.SessionIDs(), ","); got != "s0,s1" {
		t.Errorf("oldest first: %s", got)
	}
	if !p.ResumeSession("s1") || p.ResumeSession("s1") || !p.ResumeSession("s0") || !p.Empty() || p.Sessions != nil {
		t.Errorf("resume: %+v", p)
	}
}

// A pause is kept in the second file: older ocluso drop what they don't know
// from tokens.json, and must not resume agents by saving it.
func TestPausedKeptApart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	now := time.Now().UTC().Truncate(time.Second)
	if err := Update(path, func(f *File) error {
		f.Settings.Paused = &Paused{}
		f.Settings.Paused.PauseAgents(now)
		f.Settings.Paused.PauseSession("conv-1234567", now)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	main, _ := os.ReadFile(path)
	extra, _ := os.ReadFile(extraPath(path))
	if strings.Contains(string(main), "paused") || !strings.Contains(string(extra), "conv-1234567") {
		t.Fatalf("tokens.json %s\nextra %s", main, extra)
	}
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if p := f.Settings.Paused; p.Why("other-12345") != PausedAgents || p.Why("conv-1234567") != PausedSession || !p.Agents.Equal(now) {
		t.Fatalf("read back: %+v", p)
	}
}

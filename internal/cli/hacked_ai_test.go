package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The AI tools on this computer are named with where to end their logins,
// and a login lying in a file is pointed out without being shown.
func TestAISessions(t *testing.T) {
	home := t.TempDir()
	for _, v := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME"} {
		t.Setenv(v, "")
	}
	t.Setenv("HOME", home)
	t.Setenv("PATH", "") // a claude or codex installed here doesn't count
	login := "zz" + strings.Repeat("q", 30)
	os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
	os.MkdirAll(filepath.Join(home, ".codex"), 0o700)
	os.WriteFile(filepath.Join(home, ".codex", "auth.json"), []byte(`{"tokens":{"refresh_token":"`+login+`"}}`), 0o600)
	os.MkdirAll(filepath.Join(home, ".config", "opencode"), 0o700)

	got := aiSessions()
	var names []string
	for _, s := range got {
		names = append(names, s.Name+"|"+s.File)
	}
	if strings.Join(names, ", ") != "Claude Code|, Codex|~/.codex/auth.json, opencode|" {
		t.Fatalf("found: %v", names)
	}
	var out bytes.Buffer
	a := &App{Stdout: &out}
	a.printAISessions(got)
	for _, want := range []string{"claude.ai/settings/account", "codex logout", "opencode auth logout", "in plain text in ~/.codex/auth.json"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), login) || strings.Contains(out.String(), "Gemini") {
		t.Errorf("shown:\n%s", out.String())
	}
	if len(aiSessionsFor(t, t.TempDir())) != 0 {
		t.Error("an empty home has no AI tools")
	}
}

func aiSessionsFor(t *testing.T, home string) []aiSession {
	t.Setenv("HOME", home)
	return aiSessions()
}

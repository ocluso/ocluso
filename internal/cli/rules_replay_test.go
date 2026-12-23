package cli

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
)

func TestParseReplay(t *testing.T) {
	for in, want := range map[string]time.Duration{"7d": 7 * 24 * time.Hour, "7": 7 * 24 * time.Hour, "36h": 36 * time.Hour, "1h": time.Hour, "90d": 90 * 24 * time.Hour} {
		if got, err := parseReplay(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0", "30m", "91d", "x", "-2d"} {
		if _, err := parseReplay(in); err == nil {
			t.Errorf("%q was taken", in)
		}
	}
}

func TestReplayed(t *testing.T) {
	use := audit.Entry{Event: "access", Via: "shim", Command: "gh pr list", Tokens: []string{"K"}}
	if !replayed(use) {
		t.Error("a use was skipped")
	}
	for _, e := range []audit.Entry{
		{Event: "access", Via: "cli", Command: "gh pr list", Tokens: []string{"K"}}, // ocluso's own commands
		{Event: "end", Via: "shim", Command: "gh pr list", Tokens: []string{"K"}},
		{Event: "access", Via: "run", Tokens: []string{"K"}},
		{Event: "access", Via: "run", Command: "gh pr list"},
	} {
		if replayed(e) {
			t.Errorf("replayed %+v", e)
		}
	}
	d := use
	d.Event = "denied"
	if !replayed(d) {
		t.Error("a refused use was skipped")
	}
	if a, b := replayAsker(audit.Entry{Actor: "codex", Session: "s1"}), replayAsker(audit.Entry{Actor: "codex", Session: "s2"}); a == b {
		t.Error("two conversations count as one")
	}
}

func TestRemoteOnDisk(t *testing.T) {
	top := t.TempDir()
	repo, wt := filepath.Join(top, "r"), filepath.Join(top, "wt")
	os.MkdirAll(filepath.Join(repo, ".git", "worktrees", "wt"), 0o755)
	os.MkdirAll(filepath.Join(repo, "src"), 0o755)
	os.MkdirAll(wt, 0o755)
	os.WriteFile(filepath.Join(repo, ".git", "config"), []byte("[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:O/R.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[remote \"up\"]\n\turl = https://github.com/u/r\n"), 0o600)
	os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+filepath.Join(repo, ".git", "worktrees", "wt")+"\n"), 0o600)
	os.WriteFile(filepath.Join(repo, ".git", "worktrees", "wt", "commondir"), []byte("../..\n"), 0o600)
	for dir, want := range map[string]string{filepath.Join(repo, "src"): "git@github.com:O/R.git", wt: "git@github.com:O/R.git", top: ""} {
		if got := remoteOnDisk(dir, "origin"); got != want {
			t.Errorf("%s: %q, want %q", dir, got, want)
		}
	}
	if got := remoteOnDisk(repo, "up"); got != "https://github.com/u/r" {
		t.Errorf("up: %q", got)
	}
}

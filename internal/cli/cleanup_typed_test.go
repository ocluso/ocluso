package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ocluso/ocluso/internal/config"
)

// A key typed in a command is shown as dots, and only its command goes, also
// one ocluso doesn't store.
func TestCleanupTyped(t *testing.T) {
	a, out, errb := testApp(t)
	home, _ := filepath.EvalSymlinks(config.Home())
	key := "ghp_" + strings.Repeat("a1B2c3D4e5", 4)[:36]
	hist := filepath.Join(home, ".zsh_history")
	before := ": 1700000000:0;ls\n: 1700000001:0;curl \\\n  -H 'Authorization: Bearer " + key + "' https://api.github.com\n: 1700000002:0;git status\n"
	if err := os.WriteFile(hist, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(want int, args ...string) string {
		t.Helper()
		out.Reset()
		errb.Reset()
		if code := a.Run(append([]string{"cleanup", "--typed"}, args...)); code != want {
			t.Fatalf("%v: %d %s %s", args, code, out, errb)
		}
		if strings.Contains(out.String()+errb.String(), key) {
			t.Fatalf("%v shows the key: %s %s", args, out, errb)
		}
		return out.String()
	}
	var plan typedPlan
	if err := json.Unmarshal([]byte(run(exitOK, hist, "--dry-run", "--json")), &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.Typed) != 1 || plan.Typed[0].Line != 2 || !strings.HasPrefix(plan.Typed[0].Text, "curl") || !strings.Contains(plan.Typed[0].Text, "api.github.com") {
		t.Fatalf("plan: %+v", plan)
	}
	run(exitErr)                                         // nobody to ask, and no --yes
	run(exitErr, filepath.Join(home, ".zshrc"), "--yes") // not a history file
	if b, _ := os.ReadFile(hist); string(b) != before {
		t.Fatalf("changed without a yes: %q", b)
	}
	run(exitOK, hist, "--yes", "--json")
	if b, _ := os.ReadFile(hist); string(b) != ": 1700000000:0;ls\n: 1700000002:0;git status\n" {
		t.Fatalf("after: %q", b)
	}
	if s := run(exitOK); !strings.Contains(s, "No command") {
		t.Fatalf("again: %s", s)
	}
	a.Agent, a.AgentName = true, "claude-code"
	run(exitErr, "--dry-run")
}

// A password file that was deleted leaves the list of places.
func TestPlainForgetsDeletedPasswords(t *testing.T) {
	a, _, _ := testApp(t)
	home := config.Home()
	file := filepath.Join(home, ".git-credentials")
	if err := os.WriteFile(file, []byte("https://me:not-a-real-one-1@git.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := &plainState{Scopes: map[string]bool{}, Spots: map[string]plainSpot{}}
	look := func() bool {
		l := &plainLook{a: a, known: st.Spots}
		l.passwords(home, nil)
		st.learn(l)
		_, ok := st.Spots["passwords|"+file]
		return ok
	}
	if !look() {
		t.Fatal("not found")
	}
	os.Remove(file)
	if look() {
		t.Fatal("still listed after it was deleted")
	}
}

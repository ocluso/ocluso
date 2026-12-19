package cli

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/unlock"
)

// holder starts a Touch ID window holder for the test, at the socket ocluso
// uses, that takes every caller for whoever *who names.
func holder(t *testing.T, who *string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ocl") // a socket's path must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Setenv("OCLUSO_HOME", dir)
	audit.SetPath(filepath.Join(dir, "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: unlockSocket(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s := unlock.NewServer()
	s.WhoOf = func(int) (string, string) { return *who, strings.Split(*who, ":")[1] }
	go s.Serve(l)
}

func openWindow(t *testing.T, scope, key string) {
	t.Helper()
	if err := unlock.Put(unlockSocket(), scope, time.Now().Add(time.Hour), map[string]unlock.Key{key: {Value: "v"}}); err != nil {
		t.Fatal(err)
	}
}

// stdinOf is a hook's input.
func stdinOf(t *testing.T, s string) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(s)
	f.Seek(0, 0)
	t.Cleanup(func() { f.Close() })
	return f
}

func TestLockOneConversationFromTheCLI(t *testing.T) {
	a, out, _ := testApp(t)
	who := "agent:claude-code:conv-aaaa1111"
	holder(t, &who)
	openWindow(t, "dir:/a", "GITHUB_TOKEN")
	who = "agent:codex:conv-bbbb2222"
	openWindow(t, "dir:/a", "OTHER")

	if err := a.cmdLock([]string{"--list", "--json"}); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Open []struct {
			Who, Session string
			Keys         []string
		}
	}
	if err := json.Unmarshal(out.Bytes(), &list); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	got := map[string]string{}
	for _, w := range list.Open {
		got[w.Session] = w.Who + " " + strings.Join(w.Keys, ",")
	}
	if got["conv-aaaa1111"] != "claude-code GITHUB_TOKEN" || got["conv-bbbb2222"] != "codex OTHER" {
		t.Fatalf("lock --list --json: %s", out)
	}

	out.Reset()
	if err := a.cmdLock([]string{"--session", "conv-aaaa1111"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Closed its window") {
		t.Fatalf("said: %s", out)
	}
	left, _ := unlock.List(unlockSocket())
	if len(left) != 1 || left[0].Session != "conv-bbbb2222" {
		t.Fatalf("still open: %+v", left)
	}
	es, _ := audit.Read(audit.Filter{Event: "lock"})
	if len(es) != 1 || es[0].Via != "cli" || !strings.Contains(es[0].Result, "closed 1 for conversation conv-aaaa1111") || strings.Join(es[0].Tokens, ",") != "GITHUB_TOKEN" {
		t.Fatalf("log: %+v", es)
	}
}

func TestLockSessionNeedsAPlainID(t *testing.T) {
	a, _, _ := testApp(t)
	for _, in := range [][]string{{"--session", "../x"}, {"--session", ""}, {"--session", "conv-aaaa1111", "--list"}, {"/tmp", "--session", "conv-aaaa1111"}} {
		if err := a.cmdLock(in); err == nil {
			t.Errorf("lock %q was accepted", in)
		}
	}
}

func TestConversationEndClosesItsWindows(t *testing.T) {
	a, out, _ := testApp(t)
	who := "agent:claude-code:conv-cccc3333"
	holder(t, &who)
	openWindow(t, "key:PROD", "PROD")
	who = "agent:claude-code:conv-dddd4444"
	openWindow(t, "key:PROD", "PROD")

	a.Stdin = stdinOf(t, `{"session_id":"conv-cccc3333","hook_event_name":"SessionEnd","reason":"prompt_input_exit"}`)
	if err := a.cmdHook([]string{"claude-session-end"}); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("SessionEnd printed %q", out)
	}
	left, _ := unlock.List(unlockSocket())
	if len(left) != 1 || left[0].Session != "conv-dddd4444" {
		t.Fatalf("still open: %+v", left)
	}
	es, _ := audit.Read(audit.Filter{Event: "lock"})
	if len(es) != 1 || es[0].Via != "hook" || es[0].Actor != "claude-code" || es[0].Session != "conv-cccc3333" || !strings.Contains(es[0].Result, "it ended") {
		t.Fatalf("log: %+v", es)
	}

	// A conversation with nothing open leaves no line in the log.
	a.Stdin = stdinOf(t, `{"session_id":"conv-eeee5555"}`)
	if err := a.cmdHook([]string{"claude-session-end"}); err != nil {
		t.Fatal(err)
	}
	if es, _ := audit.Read(audit.Filter{Event: "lock"}); len(es) != 1 {
		t.Fatalf("logged an empty close: %+v", es)
	}
}

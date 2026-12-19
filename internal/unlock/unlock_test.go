package unlock

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func server(now *time.Time) *Server {
	s := NewServer()
	s.Now = func() time.Time { return *now }
	s.WhoOf = func(pid int) (string, string) {
		return map[int]string{1: "tty:a", 2: "agent:claude-code:s1", 3: "agent:codex:s2"}[pid], "x"
	}
	s.AgentOf = func(int) (int, int64) { return 0, 0 }
	return s
}

func TestWindowsBelongToWhoAsked(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := server(&now)
	keys := map[string]Key{"PROD": {Value: "v", Sum: "s"}}
	if r := s.Handle(2, request{Op: "put", Scope: "dir:/shop", Until: now.Add(time.Hour).Unix(), Keys: keys}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if r := s.Handle(2, request{Op: "get", Scope: "dir:/shop"}); r.Error != "" || r.Keys["PROD"].Value != "v" {
		t.Fatalf("the agent that asked: %+v", r)
	}
	for _, pid := range []int{1, 3} {
		if r := s.Handle(pid, request{Op: "get", Scope: "dir:/shop"}); r.Error != "none" || r.Keys != nil {
			t.Fatalf("someone else (%d) got the window: %+v", pid, r)
		}
	}
	if r := s.Handle(2, request{Op: "get", Scope: "dir:/other"}); r.Error != "none" {
		t.Fatalf("another folder: %+v", r)
	}
}

func TestWindowsEnd(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := server(&now)
	s.Handle(1, request{Op: "put", Scope: "key:K", Until: now.Add(15 * time.Minute).Unix()})
	if r := s.Handle(1, request{Op: "add", Scope: "key:K", Keys: map[string]Key{"K": {Value: "v"}}}); r.Error != "" || r.Until != now.Add(15*time.Minute).Unix() {
		t.Fatalf("add must not make it last longer: %+v", r)
	}
	now = now.Add(15 * time.Minute)
	if r := s.Handle(1, request{Op: "get", Scope: "key:K"}); r.Error != "none" {
		t.Fatalf("still open when the time is up: %+v", r)
	}
	if r := s.Handle(1, request{Op: "add", Scope: "key:K"}); r.Error != "none" {
		t.Fatalf("add opened a window: %+v", r)
	}
	if r := s.Handle(1, request{Op: "put", Scope: "key:K", Until: now.Add(48 * time.Hour).Unix()}); r.Until != now.Add(Max).Unix() {
		t.Fatalf("not capped at 12 hours: %+v", r)
	}
	if r := s.Handle(1, request{Op: "put", Scope: "key:K", Until: now.Unix()}); r.Error == "" {
		t.Fatal("a window that has already ended was opened")
	}
}

func TestLockAndList(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := server(&now)
	s.Handle(1, request{Op: "put", Scope: "dir:/a", Until: now.Add(time.Hour).Unix(), Keys: map[string]Key{"A": {Value: "secret-a"}}})
	s.Handle(2, request{Op: "put", Scope: "dir:/a", Until: now.Add(time.Hour).Unix()})
	r := s.Handle(3, request{Op: "list"})
	if len(r.Windows) != 2 || r.Keys != nil {
		t.Fatalf("list: %+v", r)
	}
	for _, w := range r.Windows {
		if w.keys != nil {
			t.Fatal("list gave values")
		}
	}
	if r := s.Handle(3, request{Op: "lock"}); r.Closed != 2 {
		t.Fatalf("lock: %+v", r)
	}
	if r := s.Handle(1, request{Op: "get", Scope: "dir:/a"}); r.Error != "none" {
		t.Fatal("open after lock")
	}
	if s.Idle() != 0 {
		now = now.Add(time.Minute)
		if s.Idle() != time.Minute {
			t.Fatalf("idle: %v", s.Idle())
		}
	}
}

func TestOverASocket(t *testing.T) {
	dir, _ := os.MkdirTemp("/tmp", "ul")
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := NewServer()
	s.WhoOf = func(int) (string, string) { return "me", "me" }
	go s.Serve(l)
	if _, _, err := Get(sock, "dir:/x"); err != ErrNone {
		t.Fatal("open before anything was put")
	}
	if err := Put(sock, "dir:/x", time.Now().Add(time.Hour), map[string]Key{"K": {Value: "v", Sum: "s"}}); err != nil {
		t.Fatal(err)
	}
	if _, k, err := Get(sock, "dir:/x"); err != nil || k["K"].Value != "v" {
		t.Fatalf("get: %v %v", k, err)
	}
	if n, _ := Lock(sock); n != 1 {
		t.Fatalf("lock closed %d", n)
	}
	if n, err := Lock(filepath.Join(dir, "none")); n != 0 || err != nil {
		t.Fatal("no holder must mean nothing open")
	}
}

func TestWhoTellsTerminalsAndAgentsApart(t *testing.T) {
	id, _ := Who(os.Getpid())
	if id == "" {
		t.Fatal("no id")
	}
	if id2, _ := Who(os.Getpid()); id2 != id {
		t.Fatal("the same process got two ids")
	}
}

func TestParseEvery(t *testing.T) {
	for in, ok := range map[string]bool{"15m": true, "1h": true, "12h": true, "30s": false, "13h": false, "soon": false} {
		if _, err := ParseEvery(in); (err == nil) != ok {
			t.Errorf("%s: %v", in, err)
		}
	}
	if Spoken(90*time.Minute) != "1 hour 30 minutes" || Spoken(time.Hour) != "1 hour" {
		t.Error(Spoken(90 * time.Minute))
	}
}

func TestLockOneConversation(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := server(&now)
	until := now.Add(time.Hour).Unix()
	s.Handle(1, request{Op: "put", Scope: "dir:/a", Until: until, Keys: map[string]Key{"T": {Value: "t"}}})
	s.Handle(2, request{Op: "put", Scope: "dir:/a", Until: until, Keys: map[string]Key{"GITHUB_TOKEN": {Value: "g"}}})
	s.Handle(2, request{Op: "put", Scope: "key:PROD", Until: until, Keys: map[string]Key{"PROD": {Value: "p"}}})
	s.Handle(3, request{Op: "put", Scope: "dir:/a", Until: until})
	// An ocluso process acting for someone else (the SSH agent): the
	// conversation is the one after \x1f.
	s.Handle(1, request{Op: "put", Scope: "dir:/b\x1fagent:claude-code:s1", Until: until, Keys: map[string]Key{"SSH": {Value: "k"}}})

	sessions := map[string]int{}
	for _, w := range s.Handle(1, request{Op: "list"}).Windows {
		sessions[w.Session]++
	}
	if sessions["s1"] != 3 || sessions["s2"] != 1 || sessions[""] != 1 {
		t.Fatalf("sessions in list: %v", sessions)
	}

	r := s.Handle(3, request{Op: "lock", Session: "s1"})
	if r.Closed != 3 || strings.Join(r.Names, ",") != "GITHUB_TOKEN,PROD,SSH" {
		t.Fatalf("lock s1: %+v", r)
	}
	if r := s.Handle(2, request{Op: "get", Scope: "dir:/a"}); r.Error != "none" {
		t.Fatal("s1 still open")
	}
	for _, pid := range []int{1, 3} {
		if r := s.Handle(pid, request{Op: "get", Scope: "dir:/a"}); r.Error != "" {
			t.Fatalf("closing s1 closed %d's window", pid)
		}
	}
	if r := s.Handle(3, request{Op: "lock", Session: "nobody"}); r.Closed != 0 {
		t.Fatalf("an unknown conversation closed something: %+v", r)
	}
}

func TestSessionOf(t *testing.T) {
	for id, want := range map[string]string{
		"agent:claude-code:abcdef12": "abcdef12",
		"agent:codex:pid:12:34":      "",
		"agent:codex":                "",
		"tty:1:2:3":                  "",
		"agent:x:":                   "",
	} {
		if got := SessionOf(id); got != want {
			t.Errorf("SessionOf(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestReapClosesWindowsOfAgentsThatQuit(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := server(&now)
	s.WhoOf = func(pid int) (string, string) {
		return map[int]string{1: "agent:codex:pid:100:7", 2: "agent:codex:pid:200:7", 3: "agent:claude-code:s1", 4: "tty:1:2:3"}[pid], "codex"
	}
	running := map[int]bool{100: true, 200: true, 300: true}
	s.Alive = func(pid int, start int64) bool { return running[pid] && start == 7 }
	// pid 3 is a conversation with an id; its agent runs as process 300.
	s.AgentOf = func(pid int) (int, int64) { return map[int]int{3: 300}[pid], 7 }
	until := now.Add(time.Hour).Unix()
	for pid := 1; pid <= 4; pid++ {
		s.Handle(pid, request{Op: "put", Scope: "dir:/a", Until: until, Keys: map[string]Key{"K": {Value: "v"}}})
	}
	// Acting for a conversation (the SSH agent): not tied to the asking process.
	s.Handle(4, request{Op: "put", Scope: "dir:/b\x1fagent:claude-code:s9", Until: until})
	if e := s.Reap(); len(e) != 0 {
		t.Fatalf("reaped while running: %+v", e)
	}
	running[200] = false
	e := s.Reap()
	if len(e) != 1 || e[0].Label != "codex" || len(e[0].Keys) != 1 || e[0].Keys[0] != "K" {
		t.Fatalf("reap: %+v", e)
	}
	if r := s.Handle(2, request{Op: "get", Scope: "dir:/a"}); r.Error != "none" {
		t.Fatal("the window of an agent that quit is still open")
	}
	running[300] = false
	if e := s.Reap(); len(e) != 1 {
		t.Fatalf("a conversation with an id outlived its agent: %+v", e)
	}
	if r := s.Handle(3, request{Op: "get", Scope: "dir:/a"}); r.Error != "none" {
		t.Fatal("still open after its agent quit")
	}
	if r := s.Handle(4, request{Op: "get", Scope: "dir:/b\x1fagent:claude-code:s9"}); r.Error != "" {
		t.Fatal("a window kept for a conversation by another process was reaped")
	}
	for _, pid := range []int{1, 4} {
		if r := s.Handle(pid, request{Op: "get", Scope: "dir:/a"}); r.Error != "" {
			t.Fatalf("reap closed %d's window", pid)
		}
	}
}

func TestLockSessionOverASocket(t *testing.T) {
	dir, _ := os.MkdirTemp("/tmp", "ul")
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := NewServer()
	s.WhoOf = func(int) (string, string) { return "agent:claude-code:abcdef12", "claude-code" }
	go s.Serve(l)
	if err := Put(sock, "dir:/x", time.Now().Add(time.Hour), map[string]Key{"K": {Value: "v"}}); err != nil {
		t.Fatal(err)
	}
	if n, names, err := LockSession(sock, "abcdef12"); n != 1 || len(names) != 1 || err != nil {
		t.Fatalf("lock session: %d %v %v", n, names, err)
	}
	if n, _, err := LockSession(filepath.Join(dir, "none"), "abcdef12"); n != 0 || err != nil {
		t.Fatal("no holder must mean nothing open")
	}
	if _, _, err := LockSession(sock, ""); err == nil {
		t.Fatal("an empty conversation id would close everything")
	}
}

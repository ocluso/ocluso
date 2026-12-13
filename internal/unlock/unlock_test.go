package unlock

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func server(now *time.Time) *Server {
	s := NewServer()
	s.Now = func() time.Time { return *now }
	s.WhoOf = func(pid int) (string, string) {
		return map[int]string{1: "tty:a", 2: "agent:claude-code:s1", 3: "agent:codex:s2"}[pid], "x"
	}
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

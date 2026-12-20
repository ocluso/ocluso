//go:build testkeyring && darwin

package broker_test

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// The real Touch ID helper (touchid/broker.swift, built with -D TESTS so that
// OCLUSO_TEST_APPROVE stands in for a finger) talks to a real broker: it
// connects to the socket itself, gets the words, and gives the answer.
// Run: touchid/build.sh /tmp/tid -D TESTS && OCLUSO_TEST_TOUCHID=/tmp/tid go test -tags testkeyring ./internal/broker -run Helper
func TestTheRealHelperAnswersTheBroker(t *testing.T) {
	if os.Getenv("OCLUSO_TEST_TOUCHID") == "" {
		t.Skip("set OCLUSO_TEST_TOUCHID to a helper built with -D TESTS")
	}
	mem := keyring.NewMemory()
	mem.Set("PROD", "ghp_prodvalue0123456789")
	d := broker.New(mem, &broker.Policy{Tokens: map[string]broker.TokenPolicy{
		"PROD": {Hosts: []string{"api.github.com"}, AgentAllowed: true, RequirePresence: true},
	}}, os.Getuid())
	d.Log(func(audit.Entry) {})
	var helperPid int
	d.Presence = func(_ *net.UnixConn, pid int) error { helperPid = pid; return nil }
	dir, _ := os.MkdirTemp("", "tid")
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "b.sock")
	go d.Serve(sock)
	defer d.Close()
	for i := 0; i < 500; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	src := broker.Source{Name: "broker", Socket: sock, Ask: func(id string) error { return touchid.BrokerPresence(sock, id) }}

	t.Setenv("OCLUSO_TEST_APPROVE", "yes")
	rep, c, err := src.Open(broker.Request{Op: "http", Token: "PROD", Host: "api.github.com"})
	if err != nil || rep.BaseURL == "" {
		t.Fatalf("approved: %+v %v", rep, err)
	}
	c.Close()
	if helperPid == 0 || helperPid == os.Getpid() {
		t.Errorf("the answer came from pid %d, not from the helper", helperPid)
	}

	t.Setenv("OCLUSO_TEST_APPROVE", "no")
	if _, _, err := src.Open(broker.Request{Op: "http", Token: "PROD", Host: "api.github.com"}); err == nil || !strings.Contains(err.Error(), "declined") {
		t.Fatalf("declined: %v", err)
	}
}

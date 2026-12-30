package e2e

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A person who types a command hears of a newer release at the next one. The
// question to GitHub is asked by a process of its own, once.
func TestNewVersionNotice(t *testing.T) {
	s := newSandbox(t)
	var mu sync.Mutex
	var asked []string
	hold := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.Method+" "+r.URL.String()+" "+r.UserAgent()+" "+r.Header.Get("Authorization")+r.Header.Get("Cookie"))
		mu.Unlock()
		<-hold // the command doesn't wait for this
		w.Header().Set("Location", "https://github.com/ocluso/ocluso/releases/tag/v99.1.0")
		w.WriteHeader(302)
	}))
	defer srv.Close()
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(asked) }
	page := "OCLUSO_TEST_RELEASES=" + srv.URL + "/latest"
	conf := filepath.Join(s.home, ".config", "ocluso")
	os.MkdirAll(conf, 0o700)
	const notice = "ocluso 99.1.0 is out"

	// None of these is a person typing a command of ocluso's: nobody is asked.
	script := filepath.Join(s.home, "deploy.sh")
	os.WriteFile(script, []byte("#!/bin/sh\nocluso policy\n"), 0o755)
	silent := func() {
		t.Helper()
		out, errb, _ := s.tw("", []string{page}, "policy")
		must(t, !strings.Contains(out+errb, notice), "a pipe: %s%s", out, errb)
		for name, r := range map[string]string{
			"an agent": onTTY(t, s, s.home, []string{page, "CLAUDECODE=1"}, nil, "policy"),
			"CI":       onTTY(t, s, s.home, []string{page, "CI=true"}, nil, "policy"),
			"off":      onTTY(t, s, s.home, []string{page, "OCLUSO_NO_UPDATE_CHECK=1"}, nil, "policy"),
			"a shim":   onTTY(t, s, s.home, []string{page}, nil, "shim-exec", "apicall", "x"),
			"run":      onTTY(t, s, s.home, []string{page}, nil, "run", "--no-project", "--", script), // a script, in a person's terminal
		} {
			must(t, !strings.Contains(r, notice), "%s: %s", name, r)
		}
		mcp, errb, _ := s.tw(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`+"\n", []string{page}, "mcp")
		must(t, strings.Contains(mcp, "serverInfo") && !strings.Contains(mcp+errb, notice), "MCP: %s%s", mcp, errb)
	}
	silent()
	time.Sleep(300 * time.Millisecond)
	must(t, count() == 0, "asked: %v", asked)

	start := time.Now()
	out := onTTY(t, s, s.home, []string{page}, nil, "policy")
	must(t, !strings.Contains(out, notice) && time.Since(start) < 10*time.Second, "waited for the answer: %s", out)
	for end := time.Now().Add(10 * time.Second); count() == 0 && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	must(t, count() == 1 && asked[0] == "HEAD /latest ocluso ", "asked: %v", asked)
	close(hold)
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if b, _ := os.ReadFile(filepath.Join(conf, "update-check.json")); strings.Contains(string(b), "99.1.0") {
			break
		}
	}

	silent()
	// In one shell: a script that runs ocluso stays quiet, the command typed after it is told.
	x := openTerminal(t, s, "/bin/bash", s.env(page, "TERM=dumb", "PS1=$ "), "no secret")
	out = x.ask(script+"; echo scr''ipt over", "script over")
	must(t, !strings.Contains(out, notice), "a script: %s", out)
	out = x.ask("ocluso policy; echo typed ov''er", "typed over")
	must(t, strings.Contains(out, notice) && strings.Contains(out, "ocluso updates off"), "not told: %s", out)
	x.exit()
	out = onTTY(t, s, s.home, []string{page}, nil, "policy")
	must(t, !strings.Contains(out, notice), "told twice: %s", out)
	time.Sleep(300 * time.Millisecond)
	must(t, count() == 1, "asked again the same day: %v", asked)
}

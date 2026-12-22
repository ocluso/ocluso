package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// What `ocluso running` says about programs this test started, and about
// containers a stand-in docker shows. Never this machine's own programs.
func TestRunning(t *testing.T) {
	s := newSandbox(t)
	given, plain, forged, inEnv := randomToken("ghp_", 35)+"1", randomToken("ghp_", 35)+"2", randomToken("ghp_", 35)+"3", randomToken("sk_"+"live_", 30)+"4"
	_, errb, code := s.tw(given, nil, "add", "E2E_GIVEN_TOKEN")
	must(t, code == 0, "add: %s", errb)
	_, errb, code = s.tw(randomToken("ghp_", 35)+"5", nil, "add", "E2E_PLAIN_TOKEN") // the same name as the one the program has
	must(t, code == 0, "add: %s", errb)
	s.put("app/.env", "PORT=3000\nSTRIPE_SECRET_KEY="+inEnv+"\n")
	start := func(dir string, env []string, name string, args ...string) int {
		c := exec.Command(name, args...)
		c.Dir, c.Env = dir, env
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		must(t, c.Start() == nil, "start %s", name)
		t.Cleanup(func() { syscall.Kill(-c.Process.Pid, syscall.SIGKILL); c.Wait() }) // its group: ocluso's child too
		return c.Process.Pid
	}
	plainPID := start(filepath.Join(s.home, "app"), s.env("E2E_SLEEPER=1", "E2E_PLAIN_TOKEN="+plain), os.Args[0])
	appPID := start(s.home, s.env("E2E_SLEEPER=1", "SOME_APP_SESSION_TOKEN="+randomToken("zz", 30)+"6"), os.Args[0])
	forgedPID := start(s.home, s.env("E2E_SLEEPER=1", "OCLUSO_ACTIVE=1", "E2E_FORGED_TOKEN="+forged), os.Args[0])
	runPID := start(s.home, s.env("E2E_SLEEPER=1"), twBin, "run", "-t", "E2E_GIVEN_TOKEN", "--", os.Args[0])
	os.WriteFile(filepath.Join(s.fakebin, "docker"), []byte(`#!/bin/sh
case "$1" in
ps) echo 1111; echo 2222 ;;
inspect) printf '1111\t/e2e-web\trunning\t2026-12-21T10:00:00Z\t\tE2E_PLAIN_TOKEN PATH \n'
  printf '2222\t/e2e-old\texited\t2026-12-20T10:00:00Z\t\tE2E_GIVEN_TOKEN \n' ;;
esac
`), 0o755)

	env := s.env(fmt.Sprintf("OCLUSO_TEST_PROCS_UNDER=%d", os.Getpid()))
	type prog struct {
		PID         int
		Kind        string
		Vars, Given []string
		EnvKeys     int `json:"env_file_keys"`
	}
	var r struct {
		Programs   []prog
		Containers []struct {
			Name, State string
			Vars        []string
		}
		Docker   string
		NotGiven int `json:"not_from_ocluso"`
	}
	underRun := func() *prog {
		for i, p := range r.Programs {
			if slices.Contains(p.Given, "E2E_GIVEN_TOKEN") {
				return &r.Programs[i]
			}
		}
		return nil
	}
	var out string
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		var errb string
		out, errb, code = s.run(s.home, "", env, twBin, "running", "--json")
		must(t, code == 0 && json.Unmarshal([]byte(out), &r) == nil, "running: %s %s", out, errb)
		if underRun() != nil {
			break
		}
	}
	kind := map[int]prog{}
	for _, p := range r.Programs {
		kind[p.PID] = p
	}
	must(t, kind[plainPID].Kind == "not_from_ocluso" && slices.Equal(kind[plainPID].Vars, []string{"E2E_PLAIN_TOKEN"}) && kind[plainPID].EnvKeys == 1, "plain: %s", out)
	must(t, kind[forgedPID].Kind == "says_ocluso", "forged mark: %s", out)
	must(t, kind[appPID].Kind == "not_from_ocluso", "named like a key: %s", out)
	p := underRun()
	must(t, p != nil && p.Kind == "from_ocluso" && p.PID != runPID && len(p.Vars) == 0, "through ocluso run: %s", out)
	must(t, r.Docker == "checked" && len(r.Containers) == 2, "containers: %s", out)
	must(t, r.NotGiven >= 4, "count: %s", out) // other tests may run programs of their own meanwhile

	text, errb, code := s.run(s.home, "", env, twBin, "running")
	t.Log(text)
	must(t, code == 0 && strings.Contains(text, "Programs holding keys ocluso didn't give them") && strings.Contains(text, "E2E_PLAIN_TOKEN  in ~/app") &&
		strings.Contains(text, "~/app/.env has 1 key in plain text: cd ~/app && ocluso convert --dry-run") &&
		strings.Contains(text, "Says it came from ocluso, but the log doesn't show it") && strings.Contains(text, fmt.Sprintf("kill %d", forgedPID)) &&
		strings.Contains(text, "e2e-old (exited)  E2E_GIVEN_TOKEN") && strings.Contains(text, "docker rm e2e-old") &&
		strings.Contains(text, "ocluso run -- docker run -e E2E_PLAIN_TOKEN") &&
		strings.Contains(text, "which ocluso doesn't keep: 1\n  e2e.test  pid "+fmt.Sprint(appPID)+"  SOME_APP_SESSION_TOKEN"), "text: %s %s", text, errb)

	// Agents may look: it only reads names.
	_, errb, code = s.run(s.home, "", append(env, "CLAUDECODE=1"), twBin, "running")
	must(t, code == 0, "an agent: %s", errb)

	rep, errb, _ := s.run(s.home, "", env, twBin, "report")
	must(t, strings.Contains(rep, "Programs and containers holding keys ocluso didn't give them: ") && strings.Contains(rep, "ocluso running"), "report: %s %s", rep, errb)
	sum, errb, _ := s.run("/", "", env, twBin, "report", "--summary", "--json")
	var m map[string]any
	must(t, json.Unmarshal([]byte(sum), &m) == nil && m["running_not_from_ocluso"].(float64) >= 4, "summary: %s %s", sum, errb)
	for i, o := range s.outputs {
		for _, v := range []string{given, plain, forged, inEnv} {
			must(t, !strings.Contains(o, v), "output #%d has a value", i)
		}
	}
}

package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/procscan"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// No test of this package looks at this machine's programs or its Docker.
func init() {
	runningProcs = func() []procscan.Process { return nil }
	runningDir = func(int) string { return "" }
	dockerPath = func() (string, error) { return "", errors.New("no docker in tests") }
}

func fakeRunning(t *testing.T, procs []procscan.Process, dirs map[int]string, docker string) {
	t.Helper()
	p, d, dp, w := runningProcs, runningDir, dockerPath, dockerWait
	t.Cleanup(func() { runningProcs, runningDir, dockerPath, dockerWait = p, d, dp, w })
	dockerWait = time.Minute // a busy test machine is slow to start the stand-in
	runningProcs = func() []procscan.Process { return append([]procscan.Process{}, procs...) }
	runningDir = func(pid int) string { return dirs[pid] }
	if docker != "" {
		bin := filepath.Join(t.TempDir(), "docker")
		if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+docker), 0o755); err != nil {
			t.Fatal(err)
		}
		dockerPath = func() (string, error) { return bin, nil }
	}
}

func TestRunning(t *testing.T) {
	a, out, _ := testApp(t)
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	t0 := time.Now().Add(-time.Hour).Truncate(time.Second)
	audit.Log(audit.Entry{Event: "access", Via: "run", PID: 20, Time: t0.Add(500 * time.Millisecond), Tokens: []string{"GH_TOKEN"}, Command: "npm run dev"})
	audit.Log(audit.Entry{Event: "access", Via: "run", PID: 20, Time: t0.Add(-48 * time.Hour), Tokens: []string{"OLD_TOKEN"}})
	audit.Log(audit.Entry{Event: "access", Via: "shim", PID: 99, Time: t0.Add(-time.Minute), Tokens: []string{"STRIPE_SECRET_KEY"}, Command: "docker run -e STRIPE_SECRET_KEY shop"})
	if err := a.update(func(f *store.File) error {
		f.Tokens = append(f.Tokens, &store.Token{Name: "STRIPE_SECRET_KEY", Env: []string{"STRIPE_SECRET_KEY"}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	shop := filepath.Join(config.Home(), "shop")
	os.MkdirAll(shop, 0o755)
	os.WriteFile(filepath.Join(shop, ".env"), []byte("PORT=3000\nSTRIPE_SECRET_KEY=sk_"+"live_"+strings.Repeat("Qz7", 9)+"\n"), 0o600)
	fakeRunning(t, []procscan.Process{
		{PID: 10, PPID: 1, Name: "-zsh", Shell: true, Start: t0.Add(-time.Hour)},
		{PID: 20, PPID: 10, Name: "ocluso", Start: t0},
		{PID: 21, PPID: 20, Name: "node", Start: t0.Add(time.Second), Env: []string{"GH_TOKEN"}, Marked: true},
		{PID: 30, PPID: 10, Name: "python3", Start: t0, Env: []string{"GH_TOKEN"}, Marked: true},
		{PID: 40, PPID: 10, Name: "ruby", Start: t0, Env: []string{"STRIPE_SECRET_KEY", "LANG"}},
		{PID: 41, PPID: 40, Name: "ruby", Start: t0, Env: []string{"STRIPE_SECRET_KEY", "LANG"}},
		{PID: 50, PPID: 10, Name: "helper", Start: t0, Env: []string{"SOME_APP_SESSION_TOKEN"}},
	}, map[int]string{40: shop, 41: shop}, `case "$1" in
ps) echo c1; echo c2; echo c3 ;;
inspect) printf 'c1\t/web\trunning\t%s\t\tSTRIPE_SECRET_KEY PATH \n' "$CREATED"
  printf 'c2\t/old-job\texited\t2020-01-01T00:00:00Z\t\tGH_TOKEN \n'
  printf 'c3\t/plain\trunning\t2020-01-01T00:00:00Z\t\tPATH \n' ;;
esac
`)
	t.Setenv("CREATED", t0.Format(time.RFC3339Nano))

	if err := a.cmdRunning([]string{"--json"}); err != nil {
		t.Fatal(err)
	}
	var r runningResult
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	kind := map[int]string{}
	for _, p := range r.Programs {
		kind[p.PID] = p.Kind
		if p.PID == 40 && (p.EnvKeys != 1 || len(p.Fix) == 0) {
			t.Errorf("the .env beside it: %+v", p)
		}
	}
	if kind[21] != "from_ocluso" || kind[30] != "says_ocluso" || kind[40] != "not_from_ocluso" || len(r.Terminals) != 1 {
		t.Errorf("kinds: %v, terminals %v", kind, r.Terminals)
	}
	if r.Docker != "checked" || len(r.Containers) != 2 || !r.Containers[1].Given || r.Containers[0].Given || r.Containers[0].Name != "old-job" {
		t.Errorf("containers: %s %+v", r.Docker, r.Containers)
	}
	// ruby's helper counts with it; the copied mark and the stopped container count too, an app's own token doesn't
	if r.NotGiven != 3 || kind[50] != "not_from_ocluso" {
		t.Errorf("count: %d", r.NotGiven)
	}

	out.Reset()
	if err := a.cmdRunning(nil); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, w := range []string{"Programs holding keys ocluso didn't give them: 1\n  ruby  pid 40, 41  STRIPE_SECRET_KEY  in ~/shop",
		"/shop/.env has 1 key in plain text: cd ", "/shop && ocluso convert --dry-run",
		"Says it came from ocluso, but the log doesn't show it: 1\n  python3  pid 30  GH_TOKEN", "kill 30",
		"Programs with other variables named like a key, which ocluso doesn't keep: 1\n  helper  pid 50  SOME_APP_SESSION_TOKEN\n", "If one is your key: ocluso add NAME",
		"old-job (exited)  GH_TOKEN", "docker rm old-job", "Got their keys from ocluso, as the log shows: node",
		"as far as the log shows (it doesn't name them): web", "Open terminals may still have keys", "(zsh)", "Names only, never values"} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q in:\n%s", w, s)
		}
	}
	if strings.Contains(s, "Qz7Qz7") {
		t.Error("printed a value")
	}
}

func TestRunningNoDocker(t *testing.T) {
	a, out, _ := testApp(t)
	fakeRunning(t, nil, nil, "echo 'Cannot connect to the Docker daemon' >&2; exit 1\n")
	if err := a.cmdRunning(nil); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); !strings.Contains(s, "No program or container holds a key") || !strings.Contains(s, "Docker didn't answer") {
		t.Errorf("%s", s)
	}
}

// A program with a reference where a key should be was started without
// ocluso. It holds no key: listed with what to type, and not counted.
func TestRunningStartedWithout(t *testing.T) {
	a, out, _ := testApp(t)
	shop := filepath.Join(config.Home(), "shop")
	t0 := time.Now().Add(-time.Hour)
	fakeRunning(t, []procscan.Process{
		{PID: 10, PPID: 1, Name: "-zsh", Shell: true, Start: t0, Refs: []string{"STRIPE_KEY"}}, // direnv exported it there
		{PID: 60, PPID: 10, Name: "node", Start: t0, Env: []string{"LANG"}, Refs: []string{"DATABASE_URL", "STRIPE_KEY"}},
		{PID: 61, PPID: 60, Name: "node", Start: t0, Env: []string{"LANG"}, Refs: []string{"DATABASE_URL", "STRIPE_KEY"}},
		{PID: 70, PPID: 10, Name: "less", Start: t0, Env: []string{"LANG"}},
	}, map[int]string{60: shop, 61: shop}, "")
	if err := a.cmdRunning([]string{"--json"}); err != nil {
		t.Fatal(err)
	}
	var r runningResult
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if r.Unfilled != 1 || r.NotGiven != 0 || len(r.Programs) != 2 || r.Programs[0].Kind != "started_without_ocluso" || strings.Join(r.Programs[0].Refs, ",") != "DATABASE_URL,STRIPE_KEY" ||
		len(r.Programs[0].Fix) != 1 || len(r.Terminals) != 1 {
		t.Errorf("got %s", out)
	}
	out.Reset()
	if err := a.cmdRunning(nil); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Started without ocluso: they have the text ocluso://… where a key should be: 1\n  node  pid 60, 61  DATABASE_URL, STRIPE_KEY  in ~/shop\n      Stop it and start it again as: cd ~/shop && ocluso run -- COMMAND\n",
		"From an IDE's run button", "No program or container holds a key that ocluso didn't give it."} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
}

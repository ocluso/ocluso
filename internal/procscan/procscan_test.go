package procscan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if os.Getenv("PROCSCAN_HELPER") == "1" {
		time.Sleep(30 * time.Second)
		return
	}
	os.Exit(m.Run())
}

func TestMatch(t *testing.T) {
	env := []byte("A=1\x00TW_X=secret\x00TW_EMPTY=\x00B=TW_Y=2\x00TW_XY=3\x00")
	names, active := match(env, map[string]bool{"TW_X": true, "TW_Y": true, "TW_EMPTY": true})
	if strings.Join(names, ",") != "TW_X" || active {
		t.Fatalf("got %v %v", names, active)
	}
	if _, active := match([]byte("OCLUSO_ACTIVE=1\x00"), nil); !active {
		t.Fatal("ocluso's own children must be recognised")
	}
}

func TestHolding(t *testing.T) {
	start := func(extra ...string) int {
		c := exec.Command(os.Args[0], "an argument", "TW_PROCSCAN_B=in-argv")
		c.Env = append([]string{"PROCSCAN_HELPER=1"}, extra...)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
		return c.Process.Pid
	}
	with := start("TW_PROCSCAN_A=x")
	without := start()
	ours := start("TW_PROCSCAN_A=x", "OCLUSO_ACTIVE=1")
	time.Sleep(200 * time.Millisecond)
	got := map[int][]string{}
	for _, p := range Holding([]string{"TW_PROCSCAN_A", "TW_PROCSCAN_B"}) {
		got[p.PID] = p.Vars
	}
	if strings.Join(got[with], ",") != "TW_PROCSCAN_A" {
		t.Errorf("process with the variable: %v", got[with])
	}
	if len(got[without]) != 0 || len(got[ours]) != 0 {
		t.Errorf("false positives: %v %v", got[without], got[ours])
	}
}

func TestNames(t *testing.T) {
	env := []byte("A=1\x00TW_EMPTY=\x00OCLUSO_ACTIVE=1\x00OCLUSO_INJECTED=GH_TOKEN,NPM_TOKEN\x00REF=ocluso://X\x00B=x=y\x00=odd\x00")
	got, active, injected, refs := names(env)
	if strings.Join(got, ",") != "A,B" || !active || strings.Join(injected, ",") != "GH_TOKEN,NPM_TOKEN" || strings.Join(refs, ",") != "REF" {
		t.Fatalf("got %v %v %v %v", got, active, injected, refs)
	}
}

func TestAllAndDir(t *testing.T) {
	dir := t.TempDir()
	c := exec.Command(os.Args[0])
	c.Env = []string{"PROCSCAN_HELPER=1", "TW_PROCSCAN_SECRET=a-value-never-kept"}
	c.Dir = dir
	before := time.Now().Add(-time.Second)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	time.Sleep(200 * time.Millisecond)
	var me *Process
	for _, p := range All() {
		if p.PID == c.Process.Pid {
			me = &p
		}
		for _, n := range p.Env {
			if strings.Contains(n, "a-value-never-kept") {
				t.Fatal("a value was kept")
			}
		}
	}
	if me == nil {
		t.Fatal("not listed")
	}
	if me.PPID != os.Getpid() || me.Start.Before(before) || me.Start.After(time.Now()) || strings.Join(me.Env, ",") != "PROCSCAN_HELPER,TW_PROCSCAN_SECRET" || me.Marked {
		t.Fatalf("%+v", *me)
	}
	real, _ := filepath.EvalSymlinks(dir)
	if got, _ := filepath.EvalSymlinks(Dir(c.Process.Pid)); got != real {
		t.Fatalf("folder: %q, want %q", Dir(c.Process.Pid), real)
	}
}

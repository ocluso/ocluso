package broker

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// What the scripts read is what macOS prints: a throwaway keychain with
// made-up items, listed, and emptied until nothing is found. Only on CI: a
// keychain listing is blocked in an AI agent's shell, and rightly.
func TestStoredReadsMacOSsList(t *testing.T) {
	if os.Getenv("CI") == "" {
		t.Skip("runs on CI only")
	}
	dir := t.TempDir()
	kc, sudo := filepath.Join(dir, "t.keychain-db"), filepath.Join(dir, "sudo")
	must(t, os.WriteFile(sudo, []byte("#!/bin/sh\nshift 3\nexec \"$@\"\n"), 0o755)) // sudo -H -u NAME
	sec := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("/usr/bin/security", args...).CombinedOutput(); err != nil {
			t.Fatalf("security %s: %v %s", args[0], err, out)
		}
	}
	sh := func(script string) (string, error) {
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.Env = append(os.Environ(), "PATH="+dir+":/usr/bin:/bin")
		out, err := cmd.Output()
		return string(out), err
	}
	p := DefaultPlan("_ocluso", 501, "/x")
	p.Keychain, p.PasswordFile = kc, filepath.Join(dir, "pw")
	must(t, os.WriteFile(p.PasswordFile, []byte("made-up\n"), 0o600))
	list := strings.SplitAfterN(render(daemonReadTmpl, p), "LIST=", 2)[0]
	list = strings.TrimSuffix(list, "LIST=") + "stored\n"

	sec("create-keychain", "-p", "made-up", kc)
	t.Cleanup(func() { exec.Command("/usr/bin/security", "delete-keychain", kc).Run() })
	if out, err := sh(list); err != nil || out != "" {
		t.Errorf("an empty keychain lists %q, %v", out, err)
	}
	for _, n := range []string{"MADE_UP", "made.up-2", "sp ace"} {
		sec("add-generic-password", "-s", "ocluso", "-a", n, "-l", "ocluso: "+n, "-w", "not-a-key", kc)
	}
	sec("lock-keychain", kc)
	out, err := sh(list)
	got := strings.Fields(out)
	if err != nil || len(got) != 3 || !strings.Contains(out, "MADE_UP\n") || !strings.Contains(out, "made.up-2\n") || !strings.Contains(out, "-\n") {
		t.Errorf("listed %q, %v", out, err)
	}
	// The second check: any item is found, and 44 once there is none.
	find := func() int {
		cmd := exec.Command("/usr/bin/security", "find-generic-password", kc)
		cmd.Run()
		return cmd.ProcessState.ExitCode()
	}
	if c := find(); c != 0 {
		t.Errorf("an item is there, and find exits %d", c)
	}
	for _, n := range []string{"MADE_UP", "made.up-2", "sp ace"} {
		sec("delete-generic-password", "-s", "ocluso", "-a", n, kc)
	}
	if c := find(); c != 44 {
		t.Errorf("nothing is left, and find exits %d", c)
	}
}

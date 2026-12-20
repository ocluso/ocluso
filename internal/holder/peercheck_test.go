package holder

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCheckPid(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("codesign is macOS's")
	}
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	if err := checkPid(cmd.Process.Pid, "anchor apple"); err != nil {
		t.Errorf("Apple's sleep against anchor apple: %v", err)
	}
	if err := checkPid(cmd.Process.Pid, HolderRequirement("ABCDE12345")); err == nil || !strings.Contains(err.Error(), "not ocluso's holder") {
		t.Errorf("Apple's sleep passed as the holder: %v", err)
	}
	if err := checkPid(1, "anchor apple"); err == nil {
		t.Error("pid 1")
	}
}

// An ad hoc ocluso (this test binary) has no team: CheckServer checks the
// user only, as the holder does the other way round.
func TestCheckServerUnsigned(t *testing.T) {
	if OwnTeam() != "" {
		t.Skip("signed test binary")
	}
	dir, _ := os.MkdirTemp("", "pc")
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			c.Read(make([]byte, 1))
		}
	}()
	c, err := net.Dial("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := CheckServer(c.(*net.UnixConn)); err != nil {
		t.Fatal(err)
	}
}

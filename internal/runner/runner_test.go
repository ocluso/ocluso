package runner

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/ocluso/ocluso/internal/redact"
)

const secret = "glpat-" + "Q7wE9rT2yU4iO6pA8sD0"

func opts(stdin *os.File, out, errw io.Writer) Options {
	return Options{Env: map[string]string{"GITLAB_TOKEN": secret}, Secrets: []redact.Secret{{Name: "GITLAB_TOKEN", Value: secret}},
		Mask: true, PTY: "never", Stdin: stdin, Stdout: out, Stderr: errw}
}

func TestPipeModeInjectsAndMasks(t *testing.T) {
	var out, errb bytes.Buffer
	devnull, _ := os.Open(os.DevNull)
	defer devnull.Close()
	code, err := Run([]string{"sh", "-c", `echo "out:$GITLAB_TOKEN"; echo "err:$GITLAB_TOKEN" >&2; env | grep GITLAB; exit 7`}, opts(devnull, &out, &errb))
	if err != nil || code != 7 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if strings.Contains(out.String()+errb.String(), secret) {
		t.Fatal("leak")
	}
	if !strings.Contains(out.String(), "out:[REDACTED:GITLAB_TOKEN]") || !strings.Contains(errb.String(), "err:[REDACTED:GITLAB_TOKEN]") {
		t.Fatalf("out=%q err=%q", out.String(), errb.String())
	}
}

func TestEnvNotLeakedToParent(t *testing.T) {
	devnull, _ := os.Open(os.DevNull)
	defer devnull.Close()
	Run([]string{"true"}, opts(devnull, io.Discard, io.Discard))
	if os.Getenv("GITLAB_TOKEN") == secret {
		t.Fatal("value leaked into the parent environment")
	}
}

// A prompt without a trailing newline must reach the user before they answer
// (pipe mode: how agents and CI run commands).
func TestPipeModeInteractivePrompt(t *testing.T) {
	stdinR, stdinW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	done := make(chan int)
	go func() {
		code, _ := Run([]string{"sh", "-c", `printf 'Do you want to perform these actions?\n  Enter a value: '; read ans; echo "answer=$ans token=$GITLAB_TOKEN"`},
			opts(stdinR, outW, io.Discard))
		outW.Close()
		done <- code
	}()
	br := bufio.NewReader(outR)
	waitFor(t, br, "Enter a value: ")
	stdinW.Write([]byte("yes\n"))
	stdinW.Close()
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "answer=yes token=[REDACTED:GITLAB_TOKEN]") {
		t.Fatalf("got %q", rest)
	}
	if c := <-done; c != 0 {
		t.Fatalf("exit %d", c)
	}
}

func waitFor(t *testing.T, r *bufio.Reader, want string) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		var b strings.Builder
		buf := make([]byte, 1)
		for !strings.Contains(b.String(), want) {
			if _, err := r.Read(buf); err != nil {
				break
			}
			b.Write(buf)
		}
		got <- b.String()
	}()
	select {
	case s := <-got:
		if !strings.Contains(s, want) {
			t.Fatalf("never saw %q, got %q", want, s)
		}
		return s
	case <-time.After(5 * time.Second):
		t.Fatalf("prompt %q did not appear in time (held back?)", want)
	}
	return ""
}

// PTY mode: run the real binary under a pseudo-terminal like a human would.
func TestPTYModeInteractivePrompt(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	bin := buildHelper(t)
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "HELPER_SECRET="+secret, "RUNNER_PTY_HELPER=1")
	ptmx, err := pty.Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	br := bufio.NewReader(ptmx)
	seen := waitFor(t, br, "Enter a value: ")
	if strings.Contains(seen, secret) || !strings.Contains(seen, "[REDACTED:GITLAB_TOKEN]") {
		t.Fatalf("pty output: %q", seen)
	}
	ptmx.Write([]byte("yes\r"))
	waitFor(t, br, "answer=yes tty=yes")
	cmd.Wait()
}

// buildHelper returns the test binary itself; TestMain turns it into a
// helper that calls Run in PTY-auto mode when RUNNER_PTY_HELPER is set.
func buildHelper(t *testing.T) string {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("RUNNER_PTY_HELPER", "1")
	return exe
}

func TestMain(m *testing.M) {
	if os.Getenv("RUNNER_PTY_HELPER") == "1" {
		s := os.Getenv("HELPER_SECRET")
		os.Unsetenv("HELPER_SECRET")
		os.Unsetenv("RUNNER_PTY_HELPER")
		code, _ := Run([]string{"sh", "-c", "echo debug=$GITLAB_TOKEN; printf 'Enter a value: '; read a; [ -t 0 ] && t=yes; echo answer=$a tty=$t"},
			Options{Env: map[string]string{"GITLAB_TOKEN": s}, Secrets: []redact.Secret{{Name: "GITLAB_TOKEN", Value: s}}, Mask: true, PTY: "auto"})
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func TestLookPathSkipsShimDir(t *testing.T) {
	shim := t.TempDir()
	real := t.TempDir()
	os.WriteFile(shim+"/tool", []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(real+"/tool", []byte("#!/bin/sh\n"), 0o755)
	t.Setenv("PATH", shim+":"+real)
	p, err := LookPath("tool", shim)
	if err != nil || p != real+"/tool" {
		t.Fatalf("got %s %v", p, err)
	}
}

func TestCaptureTimeoutAndMask(t *testing.T) {
	out, code, _ := Capture([]string{"sh", "-c", "echo $X; sleep 5"}, map[string]string{"X": secret}, []redact.Secret{{Name: "X", Value: secret}}, "", 300*time.Millisecond, 1000)
	if code != 124 || strings.Contains(out, secret) || !strings.Contains(out, "[REDACTED:X]") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

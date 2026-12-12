package e2e

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
)

func TestCompletion(t *testing.T) {
	s := newSandbox(t)
	s.tw(randomToken("", 30), nil, "add", "GITHUB_TOKEN", "--for", "mytool")
	s.tw(randomToken("", 30), nil, "add", "other.key-2")
	odd := filepath.Join(s.root, "it's $(touch x) odd")
	os.MkdirAll(odd, 0o755)
	os.WriteFile(filepath.Join(odd, ".ocluso.toml"), []byte("tokens = [\"GITHUB_TOKEN\"]\n"), 0o644)
	s.run(odd, "", s.env(), twBin, "trust", "--yes")
	for _, c := range []struct{ words, want, not string }{
		{"", "commit-check", "shim-exec"}, {"ro", "rotate", "list"}, {"l", "list", "logs"}, {"unse", "unset", "unsetup"}, {"unsetu", "unsetup", ""}, {"unset|GITHUB", "GITHUB_TOKEN", "other.key-2"}, {"rotate|", "other.key-2", "--auto"}, {"rotate|git", "GITHUB_TOKEN", "other.key-2"},
		{"rotate|GITHUB_TOKEN|", "--check", "other.key-2"}, {"rotate|--", "--check", "GITHUB_TOKEN"}, {"run|-t|", "GITHUB_TOKEN", ""}, {"run|-t|GITHUB_TOKEN,o", "GITHUB_TOKEN,other.key-2", ""},
		{"run|-e|GH_TOKEN=G", "GH_TOKEN=GITHUB_TOKEN", ""}, {"edit|--r", "--rotate-every", "--rotate"}, {"completion|", "fish", ""}, {"commit-check|", "--install", ""},
		{"run|--|", ":nested 4", "GITHUB_TOKEN"}, {"run|-t|GITHUB_TOKEN|--|gh|pr|l", ":nested 6", ""}, {"run|gh|", ":nested 3", ""}, {"run|g", ":nested 3", ""},
		{"add|X|--provider|gitl", "gitlab", "github"}, {"add|X|--provider=gitl", "--provider=gitlab", ""}, {"add|X|--provider|=|gitl", "gitlab", ""}, {"edit|X|--agents|=|cod", "codex", ""}, {"edit|X|--for|npm,my", "npm,mytool", ""},
		{"setup|--only|cl", "claude", ""}, {"log|--event|den", "denied", ""}, {"convert|", ":files", ""}, {"trust|", ":dirs", ""}, {"untrust|", odd, ""}, {"untrust|/nowhere", ":dirs", ""}, {"help|conv", "convert", ""},
		{"project|", "init", ""}, {"project|init|G", "GITHUB_TOKEN", ""}, {"nope|", ":files", ""}, {"shim-exec|", ":files", ""},
	} {
		out, errb, code := s.tw("", nil, append([]string{"_complete"}, strings.Split(c.words, "|")...)...)
		words := "\n"
		for _, l := range strings.Split(out, "\n") {
			w, _, _ := strings.Cut(l, "\t")
			words += w + "\n"
		}
		must(t, code == 0 && errb == "" && strings.Contains(words, "\n"+c.want+"\n"), "%q: want %s: %s", c.words, c.want, out)
		must(t, c.not == "" || !strings.Contains(words, "\n"+c.not+"\n"), "%q offers %s", c.words, c.not)
	}
	_, e, code := s.tw("", nil, "completion", "tcsh")
	must(t, code == 64 && strings.Contains(e, "zsh, bash or fish"), "tcsh: %s", e)
	os.WriteFile(filepath.Join(s.home, ".bashrc"), nil, 0o644)
	out, code := s.shell(s.home, `eval "$(ocluso completion bash)"; t() { COMP_WORDS=("$@"); COMP_CWORD=$(($#-1)); _ocluso; printf '[%s]' "${COMPREPLY[@]}"; echo; }
t ocluso rotate oth; t ocluso comm; t ocluso rotate ""; t ocluso convert x; t ocluso untrust ""; ls x 2>/dev/null`)
	must(t, code != 0 && strings.HasPrefix(out, "[other.key-2]\n[commit-check]\n[GITHUB_TOKEN][other.key-2]\n[]\n[") && strings.Contains(out, `it\'s\ \$\(touch\ x\)\ odd`), "bash: %s", out)
}

// Tab works in a new terminal after setup, with and without compinit, and is
// gone after teardown. No process is started for it when the shell opens.
func TestTabAfterSetup(t *testing.T) {
	s := newSandbox(t)
	s.tw(randomToken("", 30), nil, "add", "ONLY_ONE")
	press := func(shell, keys string, args ...string) string {
		t.Helper()
		cmd := exec.Command(shell, args...)
		cmd.Dir, cmd.Env = s.home, s.env("TERM=xterm", "SHELL="+shell, "PS1=READY ", "BASH_SILENCE_DEPRECATION_WARNING=1")
		f, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 40, Cols: 120})
		must(t, err == nil, "pty: %v", err)
		defer f.Close()
		done := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
		defer done.Stop()
		ready := make(chan bool)
		go func() {
			<-ready
			for _, k := range strings.SplitAfter(keys, "\t") {
				time.Sleep(700 * time.Millisecond)
				io.WriteString(f, k)
			}
			time.Sleep(700 * time.Millisecond)
			io.WriteString(f, "\n")
			time.Sleep(500 * time.Millisecond)
			io.WriteString(f, "exit\n")
		}()
		var out strings.Builder
		for buf, waiting := make([]byte, 4096), true; ; {
			n, err := f.Read(buf)
			out.Write(buf[:n])
			if waiting && (err != nil || strings.Contains(out.String(), "READY ")) {
				close(ready)
				waiting = false
			}
			if err != nil {
				break
			}
		}
		cmd.Wait()
		return s.record(out.String())
	}
	for _, sh := range []struct{ name, rc, extra string }{{"bash", ".bashrc", ""}, {"zsh", ".zshrc", ""}, {"zsh", ".zshrc", "autoload -Uz compinit; compinit -u -D\n"}} {
		bin, err := exec.LookPath(sh.name)
		if err != nil {
			continue
		}
		rc := filepath.Join(s.home, sh.rc)
		// PS1 from the environment is replaced by zsh's own default.
		os.WriteFile(rc, []byte(sh.extra+"PS1='READY '\n"), 0o644)
		_, e, code := s.tw("", []string{"SHELL=" + bin}, "setup", "--yes", "--only", "shell")
		must(t, code == 0, "setup: %s", e)
		// "list --q<Tab>" becomes "list --quiet", which prints bare names.
		out := press(bin, "ocluso list --q\t", "-i")
		must(t, strings.Contains(out, "\nONLY_ONE\r\n") || strings.Contains(out, "\rONLY_ONE\r\n"), "%s %q: Tab: %q", sh.name, sh.extra, out)
		out = press(bin, "ocluso list ONL\t", "-i")
		must(t, strings.Contains(out, "ONLY_ONE") && strings.Contains(out, "USED BY"), "%s %q: a name: %q", sh.name, sh.extra, out)
		// Nothing runs at shell start: a stand-in would leave a trace.
		real := filepath.Join(s.home, ".local", "bin", "ocluso")
		os.Rename(real, real+".off")
		os.WriteFile(real, []byte("#!/bin/sh\ntouch '"+s.root+"/ran'\n"), 0o755)
		press(bin, "true", "-i")
		_, err = os.Stat(filepath.Join(s.root, "ran"))
		os.Rename(real+".off", real)
		must(t, err != nil, "%s: ocluso was started by opening a shell", sh.name)
		s.tw("", []string{"SHELL=" + bin}, "teardown", "--yes")
		b, _ := os.ReadFile(rc)
		must(t, string(b) == sh.extra+"PS1='READY '\n", "%s: teardown: %s", sh.name, b)
	}
}

func TestListForPeople(t *testing.T) {
	s := newSandbox(t)
	s.tw(randomToken("", 36), nil, "add", "GOOD", "--for", "gh,tofu")
	s.tw(randomToken("", 36), nil, "add", "GONE", "--expires", "2020-01-01", "--no-agents")
	out, _, code := s.tw("", nil, "list")
	must(t, code == 0 && strings.Contains(out, "NAME  WORKS") && strings.Contains(out, "gh, tofu") && strings.Contains(out, "NO, expired") && strings.Contains(out, "ocluso rotate GONE --expires 90d") && !strings.Contains(out, "\x1b"), "piped: %s", out)
	out, _, _ = s.tw("", nil, "list", "-q")
	must(t, out == "GONE\nGOOD\n", "quiet: %s", out)
	out, _, _ = s.tw("", nil, "ls", "GOOD", "--all")
	must(t, strings.Contains(out, "PROVIDER") && !strings.Contains(out, "GONE"), "one, all: %s", out)
	out, _ = s.ttyEnv([]string{"COLUMNS=100"}, "", "list")
	must(t, strings.Contains(out, "\x1b[31mNO, expired"), "colour: %q", out)
	for _, env := range []string{"NO_COLOR=1", "CLAUDECODE=1"} {
		out, _ = s.ttyEnv([]string{"COLUMNS=100", env}, "", "list")
		must(t, !strings.Contains(out, "\x1b"), "%s: %q", env, out)
	}
	for _, args := range [][]string{{"--no-color", "list"}, {"list", "--no-color"}} {
		out, code = s.tty("", args...)
		must(t, code == 0 && !strings.Contains(out, "\x1b") && strings.Contains(out, "GOOD"), "%v: %q", args, out)
	}
	out, _ = s.ttyEnv([]string{"COLUMNS=30", "NO_COLOR=1"}, "", "list", "GOOD")
	must(t, strings.Contains(out, "GOOD\r\n  Works: can't check\r\n  Runs out: unknown\r\n  Used by: gh, tofu\r\n"), "narrow: %q", out)
}

// A key replaced in its own manager is noticed by the next command that uses it.
func TestNoticesReplacementInManager(t *testing.T) {
	s := newSandbox(t)
	set, _ := standIns(t, s)
	one, two := randomToken("a1", 30), randomToken("b2", 30)
	set("secret_xk", one)
	_, errb, code := s.tw("", nil, "add", "APP_KEY", "--from", "vault://secret/x#k")
	must(t, code == 0, "add: %s", errb)
	use := func() {
		t.Helper()
		_, e, code := s.tw("", nil, "run", "-t", "APP_KEY", "--", "true")
		must(t, code == 0, "run: %s", e)
	}
	use()
	must(t, s.list().Tokens[0].RotatedAt == nil, "nothing changed yet")
	set("secret_xk", two)
	// Another process is saving: the command does not wait, and notices next time.
	tokens := filepath.Join(s.home, ".config", "ocluso", "tokens.json")
	unlock := lockFile(t, tokens+".lock")
	start := time.Now()
	use()
	must(t, time.Since(start) < 5*time.Second && s.list().Tokens[0].RotatedAt == nil, "waited, or wrote without the lock")
	unlock()
	use()
	must(t, s.list().Tokens[0].RotatedAt != nil, "not noticed")
	out, _, _ := s.tw("", nil, "list")
	must(t, strings.Contains(out, "APP_KEY was replaced in HashiCorp Vault"), "list: %s", out)
	out, _, _ = s.tw("", nil, "log", "--event", "rotate")
	must(t, strings.Count(out, "APP_KEY") == 1, "log: %s", out)
	b, _ := os.ReadFile(tokens)
	use()
	after, _ := os.ReadFile(tokens)
	must(t, string(b) == string(after), "written again for nothing")
	// The old value is known as old.
	_, errb, code = s.tw(one, nil, "add", "AGAIN")
	must(t, code != 0 && strings.Contains(errb, "old value of APP_KEY"), "old value: %s", errb)
	// `rotate --check` still reports the change itself.
	set("secret_xk", randomToken("c3", 30))
	out, errb, code = s.tw("", nil, "rotate", "APP_KEY", "--check")
	must(t, code == 0 && !strings.Contains(out+errb, "not changed"), "rotate --check: %s%s", out, errb)
	s.assertNoLeak(one)
	s.assertNoLeak(two)
}

func lockFile(t *testing.T, path string) (unlock func()) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	must(t, err == nil && syscall.Flock(int(f.Fd()), syscall.LOCK_EX) == nil, "lock: %v", err)
	return func() { f.Close() }
}

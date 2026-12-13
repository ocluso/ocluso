package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
)

func TestCleanup(t *testing.T) {
	s := newSandbox(t)
	v1, v2, hist := randomToken("sk-ant-", 40), randomToken("ts_", 32), filepath.Join(s.home, ".zsh_history")
	rc := filepath.Join(s.home, ".bashrc")
	os.WriteFile(rc, []byte("alias ll='ls -l'\nexport TW_E2E_ANT_KEY="+v1+"\nexport TW_E2E_OTHER_API_KEY="+v2+"\nexport EDITOR=vim\n"), 0o644)
	os.WriteFile(hist, []byte(": 1:0;ls\n: 2:0;export TW_E2E_ANT_KEY="+v1+"\n"), 0o600)
	s.tw(v1, nil, "add", "TW_E2E_ANT_KEY")
	s.tw("a-different-value", nil, "add", "TW_E2E_OTHER_API_KEY")
	_, errb, code := s.tw("", nil, "setup", "--yes", "--only", "shell") // keeps a copy of .bashrc
	must(t, code == 0, "setup: %s", errb)
	before, _ := os.ReadFile(rc)

	// Agents are refused, dry-run changes nothing, no terminal needs --yes.
	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "cleanup", "--yes")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent: %s", errb)
	out, errb, code := s.tw("", nil, "cleanup", "--dry-run")
	must(t, code == 0 && strings.Contains(out, "remove  ~/.bashrc:2  TW_E2E_ANT_KEY=••••") && strings.Contains(out, "different value") &&
		strings.Contains(out, "delete  1 entry from ~/.zsh_history") && strings.Contains(out, "will stop getting it"), "dry run: %s %s", out, errb)
	_, errb, code = s.tw("", nil, "cleanup")
	must(t, code != 0 && strings.Contains(errb, "--yes"), "no tty: %s", errb)
	now, _ := os.ReadFile(rc)
	must(t, bytes.Equal(before, now), "nothing may change before approval")

	// One named line: a mismatch is refused, a match is removed, history is left alone.
	_, errb, code = s.tw("", nil, "cleanup", rc+":3", "--yes")
	must(t, code != 0 && strings.Contains(errb, "different value"), "mismatch: %s", errb)
	out, errb, code = s.tw("", nil, "cleanup", rc+":2", "--yes", "--json")
	var res struct {
		Applied bool             `json:"applied"`
		RC      []map[string]any `json:"rc"`
	}
	must(t, code == 0 && json.Unmarshal([]byte(out), &res) == nil && res.Applied && len(res.RC) == 1, "one line: %s %s", out, errb)
	now, _ = os.ReadFile(rc)
	must(t, string(now) == strings.Replace(string(before), "export TW_E2E_ANT_KEY="+v1+"\n", ": # TW_E2E_ANT_KEY is now in ocluso\n", 1), "only that line may go:\n%d vs %d bytes", len(before), len(now))
	h, _ := os.ReadFile(hist)
	must(t, strings.Contains(string(h), v1), "a named line must not touch history")

	out, errb, code = s.tw("", nil, "cleanup", "--yes")
	must(t, code == 0 && strings.Contains(out, "Deleted 1 entry"), "history: %s %s", out, errb)
	s.assertNoLeak(v1) // also proves setup's own backup no longer holds it
	out, _, _ = s.tw("", nil, "log", "--event", "cleanup")
	must(t, strings.Contains(out, "TW_E2E_ANT_KEY"), "audit: %s", out)

	// Even if the old file comes back (an editor undo), teardown never restores the blanked copy.
	os.WriteFile(rc, before, 0o644)
	s.tw("", nil, "teardown", "--yes", "--only", "shell")
	b, _ := os.ReadFile(rc)
	must(t, !strings.Contains(string(b), "value removed by ocluso") && strings.Contains(string(b), v1) && !strings.Contains(string(b), ">>> ocluso"), "teardown restored a blanked copy")
	os.WriteFile(rc, now, 0o644)

	// Teardown works on the cleaned file.
	_, errb, code = s.tw("", nil, "teardown", "--yes")
	now, _ = os.ReadFile(rc)
	must(t, code == 0 && string(now) == "alias ll='ls -l'\n: # TW_E2E_ANT_KEY is now in ocluso\nexport TW_E2E_OTHER_API_KEY="+v2+"\nexport EDITOR=vim\n", "teardown: %s", errb)
}

// A terminal that is already open drops the variable at its next prompt, keeps
// $? intact, and leaves a value set by hand afterwards alone.
func TestCleanupUnsetsInOpenTerminals(t *testing.T) {
	for _, sh := range []struct{ bin, rc string }{{"zsh", ".zshrc"}, {"bash", ".bashrc"}} {
		t.Run(sh.bin, func(t *testing.T) {
			bin, err := exec.LookPath(sh.bin)
			if err != nil {
				t.Skip(sh.bin + " not installed")
			}
			s := newSandbox(t)
			v := randomToken("ts_", 32)
			env := s.env("SHELL="+bin, "TERM=dumb", "PS1=$ ")
			os.WriteFile(filepath.Join(s.home, sh.rc), []byte("export TW_E2E_OPEN_API_KEY="+v+"\nset -u\nexport PROMPT_COMMAND='true;'\n"), 0o644)
			s.run(s.home, v, env, twBin, "add", "TW_E2E_OPEN_API_KEY")
			_, errb, code := s.run(s.home, "", env, twBin, "setup", "--yes", "--only", "shell")
			must(t, code == 0, "setup: %s", errb)

			cmd := exec.Command(bin, "-i")
			cmd.Dir, cmd.Env = s.home, env
			tty, err := pty.Start(cmd)
			must(t, err == nil, "pty: %v", err)
			defer func() { tty.Close(); cmd.Process.Kill(); cmd.Wait() }()
			lines := make(chan string, 64)
			go func() {
				var buf strings.Builder
				b := make([]byte, 4096)
				for {
					n, err := tty.Read(b)
					buf.Write(b[:n])
					lines <- buf.String()
					if err != nil {
						close(lines)
						return
					}
				}
			}()
			seen := ""
			ask := func(in, want string) {
				t.Helper()
				io.WriteString(tty, in+"\n")
				deadline := time.After(10 * time.Second)
				for !strings.Contains(seen, want) {
					select {
					case l, ok := <-lines:
						if !ok {
							t.Fatalf("%s exited waiting for %q: %q", sh.bin, want, strings.ReplaceAll(seen, v, "<value>"))
						}
						seen = l
					case <-deadline:
						t.Fatalf("no %q from %s: %q", want, sh.bin, strings.ReplaceAll(seen, v, "<value>"))
					}
				}
			}
			ask(`echo "one:${TW_E2E_OPEN_API_KEY:+set}:"`, "one:set:")
			_, errb, code = s.run(s.home, "", env, twBin, "cleanup", "--yes")
			must(t, code == 0, "cleanup: %s", errb)
			ask(`(exit 7)`, "unset TW_E2E_OPEN_API_KEY in this terminal")
			ask(`echo "rc=$? two:${TW_E2E_OPEN_API_KEY:+set}:"`, "rc=7 two::")
			ask(`. ~/`+sh.rc+`; echo "again:$?"`, "again:0") // loading the file again must not stack hooks
			ask(`bash --norc -i -c 'echo "child:${TW_E2E_OPEN_API_KEY:-none}"'`, "child:none")
			ask(`export TW_E2E_OPEN_API_KEY=mine`, "mine")
			ask(`echo "three:${TW_E2E_OPEN_API_KEY}:"`, "three:mine:")
		})
	}
}

// An open terminal forgets deleted history entries at its next prompt, so
// Ctrl-R can't bring them back, and keeps everything else it had.
func TestCleanupReloadsHistoryInOpenTerminals(t *testing.T) {
	for _, sh := range []struct{ bin, rc, list string }{{"zsh", ".zshrc", "fc -l 1"}, {"bash", ".bashrc", "history"}} {
		for _, kind := range []string{"plain", "window", "unsaved"} {
			t.Run(sh.bin+"/"+kind, func(t *testing.T) {
				bin, err := exec.LookPath(sh.bin)
				if err != nil {
					t.Skip(sh.bin + " not installed")
				}
				s := newSandbox(t)
				v := randomToken("ts_", 32)
				env := s.env("SHELL="+bin, "TERM=dumb", "PS1=$ ")
				hist := filepath.Join(s.home, "."+sh.bin+"_history")
				os.WriteFile(hist, []byte("echo old-one\nexport TW_HIST_KEY="+v+"\necho old-two\n"), 0o600)
				rc := "set -u\nHISTFILE=" + hist + "\nHISTSIZE=500\nSAVEHIST=500\n"
				fresh := hist
				switch kind {
				case "window": // what macOS Terminal does for each window
					fresh = filepath.Join(s.home, "."+sh.bin+"_sessions", "W.historynew")
					os.Mkdir(filepath.Dir(fresh), 0o700)
					os.WriteFile(fresh, nil, 0o600)
					read := "history -r"
					if sh.bin == "zsh" {
						read = "fc -R"
					}
					rc += "SHELL_SESSION_HISTFILE=" + s.home + "/none\nSHELL_SESSION_HISTFILE_SHARED=$HISTFILE\nSHELL_SESSION_HISTFILE_NEW=" + fresh +
						"\n" + read + " $HISTFILE\nHISTFILE=$SHELL_SESSION_HISTFILE_NEW\n"
				case "unsaved":
					rc += "unset HISTFILE\n"
				}
				os.WriteFile(filepath.Join(s.home, sh.rc), []byte(rc), 0o644)
				s.run(s.home, v, env, twBin, "add", "TW_HIST_KEY")
				_, errb, code := s.run(s.home, "", env, twBin, "setup", "--yes", "--only", "shell")
				must(t, code == 0, "setup: %s", errb)

				term := openTerminal(t, s, bin, env, v)
				ask := term.ask
				count := func(tag, pattern, want string) {
					t.Helper()
					ask(`echo "`+tag+`:$(`+sh.list+` | grep -c "`+pattern+`"):"`, tag+":"+want+":")
				}
				clean := func() {
					t.Helper()
					_, errb, code := s.run(s.home, "", env, twBin, "cleanup", "--yes")
					must(t, code == 0, "cleanup: %s", errb)
				}
				if kind == "unsaved" { // it can't load what was never saved: say so
					clean()
					ask("true", "close this terminal")
					return
				}
				count("a", "TW_HIST[_]KEY", "1")
				ask("echo typed-here", "typed-here")
				clean()
				ask(`sh -c "exit 7"`, "reloaded the history") // not (exit 7): that saves the history too
				ask(`echo "rc=$?"`, "rc=7")
				count("b", "TW_HIST[_]KEY", "0")
				count("c", "echo [o]ld-", "2")
				count("d", "echo [t]yped-here", "1")

				// Typed in this terminal, as the last command before cleanup.
				f, _ := os.OpenFile(hist, os.O_APPEND|os.O_WRONLY, 0o600)
				f.WriteString("export TW_HIST_KEY=" + v + "\n")
				f.Close()
				ask("export TW_HIST_KEY="+v+"; echo done-$((1+1))", "done-2")
				clean()
				ask("", "reloaded the history")
				clean() // the first reload saved it, as closing the terminal would have
				ask("", "reloaded the history")
				count("e", "TW_HIST[_]KEY", "0")
				count("f", "echo [o]ld-", "2")

				term.exit()
				for _, p := range []string{hist, fresh} {
					b, _ := os.ReadFile(p)
					must(t, !bytes.Contains(b, []byte(v)), "closing the terminal wrote the value back to %s", filepath.Base(p))
				}
				b, _ := os.ReadFile(hist)
				must(t, bytes.Count(b, []byte("echo old-one")) == 1, "old entries must stay, once")
				b, _ = os.ReadFile(fresh)
				must(t, bytes.Count(b, []byte("echo typed-here")) == 1, "commands typed here must be saved, once")
			})
		}
	}
}

// terminal is an interactive shell that stays open during a test.
type terminal struct {
	t      *testing.T
	tty    *os.File
	got    chan string
	secret string // left out of failure messages
}

func openTerminal(t *testing.T, s *sandbox, bin string, env []string, secret string) *terminal {
	t.Helper()
	cmd := exec.Command(bin, "-i")
	cmd.Dir, cmd.Env = s.home, env
	tty, err := pty.Start(cmd)
	must(t, err == nil, "pty: %v", err)
	t.Cleanup(func() { tty.Close(); cmd.Process.Kill(); cmd.Wait() })
	x := &terminal{t, tty, make(chan string, 64), secret}
	go func() {
		defer close(x.got)
		b := make([]byte, 4096)
		for {
			n, err := tty.Read(b)
			x.got <- string(b[:n])
			if err != nil {
				return
			}
		}
	}()
	return x
}

// ask types a line, waits for want in what comes after it, and returns that.
func (x *terminal) ask(in, want string) string {
	x.t.Helper()
	io.WriteString(x.tty, in+"\n")
	seen, deadline := "", time.After(10*time.Second)
	for !strings.Contains(seen, want) {
		select {
		case l, ok := <-x.got:
			if !ok {
				x.t.Fatalf("exited waiting for %q: %q", want, strings.ReplaceAll(seen, x.secret, "<value>"))
			}
			seen += l
		case <-deadline:
			x.t.Fatalf("no %q: %q", want, strings.ReplaceAll(seen, x.secret, "<value>"))
		}
	}
	return seen
}

func (x *terminal) exit() {
	io.WriteString(x.tty, "exit\n")
	for range x.got {
	}
}

// A key exported by hand goes from every open terminal, and nothing else does.
func TestUnset(t *testing.T) {
	for _, sh := range []struct{ bin, rc string }{{"zsh", ".zshrc"}, {"bash", ".bashrc"}} {
		t.Run(sh.bin, func(t *testing.T) {
			bin, err := exec.LookPath(sh.bin)
			if err != nil {
				t.Skip(sh.bin + " not installed")
			}
			s := newSandbox(t)
			v := randomToken("ts_", 32)
			env := s.env("SHELL="+bin, "TERM=dumb", "PS1=$ ")
			rc := filepath.Join(s.home, sh.rc)
			os.WriteFile(rc, []byte("set -u\n"), 0o644)
			unset := func(names ...string) (string, string, int) {
				return s.run(s.home, "", env, twBin, append([]string{"unset"}, names...)...)
			}
			s.run(s.home, v, env, twBin, "add", "TW_HAND_KEY", "--env", "TW_HAND_KEY,TW_HAND_API_KEY")
			_, errb, code := unset("TW_HAND_KEY")
			must(t, code != 0 && strings.Contains(errb, "ocluso setup --only shell"), "before setup: %d %s", code, errb)
			_, errb, code = s.run(s.home, "", env, twBin, "setup", "--yes", "--only", "shell")
			must(t, code == 0, "setup: %s", errb)

			one, two, without := openTerminal(t, s, bin, env, v), openTerminal(t, s, bin, env, v), openTerminal(t, s, bin, env, v)
			for _, x := range []*terminal{one, two} {
				x.ask("export TW_HAND_KEY="+v+" TW_HAND_API_KEY="+v+" TW_MINE=stays; echo set-$((1+1))", "set-2")
			}
			without.ask("echo open-$((1+1))", "open-2")

			// Nothing but a stored key's variables, and not for agents.
			for _, n := range []string{"PATH", "TW_MINE"} {
				_, errb, code = unset(n)
				must(t, code != 0 && strings.Contains(errb, "unknown token"), "%s: %d %s", n, code, errb)
			}
			_, errb, code = s.run(s.home, "", append(env, "CLAUDECODE=1"), twBin, "unset", "TW_HAND_KEY")
			must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent: %d %s", code, errb)
			one.ask(`echo "a:${TW_HAND_KEY:+set}:"`, "a:set:")

			out, errb, code := unset("TW_HAND_KEY")
			must(t, code == 0 && strings.Contains(out, "$TW_HAND_API_KEY, $TW_HAND_KEY") && !strings.Contains(out, "get it again"), "unset: %s %s", out, errb)
			for _, x := range []*terminal{one, two} {
				x.ask("", "unset TW_HAND_KEY in this terminal")
				x.ask(`echo "b:${TW_HAND_KEY:+set}:${TW_HAND_API_KEY:+set}:${TW_MINE}:"`, "b:::stays:")
			}
			got := without.ask("", "") + without.ask("echo quiet-$((1+1))", "quiet-2")
			must(t, !strings.Contains(got, "ocluso:"), "a terminal without it must say nothing: %q", got)

			// Again, by variable: only that one. A shell file that sets it is named.
			one.ask("export TW_HAND_KEY="+v+" TW_HAND_API_KEY="+v+"; echo again-$((1+1))", "again-2")
			b, _ := os.ReadFile(rc)
			os.WriteFile(rc, append(b, []byte("export TW_HAND_API_KEY="+v+"\n")...), 0o644)
			out, errb, code = unset("$TW_HAND_API_KEY")
			must(t, code == 0 && strings.Contains(out, "New terminals get it again from ~/"+sh.rc), "by variable: %s %s", out, errb)
			one.ask("", "unset TW_HAND_API_KEY in this terminal")
			one.ask(`echo "c:${TW_HAND_KEY:+set}:${TW_HAND_API_KEY:+set}:"`, "c:set::")
			out, _, _ = s.run(s.home, "", env, twBin, "log", "--event", "cleanup")
			must(t, strings.Contains(out, "TW_HAND_KEY"), "log: %s", out)
		})
	}
}

// After deleting history entries, cleanup offers to unset what they set.
func TestCleanupOffersToUnset(t *testing.T) {
	for _, sh := range []struct{ bin, rc string }{{"zsh", ".zshrc"}, {"bash", ".bashrc"}} {
		t.Run(sh.bin, func(t *testing.T) {
			bin, err := exec.LookPath(sh.bin)
			if err != nil {
				t.Skip(sh.bin + " not installed")
			}
			s := newSandbox(t)
			v, other := randomToken("ts_", 32), randomToken("ts_", 32)
			env := s.env("SHELL="+bin, "TERM=dumb", "PS1=$ ")
			hist := filepath.Join(s.home, "."+sh.bin+"_history")
			// The second key is set by a shell file with a command: it stays.
			os.WriteFile(filepath.Join(s.home, sh.rc), []byte("set -u\nHISTFILE="+hist+"\nHISTSIZE=500\nSAVEHIST=500\nexport TW_FILE_API_KEY=$(echo "+other+")\n"), 0o644)
			s.run(s.home, v, env, twBin, "add", "TW_HAND_KEY")
			s.run(s.home, other, env, twBin, "add", "TW_FILE_API_KEY")
			old := "echo one\nexport TW_ELSE=" + v + "\nexport TW_FILE_API_KEY=" + other + "\n" // not the name it is stored under
			os.WriteFile(hist, []byte(old), 0o600)

			// Terminals can't be reached before setup, so there is nothing to offer.
			out, code := s.ttyEnv(nil, "n\n", "cleanup")
			must(t, code == 0 && strings.Contains(out, "Delete those history entries?") && !strings.Contains(out, "Also unset"), "before setup: %s", out)
			_, errb, code := s.run(s.home, "", env, twBin, "setup", "--yes", "--only", "shell")
			must(t, code == 0, "setup: %s", errb)

			x := openTerminal(t, s, bin, env, v)
			x.ask("export TW_ELSE=$(echo "+v+"); echo set-$((1+1))", "set-2")
			state := func(want string) {
				t.Helper()
				x.ask(`echo "is:${TW_ELSE:+set}:${TW_FILE_API_KEY:+set}:"`, "is:"+want+":set:")
			}

			// No to the history: no second question, nothing changes.
			out, _ = s.ttyEnv(nil, "n\n", "cleanup")
			must(t, !strings.Contains(out, "Also unset"), "after a no: %s", out)
			state("set")
			b, _ := os.ReadFile(hist)
			must(t, strings.HasPrefix(string(b), old), "history changed after a no")

			// Yes, then no: only the history goes.
			out, _ = s.ttyEnv(nil, "y\nn\n", "cleanup")
			must(t, strings.Contains(out, "Also unset $TW_ELSE in your open terminals?") && strings.Contains(out, "Deleted 2 entries"), "yes, no: %s", out)
			x.ask("", "reloaded the history")
			state("set")

			// Yes to both.
			os.WriteFile(hist, []byte(old), 0o600)
			out, _ = s.ttyEnv(nil, "y\ny\n", "cleanup")
			must(t, strings.Contains(out, "Also unset $TW_ELSE in your open terminals?"), "yes, yes: %s", out)
			x.ask("", "unset TW_ELSE in this terminal")
			state("")

			out, errb, code = s.run(s.home, "", env, twBin, "cleanup", "--dry-run")
			must(t, code == 0 && !strings.Contains(out, "History:"), "clean: %s %s", out, errb)
		})
	}
}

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

// Rules for one agent, and for commands with nobody at the Mac.

var codex1 = []string{"CODEX_THREAD_ID=33333333-cccc-4ccc-8ccc-333333333333"}

func TestRulesOneAgent(t *testing.T) {
	x := newRulesBox(t)
	x.rules("watch = false\n[key.API_KEY.agents.codex]\nwrite = \"deny\"\nadmin = \"deny\"\n[[rule]]\nwho = \"claude\"\nkeys = [\"API_KEY\"]\nclass = \"admin\"\ndecision = \"deny\"\n")
	write, admin := []string{"gh", "pr", "create"}, []string{"gh", "secret", "set", "X"}
	out, got := x.with(x.proj, codex1, write...)
	must(t, !got && strings.Contains(out, "closed for write actions to Codex"), "codex: %s", out)
	out, got = x.with(x.proj, claude1, write...)
	must(t, got, "Codex's table held for Claude Code: %s", out)
	_, got = x.with(x.proj, nil, write...)
	must(t, got, "Codex's table held for a person")
	out, got = x.with(x.proj, claude1, admin...)
	must(t, !got && strings.Contains(out, "to Claude Code"), "claude: %s", out)
	_, got = x.with(x.proj, nil, admin...)
	must(t, got, "Claude's rule held for a person")
	out, _ = x.do("", "rules", "test", "--agent", "codex", "--", "gh", "pr", "create")
	must(t, strings.Contains(out, "API_KEY: deny"), "test: %s", out)
	l := x.list()
	must(t, l.Rules[0].Who == "codex" && l.Rules[0].Table == "key.API_KEY.agents.codex" && l.Rules[1].Who == "claude-code", "%+v", l)

	// Proposed for one agent: narrower than for all, so added at once.
	x.rules("watch = false\n")
	out, code := x.propose(claude1, "keys = [\"API_KEY\"]\nwho = \"codex\"\nclass = \"read\"\ndecision = \"deny\"\n")
	must(t, code == 0 && strings.Contains(out, "Added: Codex may not use API_KEY for read actions") && x.proposals()[0].State == "applied", "propose: %s", out)
	out, code = x.propose(claude1, "keys = [\"API_KEY\"]\nwho = \"nobody\"\nclass = \"read\"\ndecision = \"deny\"\n")
	must(t, code == 0 && strings.Contains(out, "own background jobs") && x.proposals()[0].State == "waiting", "propose nobody: %s", out)

	// Off for one agent's read-secret alerts isn't off for another's.
	hook := func() {
		in := `{"session_id":"11111111-aaaa-4aaa-8aaa-111111111111","tool_name":"Bash","tool_input":{"command":"security find-generic-password -s x -w"},"cwd":"` + x.proj + `"}`
		x.run(x.proj, in, x.sandbox.env(append(append([]string{}, x.env...), claude1...)...), twBin, "hook", "claude-pre-tool-use")
	}
	quiet := "watch = false\n[[rule]]\nwho = \"WHO\"\naction = \"read-secret\"\ndecision = \"allow\"\n"
	x.rules(strings.Replace(quiet, "WHO", "claude-code", 1))
	hook()
	al, _ := x.do("", "alerts", "--json")
	must(t, !strings.Contains(al, "guard: keychain-cli"), "Off for this agent still alerted: %s", al)
	x.rules(strings.Replace(quiet, "WHO", "codex", 1))
	hook()
	al, _ = x.do("", "alerts", "--json")
	must(t, strings.Contains(al, "guard: keychain-cli"), "Off for Codex silenced Claude Code: %s", al)
}

func TestRulesNobody(t *testing.T) {
	x := newRulesBox(t)
	x.rules("watch = false\n[[rule]]\nwho = \"nobody\"\nkeys = [\"API_KEY\"]\nclass = \"write\"\ndecision = \"deny\"\n[key.API_KEY.nobody]\nread = \"deny\"\n")
	env := x.sandbox.env(x.env...)
	run := twBin + " run -t API_KEY -- gh pr "

	// Cut loose from everything, as launchd and cron start things: its own
	// session, no terminal, and the shell that started it gone.
	loose := func(what string) string {
		t.Helper()
		out := filepath.Join(x.root, "loose")
		os.Remove(out)
		cmd := exec.Command("/bin/sh", "-c", "(sleep 0.5; "+run+what+" >"+out+".part 2>&1; mv "+out+".part "+out+") >/dev/null 2>&1 &")
		cmd.Env, cmd.Dir, cmd.SysProcAttr = env, x.proj, &syscall.SysProcAttr{Setsid: true}
		must(t, cmd.Run() == nil, "start")
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if b, err := os.ReadFile(out); err == nil {
				return string(b)
			}
		}
		t.Fatal("it never ended")
		return ""
	}
	out := loose("create")
	must(t, !strings.Contains(out, "GOT") && strings.Contains(out, "with nobody at the Mac"), "rule, background: %s", out)
	out = loose("list")
	must(t, !strings.Contains(out, "GOT") && strings.Contains(out, "key.API_KEY.nobody.read"), "table, background: %s", out)

	// The same command in a terminal.
	cmd := exec.Command("/bin/sh", "-c", run+"create | cat")
	cmd.Env, cmd.Dir = env, x.proj
	f, err := pty.Start(cmd)
	must(t, err == nil, "pty: %v", err)
	defer f.Close()
	b, _ := io.ReadAll(f)
	cmd.Wait()
	must(t, strings.Contains(string(b), "GOT"), "terminal: %s", b)

	o, _ := x.do("", "rules", "test", "--nobody", "--", "gh", "pr", "create")
	must(t, strings.Contains(o, "by a background job, nobody at the Mac") && strings.Contains(o, "API_KEY: deny"), "test --nobody: %s", o)
	o, _ = x.do("", "rules", "test", "--", "gh", "pr", "create")
	must(t, !strings.Contains(o, "API_KEY: deny"), "test: %s", o)
}

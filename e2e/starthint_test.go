package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A program started without ocluso in a converted project: the terminal says
// what to type, before the program runs. Real zsh and bash, with the shell file
// `ocluso setup` writes.

// keyProbe says whether it got the key, without printing it. Like most apps,
// it reads the .env beside it for what the environment doesn't set.
const keyProbe = `#!/bin/sh
[ -n "${API_KEY:-}" ] || [ ! -f .env ] || . ./.env
case "${API_KEY:-}" in
  "") k=nothing ;;
  ocluso://*) k=the-reference ;;
  *) k=$( (printf %s "$API_KEY" | sha256sum 2>/dev/null || printf %s "$API_KEY" | shasum -a 256) | cut -c1-8) ;;
esac
echo "$(basename "$0") $* got $k"
`

type hintBox struct {
	*sandbox
	shop  string // converted, approved
	plain string // a .env without references
	fresh string // references nobody approved here
	key   string
}

func newHintBox(t *testing.T) *hintBox {
	t.Helper()
	s := newSandbox(t)
	b := &hintBox{sandbox: s, shop: filepath.Join(s.root, "work", "shop"), plain: filepath.Join(s.root, "work", "plain"),
		fresh: filepath.Join(s.root, "work", "fresh"), key: randomToken("api_", 30)}
	for _, n := range []string{"node", "npm", "make", "python3"} {
		must(t, os.WriteFile(filepath.Join(s.fakebin, n), []byte(keyProbe), 0o755) == nil, "stand-in %s", n)
	}
	for _, d := range []string{filepath.Join(b.shop, "api"), filepath.Join(b.shop, ".git"), b.plain, b.fresh} {
		must(t, os.MkdirAll(d, 0o755) == nil, "mkdir %s", d)
	}
	os.WriteFile(filepath.Join(b.shop, ".env"), []byte("PORT=3000\nAPI_KEY="+b.key+"\n"), 0o600)
	os.WriteFile(filepath.Join(b.shop, "show"), []byte("#!/bin/sh\necho \"show got $1\"\n"), 0o755)
	os.WriteFile(filepath.Join(b.plain, ".env"), []byte("PORT=3000\nDATABASE_URL=postgres://localhost/shop\n"), 0o600)
	os.WriteFile(filepath.Join(b.fresh, ".env"), []byte("API_KEY=ocluso://TEAM_API_KEY\n"), 0o600)
	out, errb, code := s.run(b.shop, "", s.env(), twBin, "convert", "--yes")
	must(t, code == 0 && strings.Contains(read(filepath.Join(b.shop, ".env")), "API_KEY=ocluso://SHOP_API_KEY"), "convert: %s %s", out, errb)
	// After the move: convert leaves a key where a script beside it reads .env itself.
	os.WriteFile(filepath.Join(b.shop, "dev.sh"), []byte(keyProbe), 0o755)
	out, errb, code = s.run(s.home, "", s.env(), twBin, "setup", "--only", "shell", "--yes")
	must(t, code == 0, "setup: %s %s", out, errb)
	return b
}

// terminal types the lines into an interactive shell, and returns what the
// screen showed, in order.
func (b *hintBox) terminal(sh []string, env []string, lines ...string) string {
	b.t.Helper()
	path, err := exec.LookPath(sh[0])
	if err != nil {
		b.t.Skip("no " + sh[0])
	}
	cmd := exec.Command(path, sh[1:]...)
	cmd.Dir, cmd.Env = b.shop, env
	cmd.Stdin = strings.NewReader(strings.Join(append(append([]string{". ~/.config/ocluso/shell/init.sh"}, lines...), "exit 0"), "\n") + "\n")
	var screen bytes.Buffer
	cmd.Stdout, cmd.Stderr = &screen, &screen
	if err := cmd.Run(); err != nil {
		b.t.Fatalf("%s: %v\n%s", sh[0], err, screen.String())
	}
	return b.record(screen.String())
}

var hintShells = [][]string{{"bash", "--norc", "--noprofile", "-i"}, {"zsh", "-f", "-i"}}

const hintWhy = "gets no keys: .env has only references (ocluso://…). Type instead:\n  "

func TestStartedWithoutOcluso(t *testing.T) {
	for _, sh := range hintShells {
		t.Run(sh[0], func(t *testing.T) {
			b := newHintBox(t)
			real := h8(b.key)
			screen := b.terminal(sh, b.env(),
				"ls >/dev/null", "node server.js", "node again.js", "make dev", "./dev.sh",
				"ocluso run -- node through.js",
				"cd api", "python3 app.py", "cd ..",
				"echo one two", `echo "last=$_"`, "false", `./show "$?"`, "true", `echo "status=$?"`)
			hint := "ocluso: this way node " + hintWhy + "ocluso run -- node server.js      To have plain `node` get them: ocluso shims add node\n"
			at := strings.Index(screen, hint)
			must(t, at >= 0, "no hint, or other words:\n%s", screen)
			must(t, at < strings.Index(screen, "node server.js got the-reference"), "the hint must come before the program:\n%s", screen)
			must(t, strings.Count(screen, "ocluso: this way ") == 1, "said more than once for one project:\n%s", screen)
			// The programs ran as before, and only the one behind ocluso got the key.
			for _, w := range []string{"node again.js got the-reference", "make dev got the-reference", "dev.sh  got the-reference", "node through.js got " + real, "python3 app.py got nothing"} { // api has no .env of its own to read
				must(t, strings.Contains(screen, w), "missing %q:\n%s", w, screen)
			}
			must(t, strings.Contains(screen, "last=two") && strings.Contains(screen, "show got 1") && strings.Contains(screen, "status=0"), "$_ or $? changed:\n%s", screen)
			must(t, !strings.Contains(screen, "SHOP_API_KEY") && !strings.Contains(screen, "API_KEY="), "the hint names what is in the file:\n%s", screen)

			// Switched off.
			screen = b.terminal(sh, b.env("OCLUSO_NO_START_HINT=1"), "node server.js", "trap -p DEBUG")
			must(t, !strings.Contains(screen, "ocluso:") && strings.Contains(screen, "node server.js got the-reference"), "switched off:\n%s", screen)
			must(t, !strings.Contains(screen, "_ocluso_debug"), "switched off, bash still got the trap:\n%s", screen)

			// set -x would show the lines of .env as they are read: nothing is read then.
			screen = b.terminal(sh, b.env(), "set -x", "node server.js", "set +x")
			must(t, !strings.Contains(screen, "ocluso: this way ") && !strings.Contains(screen, "PORT=3000"), "under set -x:\n%s", screen)

			// A folder without references, and one without a .env.
			screen = b.terminal(sh, b.env(), "cd "+b.plain, "node server.js", "cd "+b.home, "node server.js", "make dev")
			must(t, !strings.Contains(screen, "ocluso:") && strings.Count(screen, "got nothing") == 3, "no references here:\n%s", screen)

			// Commands that don't start the project's program.
			screen = b.terminal(sh, b.env(), "npm install", "node --version", "make build", "ls", "git status >/dev/null 2>&1", "cat .env >/dev/null")
			must(t, !strings.Contains(screen, "ocluso:"), "not a way to start it:\n%s", screen)

			// References that nobody approved on this machine.
			screen = b.terminal(sh, b.env(), "cd "+b.fresh, "node server.js", "node again.js")
			want := "ocluso: this way node gets no keys: .env has references (ocluso://…), not keys, and it is not trusted on this machine.\n" +
				"  Review and allow it: ocluso trust      Then: ocluso run -- node server.js\n"
			must(t, strings.Count(screen, want) == 1 && strings.Count(screen, "ocluso: ") == 1, "not approved:\n%s", screen)

			// A linked command gets the keys by itself, and nothing is said about it.
			out, errb, code := b.run(b.shop, "", b.env(), twBin, "shims", "add", "npm")
			must(t, code == 0, "shims add: %s %s", out, errb)
			screen = b.terminal(sh, b.env(), "npm run dev", "npm run dev", "PORT=4000 node server.js", "npm test")
			must(t, strings.Count(screen, "npm run dev got "+real) == 2 && strings.Contains(screen, "npm test got "+real), "linked npm:\n%s", screen)
			hint = "ocluso: this way node " + hintWhy + "PORT=4000 ocluso run -- node server.js      To have plain `node` get them: ocluso shims add node\n"
			must(t, strings.Count(screen, hint) == 1 && strings.Count(screen, "ocluso: ") == 1, "after a linked command:\n%s", screen)
			b.assertNoLeak(b.key)
		})
	}
}

// The check before every command starts nothing and reads nothing unless the
// command is a way to start a program, and then asks ocluso once per folder.
func TestStartHintStartsNothing(t *testing.T) {
	for _, sh := range hintShells {
		t.Run(sh[0], func(t *testing.T) {
			b := newHintBox(t)
			// An ocluso that counts how often the terminal started it.
			counted, mark := filepath.Join(b.root, "counted"), filepath.Join(b.root, "started")
			os.MkdirAll(counted, 0o755)
			os.WriteFile(filepath.Join(counted, "ocluso"), []byte("#!/bin/sh\necho \"$1\" >> "+mark+"\nexec "+twBin+" \"$@\"\n"), 0o755)
			env := b.env()
			for i, kv := range env {
				if strings.HasPrefix(kv, "PATH=") {
					env[i] = "PATH=" + counted + ":" + kv[5:]
				}
			}
			started := func() int { return strings.Count(read(mark), "_start-hint\n") }
			b.terminal(sh, env, "ls >/dev/null", "true", "cd api", "cd ..", "cat .env >/dev/null", "git status >/dev/null 2>&1",
				"cd "+b.plain, "node a.js", "make dev", "cd "+b.home, "node a.js", "./missing 2>/dev/null")
			must(t, started() == 0, "ocluso was started %d times where nothing was to say", started())
			b.terminal(sh, env, "node a.js", "node b.js", "make dev", "./dev.sh", "cd api", "node c.js", "cd ..", "node d.js")
			must(t, started() == 1, "one project, one question: ocluso was started %d times", started())
			// A linked command is asked about once per folder, then left alone.
			_, errb, code := b.run(b.shop, "", b.env(), twBin, "shims", "add", "npm")
			must(t, code == 0, "shims add: %s", errb)
			os.Remove(mark)
			b.terminal(sh, env, "npm run dev", "npm run dev", "npm run dev", "npm install")
			must(t, started() == 1, "a linked command: ocluso was started %d times, want once", started())
			// A line that is no way to start the program is asked about once, not each time.
			os.Remove(mark)
			b.terminal(sh, env, "make build", "make build", "node --version", "make build", "node --version")
			must(t, started() == 2, "make build and node --version: ocluso was started %d times, want once each", started())
		})
	}
}

// What the check costs. Per command typed: the same lines with it and without.
// And for a way to start a program, where it looks at the folder: its function
// alone, a few thousand times, beside an empty loop. The two sides of each
// comparison are timed in turn, and the best of each counts: a machine that
// slows down midway (a shared CI runner does) then slows both sides, where
// timing one side after the other put the whole slowdown on the second.
//
// Per command typed, the limit grows with the machine: 500µs, or half of what the
// shell needs for the same line without the check if that is more. bash runs the
// check four times for each line (the line, and three commands of our own prompt
// command), about 320µs on an M1 Pro with bash 5.2. A Mac runner on CI takes twice
// as long for everything, which put the same check just over a fixed 500µs.
func TestStartHintCost(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	const typed, calls = 1000, 3000
	for _, sh := range hintShells {
		t.Run(sh[0], func(t *testing.T) {
			b := newHintBox(t)
			once := func(env []string, lines []string) time.Duration {
				start := time.Now()
				b.terminal(sh, env, lines...)
				return time.Since(start)
			}
			// gap is how much longer the lines take in envB than base does in envA.
			gap := func(envA []string, base []string, envB []string, lines []string) (more, a, b time.Duration) {
				a, b = time.Hour, time.Hour
				for i := 0; i < 4; i++ {
					a = min(a, once(envA, base))
					b = min(b, once(envB, lines))
				}
				return b - a, a, b
			}
			lines := []string{"cd " + b.plain}
			for i := 0; i < typed; i++ {
				lines = append(lines, "true")
			}
			more, off, on := gap(b.env("OCLUSO_NO_START_HINT=1"), lines, b.env(), lines)
			per := more / typed
			t.Logf("%s: a command that starts no program: %v more per command (%d typed: %v with the check, %v without)", sh[0], per, typed, on, off)
			limit := max(500*time.Microsecond, off/typed/2)
			must(t, per < limit, "the check costs %v per command, and may cost %v here", per, limit)

			loop := func(dir, call string) []string {
				return []string{"cd " + dir, fmt.Sprintf("i=0; while [ $i -lt %d ]; do %s; i=$((i+1)); done", calls, call)}
			}
			for _, c := range []struct{ what, dir, line string }{
				{"a command that starts no program", b.plain, "ls -la"},
				{"node, in a folder without a .env", b.home, "node server.js"},
				{"node, where .env has no reference", b.plain, "node server.js"},
			} {
				more, _, _ := gap(b.env(), loop(b.plain, ":"), b.env(), loop(c.dir, `_ocluso_start "`+c.line+`"`))
				per := more / calls
				t.Logf("%s: the function alone, %s: %v", sh[0], c.what, per)
				must(t, per < 2*time.Millisecond, "%s: the check costs %v", c.what, per)
			}
		})
	}
}

// bash has only its DEBUG trap for this: one that is already there stays, and
// bash-preexec is used where it is loaded.
func TestStartHintBashTraps(t *testing.T) {
	b := newHintBox(t)
	bash := hintShells[0]
	run := func(first string, lines ...string) string {
		t.Helper()
		path, err := exec.LookPath("bash")
		if err != nil {
			t.Skip("no bash")
		}
		in := strings.Join(append(append([]string{first + "; . ~/.config/ocluso/shell/init.sh"}, lines...), "exit 0"), "\n") + "\n"
		out, errb, _ := b.run(b.shop, in, b.env(), path, bash[1:]...)
		return out + errb
	}
	screen := run("trap 'mine=1' DEBUG", "node server.js", "trap -p DEBUG")
	must(t, !strings.Contains(screen, "ocluso: this way ") && strings.Contains(screen, "trap -- 'mine=1' DEBUG") && !strings.Contains(screen, "_ocluso_debug"), "somebody else's trap:\n%s", screen)
	screen = run("true", "node server.js", "trap -p DEBUG")
	must(t, strings.Contains(screen, "ocluso: this way ") && strings.Contains(screen, "_ocluso_debug"), "our trap:\n%s", screen)
	screen = run("bash_preexec_imported=defined; preexec_functions=(theirs)", `echo "hooks: ${preexec_functions[*]}"`, "trap -p DEBUG",
		`for f in "${preexec_functions[@]}"; do [ "$f" = theirs ] || "$f" "node server.js"; done`)
	must(t, strings.Contains(screen, "hooks: theirs _ocluso_preexec") && !strings.Contains(screen, "_ocluso_debug") && strings.Count(screen, "ocluso: this way ") == 1, "bash-preexec:\n%s", screen)
}

// An agent's command failed: its hook says what to run instead, once per
// conversation and project, and gives it nothing but words.
func TestStartedWithoutOclusoAgent(t *testing.T) {
	b := newHintBox(t)
	fail := func(session, cwd, command string) string {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"session_id": session, "cwd": cwd, "hook_event_name": "PostToolUseFailure", "tool_name": "Bash",
			"tool_input": map[string]any{"command": command}, "error": "Exit code 1\nError: Invalid API Key provided"})
		out, errb, code := b.run(b.home, string(in), b.env(), twBin, "hook", "claude-post-failure")
		must(t, code == 0, "hook: %s %s", out, errb)
		var r struct {
			H struct {
				Context string `json:"additionalContext"`
			} `json:"hookSpecificOutput"`
		}
		json.Unmarshal([]byte(out), &r)
		return r.H.Context
	}
	got := fail("one", b.shop, "node server.js 2>&1 | tail -20")
	want := "ocluso: this command was started without ocluso, so it got no keys: .env has references (ocluso://NAME) that only ocluso fills in. Run it as: ocluso run -- node server.js 2>&1 | tail -20"
	must(t, got == want, "got  %q\nwant %q", got, want)
	must(t, fail("one", b.shop, "node again.js") == "", "said twice in one conversation")
	must(t, fail("one", filepath.Join(b.shop, "api"), "npm test") == "", "said twice for one project")
	got = fail("two", b.root, fmt.Sprintf("cd %s && npm test", b.shop))
	must(t, strings.HasSuffix(got, fmt.Sprintf("Run it as: cd %s && ocluso run -- npm test", b.shop)), "cd first: %q", got)
	for _, c := range []string{"ocluso run -- node server.js", "ls nothing", "npm install", "go build ./..."} {
		must(t, fail("three "+c, b.shop, c) == "", "%s: %q", c, fail("four "+c, b.shop, c))
	}
	must(t, fail("five", b.plain, "node server.js") == "", "a folder without references")
	got = fail("six", b.fresh, "node server.js")
	must(t, strings.Contains(got, "is not trusted on this machine. Ask the user to run `ocluso trust` in ") && strings.HasSuffix(got, "then run it as: ocluso run -- node server.js"), "not approved: %q", got)
	b.assertNoLeak(b.key)
}

// A program something else started with the converted .env in its environment,
// as an IDE's envFile does: `ocluso running` lists it, with what to type.
func TestRunningStartedWithout(t *testing.T) {
	b := newHintBox(t)
	c := exec.Command(os.Args[0])
	c.Dir, c.Env = b.shop, b.env("E2E_SLEEPER=1", "API_KEY=ocluso://SHOP_API_KEY", "PORT=3000")
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	must(t, c.Start() == nil, "start")
	t.Cleanup(func() { syscall.Kill(-c.Process.Pid, syscall.SIGKILL); c.Wait() })
	env := b.env(fmt.Sprintf("OCLUSO_TEST_PROCS_UNDER=%d", os.Getpid()))
	var r struct {
		Programs []struct {
			PID        int
			Kind       string
			Refs, Vars []string
			Fix        []string
		}
		NotGiven int `json:"not_from_ocluso"`
		Unfilled int `json:"started_without_ocluso"`
	}
	var out string
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && r.Unfilled == 0; time.Sleep(200 * time.Millisecond) {
		var errb string
		var code int
		out, errb, code = b.run(b.home, "", env, twBin, "running", "--json")
		must(t, code == 0 && json.Unmarshal([]byte(out), &r) == nil, "running: %s %s", out, errb)
	}
	must(t, r.Unfilled == 1 && r.NotGiven == 0 && len(r.Programs) == 1, "count: %s", out)
	p := r.Programs[0]
	must(t, p.PID == c.Process.Pid && p.Kind == "started_without_ocluso" && strings.Join(p.Refs, ",") == "API_KEY" && len(p.Vars) == 0 &&
		len(p.Fix) == 1 && strings.HasPrefix(p.Fix[0], "Stop it and start it again as: cd ") && strings.HasSuffix(p.Fix[0], "/work/shop && ocluso run -- COMMAND"), "program: %s", out)
	out, _, _ = b.run(b.home, "", env, twBin, "running")
	must(t, strings.Contains(out, "Started without ocluso: they have the text ocluso://… where a key should be: 1\n") && strings.Contains(out, "  API_KEY  in "), "said: %s", out)
	b.assertNoLeak(b.key)
}

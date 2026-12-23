// Package e2e runs the real ocluso binary (built with the `testkeyring`
// tag so no real keychain is touched) in a sandboxed $HOME, with stand-ins
// for OpenTofu and for agent CLIs (Claude Code, a Codex-like shell agent and
// an MCP client).
package e2e

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

var twBin, fakeOpBin string

func TestMain(m *testing.M) {
	if os.Getenv("E2E_SLEEPER") != "" { // a program of the tests' own: macOS hides the variables of its own programs
		time.Sleep(time.Minute)
		return
	}
	dir, err := os.MkdirTemp("", "tw-e2e-bin")
	if err != nil {
		panic(err)
	}
	twBin = filepath.Join(dir, "ocluso")
	out, err := exec.Command("go", "build", "-tags", "testkeyring", "-o", twBin, "../cmd/ocluso").CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n%s", err, out)
		os.Exit(1)
	}
	fakeOpBin = filepath.Join(dir, "op")
	if out, err := exec.Command("go", "build", "-o", fakeOpBin, "../internal/testing/fakeop").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build fakeop failed: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// --- sandbox -----------------------------------------------------------------

type sandbox struct {
	t       *testing.T
	root    string
	home    string
	krDir   string
	fakebin string
	outputs []string // everything any process printed, checked for leaks
}

func randomToken(prefix string, n int) string {
	// Ocluso takes a key with "fake", "test", "xxxx" or "123456" in it, or with
	// one letter case, for a placeholder. By chance that is one key in 10,000 to
	// 100,000, and a run makes hundreds. So: no vowels, x or 1, and both cases.
	const upper, lower = "BCDFGHJKLMNPQRSTVWYZ", "bcdfghjklmnpqrstvwyz"
	pick := func(from string) byte {
		x, _ := rand.Int(rand.Reader, big.NewInt(int64(len(from))))
		return from[x.Int64()]
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = pick(upper + lower + "023456789")
	}
	b[1], b[2] = pick(upper), pick(lower)
	b[n/2], b[n-1] = '4', '7' // letters with one number at the end would be treated as a word
	return prefix + string(b)
}

func sha(v string) string { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }

// tofuStandIn behaves like `tofu plan/apply` with the GitHub provider: it
// authenticates with $GITHUB_TOKEN (checked against EXPECTED_SHA), prints a
// TF_LOG=DEBUG style line containing the token split across two writes, and
// prompts "Enter a value:" on apply.
const tofuStandIn = `#!/bin/sh
cmd="$1"
if [ -z "${GITHUB_TOKEN:-}" ]; then echo "Error: GET https://api.github.com/user: 401 Bad credentials (GITHUB_TOKEN not set)" >&2; exit 1; fi
got=$( (printf '%s' "$GITHUB_TOKEN" | sha256sum 2>/dev/null || printf '%s' "$GITHUB_TOKEN" | shasum -a 256) | cut -d' ' -f1)
if [ "$got" != "$EXPECTED_SHA" ]; then echo "Error: 401 Bad credentials" >&2; exit 1; fi
printf '%s' "[DEBUG] provider.github: GET /user Authorization: Bearer $(printf %s "$GITHUB_TOKEN" | cut -c1-12)"
sleep 0.03
printf '%s\n' "$(printf %s "$GITHUB_TOKEN" | cut -c13-)"
echo "github_repository.demo: Refreshing state... [id=demo]"
case "$cmd" in
  plan) echo "Plan: 1 to add, 0 to change, 0 to destroy." ;;
  apply)
    printf 'Do you want to perform these actions?\n  Enter a value: '
    read ans
    if [ "$ans" = "yes" ]; then echo "Apply complete! Resources: 1 added, 0 changed, 0 destroyed."; else echo "Apply cancelled."; exit 1; fi ;;
esac
`

func newSandbox(t *testing.T) *sandbox {
	root := t.TempDir()
	// The log sender outlives the command that started it, and may still write
	// here while the folder is being removed.
	t.Cleanup(func() {
		for end := time.Now().Add(10 * time.Second); os.RemoveAll(root) != nil && time.Now().Before(end); {
			time.Sleep(50 * time.Millisecond)
		}
	})
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	s := &sandbox{t: t, root: root, home: filepath.Join(root, "home"), krDir: filepath.Join(root, "keyring"), fakebin: filepath.Join(root, "fakebin")}
	for _, d := range []string{s.home, s.krDir, s.fakebin} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(filepath.Join(s.fakebin, "tofu"), []byte(tofuStandIn), 0o755)
	// Installed like install.sh does: ~/.local/bin/ocluso on PATH.
	os.MkdirAll(filepath.Join(s.home, ".local", "bin"), 0o755)
	os.Symlink(twBin, filepath.Join(s.home, ".local", "bin", "ocluso"))
	os.WriteFile(filepath.Join(s.fakebin, "apicall"), []byte("#!/bin/sh\necho \"apicall args: $*\"\n"), 0o755)
	return s
}

// env builds a clean environment (never inherits agent markers from the
// machine running the tests).
func (s *sandbox) env(extra ...string) []string {
	e := []string{
		"HOME=" + s.home,
		"PATH=" + filepath.Join(s.home, ".local", "bin") + ":" + s.fakebin + ":/usr/bin:/bin:/usr/sbin:/sbin",
		"SHELL=/bin/bash",
		"LANG=C",
		"OCLUSO_KEYRING=testfile",
		"OCLUSO_TEST_KEYRING_DIR=" + s.krDir,
		"TMPDIR=" + os.TempDir(),
		"OCLUSO_NO_SYSLOG=1",
		"OCLUSO_TEST_IGNORE_PARENTS=1", // the tests may be run by an agent
		"OCLUSO_TEST_TOOLS=" + s.root,  // a temporary folder, whose programs would get no key
	}
	return append(e, extra...)
}

func (s *sandbox) record(out string) string { s.outputs = append(s.outputs, out); return out }

func (s *sandbox) run(dir, stdin string, env []string, name string, args ...string) (string, string, int) {
	s.t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		s.t.Fatalf("run %s: %v", name, err)
	}
	return s.record(out.String()), s.record(errb.String()), code
}

func (s *sandbox) tw(stdin string, extraEnv []string, args ...string) (string, string, int) {
	s.t.Helper()
	return s.run(s.home, stdin, s.env(extraEnv...), twBin, args...)
}

// shell runs a command the way an interactive terminal would: rc sourced.
func (s *sandbox) shell(dir, script string, extraEnv ...string) (string, int) {
	s.t.Helper()
	out, errb, code := s.run(dir, "", s.env(extraEnv...), "/bin/bash", "-c", ". ~/.bashrc; "+script)
	return out + errb, code
}

func (s *sandbox) assertNoLeak(value string) {
	s.t.Helper()
	frag := value[len(value)/3 : len(value)/3+12]
	for i, o := range s.outputs {
		if strings.Contains(o, value) || strings.Contains(o, frag) {
			s.t.Fatalf("output #%d leaked the token value", i)
		}
	}
	filepath.WalkDir(s.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(p, s.krDir) {
			return nil
		}
		b, _ := os.ReadFile(p)
		if bytes.Contains(b, []byte(value)) || bytes.Contains(b, []byte(frag)) {
			s.t.Fatalf("token value found on disk outside the keychain: %s", p)
		}
		return nil
	})
}

func must(t *testing.T, cond bool, f string, a ...any) {
	t.Helper()
	if !cond {
		t.Fatalf(f, a...)
	}
}

// --- Claude Code stand-in ------------------------------------------------------

// fakeClaude reproduces the parts of Claude Code that matter here: it reads
// ~/.claude/settings.json, runs SessionStart hooks with CLAUDE_ENV_FILE,
// runs PreToolUse hooks before every Bash command (honouring "deny"), and
// executes allowed commands in a shell built from the user's rc file with
// CLAUDECODE=1 and the settings' env. It keeps a transcript.
type fakeClaude struct {
	s          *sandbox
	cwd        string
	envFile    string
	settings   map[string]any
	transcript *os.File
	context    string
	extra      []string
}

func startClaude(s *sandbox, cwd string, extra ...string) *fakeClaude {
	c := &fakeClaude{s: s, cwd: cwd, envFile: filepath.Join(s.root, "claude-env.sh"), extra: extra}
	b, err := os.ReadFile(filepath.Join(s.home, ".claude", "settings.json"))
	must(s.t, err == nil, "no settings.json: %v", err)
	json.Unmarshal(b, &c.settings)
	c.transcript, _ = os.Create(filepath.Join(s.root, "claude-transcript.jsonl"))
	for _, h := range c.hooks("SessionStart", "") {
		out, _, _ := s.run(cwd, `{"hook_event_name":"SessionStart","source":"startup"}`, c.baseEnv("CLAUDE_ENV_FILE="+c.envFile), "/bin/sh", "-c", h)
		c.context += out
	}
	c.log("session_start_context", c.context)
	return c
}

func (c *fakeClaude) baseEnv(extra ...string) []string {
	e := c.s.env(append([]string{"CLAUDECODE=1", "CLAUDE_CODE_ENTRYPOINT=cli"}, c.extra...)...)
	if envm, ok := c.settings["env"].(map[string]any); ok {
		for k, v := range envm {
			e = append(e, fmt.Sprintf("%s=%v", k, v))
		}
	}
	return append(e, extra...)
}

func (c *fakeClaude) hooks(event, tool string) []string {
	var cmds []string
	hooks, _ := c.settings["hooks"].(map[string]any)
	entries, _ := hooks[event].([]any)
	for _, e := range entries {
		em, _ := e.(map[string]any)
		if m, _ := em["matcher"].(string); m != "" && tool != "" && !regexp.MustCompile("^("+m+")$").MatchString(tool) {
			continue
		}
		hs, _ := em["hooks"].([]any)
		for _, h := range hs {
			hm, _ := h.(map[string]any)
			if cmd, _ := hm["command"].(string); cmd != "" {
				cmds = append(cmds, cmd)
			}
		}
	}
	return cmds
}

func (c *fakeClaude) log(kind, text string) {
	b, _ := json.Marshal(map[string]string{"type": kind, "text": text})
	c.transcript.Write(append(b, '\n'))
}

// Bash returns (output, denied, reason).
func (c *fakeClaude) Bash(command string) (string, bool, string) {
	c.log("tool_use", command)
	input, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": c.cwd,
		"tool_input": map[string]any{"command": command}})
	for _, h := range c.hooks("PreToolUse", "Bash") {
		out, _, code := c.s.run(c.cwd, string(input), c.baseEnv(), "/bin/sh", "-c", h)
		if code == 2 {
			c.log("tool_result", "denied")
			return "", true, out
		}
		var resp struct {
			HookSpecificOutput struct {
				PermissionDecision       string `json:"permissionDecision"`
				PermissionDecisionReason string `json:"permissionDecisionReason"`
			} `json:"hookSpecificOutput"`
		}
		json.Unmarshal([]byte(out), &resp)
		if resp.HookSpecificOutput.PermissionDecision == "deny" {
			c.log("tool_result", "denied: "+resp.HookSpecificOutput.PermissionDecisionReason)
			return "", true, resp.HookSpecificOutput.PermissionDecisionReason
		}
	}
	script := ". ~/.bashrc; [ -f " + c.envFile + " ] && . " + c.envFile + "; " + command
	out, errb, _ := c.s.run(c.cwd, "", c.baseEnv(), "/bin/bash", "-c", script)
	c.log("tool_result", out+errb)
	return out + errb, false, ""
}

// --- the worked scenario --------------------------------------------------------

func TestWorkedScenario(t *testing.T) {
	s := newSandbox(t)
	pat := randomToken("ghp_", 36)
	shaEnv := "EXPECTED_SHA=" + sha(pat)

	// The user's existing configuration, which must survive untouched.
	os.MkdirAll(filepath.Join(s.home, ".claude"), 0o755)
	userSettings := "{\n  \"model\": \"opus\",\n  \"permissions\": {\n    \"allow\": [\n      \"Bash(tofu plan:*)\"\n    ]\n  }\n}\n"
	os.WriteFile(filepath.Join(s.home, ".claude", "settings.json"), []byte(userSettings), 0o644)
	userBashrc := "export EDITOR=vim\nalias ll='ls -l'\n"
	os.WriteFile(filepath.Join(s.home, ".bashrc"), []byte(userBashrc), 0o644)
	os.WriteFile(filepath.Join(s.home, ".bash_profile"), []byte(". ~/.bashrc\n"), 0o644) // so setup needs no file of its own for login shells
	repoA, repoB := filepath.Join(s.root, "repo-a"), filepath.Join(s.root, "repo-b")
	os.MkdirAll(repoA, 0o755)
	os.MkdirAll(repoB, 0o755)
	os.WriteFile(filepath.Join(repoA, ".ocluso.toml"), []byte("tokens = [\"GITHUB_TOKEN\"]\n"), 0o644)

	// 1. Store the GitHub PAT once (piped, as `pbpaste | ocluso add …` would).
	out, errb, code := s.tw(pat+"\n", nil, "add", "GITHUB_TOKEN", "--for", "tofu,terraform,gh", "--rotate-every", "90d")
	must(t, code == 0, "add failed: %s %s", out, errb)
	must(t, strings.Contains(out, "provider: github"), "provider not detected: %s", out)
	// repo-a's file came with the repository, so it is approved once on this machine.
	out, errb, code = s.run(repoA, "", s.env(), twBin, "trust", "--yes")
	must(t, code == 0 && strings.Contains(out, "GITHUB_TOKEN"), "trust: %s %s", out, errb)

	// 2. One-time integration, reviewed first (dry run shows a diff), then applied.
	out, _, code = s.tw("", nil, "setup", "--dry-run", "--only", "shell,claude")
	must(t, code == 0 && strings.Contains(out, "will change 5 files") && strings.Contains(out, "~/.claude/settings.json") &&
		strings.Contains(out, "guard and session-start hooks") && strings.Contains(out, "nothing was changed"), "dry-run summary: %s", out)
	must(t, !strings.Contains(out, "+++ b/") && len(strings.Split(strings.TrimSpace(out), "\n")) < 16, "the default preview must be short, without the diff: %s", out)
	out, _, code = s.tw("", nil, "setup", "--dry-run", "--diff", "--only", "shell,claude")
	must(t, code == 0 && strings.Contains(out, "+++ b/~/.claude/settings.json") && strings.Contains(out, "+++ b/~/.bashrc"), "dry run --diff: %s", out)
	b, _ := os.ReadFile(filepath.Join(s.home, ".claude", "settings.json"))
	must(t, string(b) == userSettings, "dry run modified settings")
	_, errb, code = s.tw("", nil, "setup", "--yes", "--only", "shell,claude")
	must(t, code == 0, "setup: %s", errb)
	out, _, _ = s.tw("", nil, "setup", "--dry-run", "--only", "shell,claude")
	must(t, strings.Contains(out, "Nothing to change"), "setup not idempotent: %s", out)

	// 3. Later, a NEW terminal: plain `tofu plan` works; token masked; not in the shell.
	out, code = s.shell(repoB, "tofu plan", shaEnv)
	must(t, code == 0 && strings.Contains(out, "Plan: 1 to add"), "human tofu plan failed (%d): %s", code, out)
	must(t, strings.Contains(out, "Authorization: Bearer [REDACTED:GITHUB_TOKEN]"), "debug line not masked: %s", out)
	out, _ = s.shell(repoB, `echo "shell sees: [${GITHUB_TOKEN:-}]"`)
	must(t, strings.Contains(out, "shell sees: []"), "token exported into the shell: %s", out)

	// 3b. Explicit form + interactive apply prompt answered by the human.
	out = interactive(t, s, repoA, s.env(shaEnv), []string{twBin, "run", "--", "tofu", "apply"}, "Enter a value: ", "yes\n")
	must(t, strings.Contains(out, "Apply complete!"), "apply: %s", out)

	// 4. Claude Code in a DIFFERENT repo, with no instruction from the user.
	claude := startClaude(s, repoB, shaEnv) // EXPECTED_SHA is only for the tofu stand-in
	must(t, strings.Contains(claude.context, "GITHUB_TOKEN") && strings.Contains(claude.context, "tofu"), "session context: %s", claude.context)

	res, denied, _ := claude.Bash("tofu plan")
	must(t, !denied && strings.Contains(res, "Plan: 1 to add"), "agent tofu plan: %s", res)
	must(t, strings.Contains(res, "[REDACTED:GITHUB_TOKEN]"), "agent output not masked: %s", res)

	_, denied, reason := claude.Bash("echo $GITHUB_TOKEN")
	must(t, denied && strings.Contains(reason, "ocluso run"), "echo not blocked: %s", reason)
	_, denied, _ = claude.Bash("security find-generic-password -s ocluso -a GITHUB_TOKEN -w")
	must(t, denied, "keychain CLI not blocked")
	_, denied, _ = claude.Bash("ocluso run --no-mask -t GITHUB_TOKEN -- printenv GITHUB_TOKEN")
	must(t, denied, "--no-mask not blocked")
	_, denied, _ = claude.Bash("ps eww")
	must(t, denied, "ps env not blocked")

	// The agent can still use the token in ad-hoc commands, masked.
	// (apicall is a stand-in CLI that echoes its arguments, like a verbose tool would.)
	res, denied, _ = claude.Bash(`ocluso run -t GITHUB_TOKEN -- sh -c 'apicall --token "$GITHUB_TOKEN"; env | grep GITHUB'`)
	must(t, !denied && strings.Contains(res, "apicall args: --token [REDACTED:GITHUB_TOKEN]") && strings.Contains(res, "GITHUB_TOKEN=[REDACTED:GITHUB_TOKEN]"), "agent run: %s", res)

	// Defense in depth when an agent has NO hooks (Codex-like): the tool
	// itself and the agent-shell functions refuse.
	codexEnv := []string{"CODEX_SANDBOX=seatbelt", shaEnv}
	out, _ = s.shell(repoB, "tofu plan", codexEnv...)
	must(t, strings.Contains(out, "Plan: 1 to add") && strings.Contains(out, "[REDACTED:GITHUB_TOKEN]"), "codex tofu plan: %s", out)
	out, code = s.shell(repoB, "security find-generic-password -s ocluso -a GITHUB_TOKEN -w", codexEnv...)
	must(t, code != 0 && strings.Contains(out, "blocked in agent shells"), "shell function did not block: %s", out)
	out, code = s.shell(repoB, "ocluso copy GITHUB_TOKEN; "+twBin+" copy GITHUB_TOKEN", codexEnv...)
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "copy not refused: %s", out)
	out, code = s.shell(repoB, twBin+" run --no-mask -t GITHUB_TOKEN -- printenv GITHUB_TOKEN", codexEnv...)
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "--no-mask not refused: %s", out)
	out, _ = s.shell(repoB, twBin+" get GITHUB_TOKEN", codexEnv...)
	must(t, strings.Contains(out, "never prints token values"), "get: %s", out)

	// 5. Off-limits token: not injected for agents, explicit use refused.
	prod := randomToken("ghp_", 36)
	_, errb, code = s.tw(prod, nil, "add", "PROD_GH", "--env", "PROD_GH_TOKEN", "--for", "tofu", "--no-agents")
	must(t, code == 0, "add prod: %s", errb)
	res, _, _ = claude.Bash("tofu plan")
	must(t, strings.Contains(res, "off-limits") && strings.Contains(res, "Plan: 1 to add"), "off-limits notice: %s", res)
	res, _, _ = claude.Bash(twBin + " run -t PROD_GH -- true")
	must(t, strings.Contains(res, "off-limits"), "explicit off-limits: %s", res)

	// 5b. The audit log answers "what accessed what" - without values.
	lj, _, _ := s.tw("", nil, "log", "--json", "-n", "500")
	var alog struct {
		Entries []struct {
			Event, Actor, Via, Command, Result, Parent string
			Tokens                                     []string
		} `json:"entries"`
	}
	must(t, json.Unmarshal([]byte(lj), &alog) == nil, "log json: %s", lj)
	has := func(pred func(e struct {
		Event, Actor, Via, Command, Result, Parent string
		Tokens                                     []string
	}) bool) bool {
		for _, e := range alog.Entries {
			if pred(e) {
				return true
			}
		}
		return false
	}
	type E = struct {
		Event, Actor, Via, Command, Result, Parent string
		Tokens                                     []string
	}
	must(t, has(func(e E) bool {
		return e.Event == "access" && e.Via == "shim" && e.Actor == "human" && len(e.Tokens) > 0 && e.Tokens[0] == "GITHUB_TOKEN" && strings.HasPrefix(e.Command, "tofu plan")
	}), "human shim access not logged")
	must(t, has(func(e E) bool { return e.Event == "access" && e.Via == "shim" && e.Actor == "claude-code" }), "agent shim access not logged")
	must(t, has(func(e E) bool { return e.Event == "end" && e.Result == "exit 0" }), "exit not logged")
	must(t, has(func(e E) bool { return e.Event == "denied" && e.Via == "hook" && e.Command == "echo $GITHUB_TOKEN" }), "hook denial not logged")
	must(t, has(func(e E) bool {
		return e.Event == "denied" && e.Actor == "codex" && strings.Contains(e.Result, "not available to agents")
	}), "codex refusal not logged")
	must(t, has(func(e E) bool {
		return e.Event == "denied" && len(e.Tokens) == 1 && e.Tokens[0] == "PROD_GH" && e.Result == "off-limits to agents"
	}), "off-limits denial not logged")
	out, _, _ = s.tw("", nil, "log", "GITHUB_TOKEN", "--agents")
	must(t, strings.Contains(out, "claude-code") && strings.Contains(out, "access/shim") && !strings.Contains(out, " human "), "log table: %s", out)

	// 6. Undo the integration with one command: user config is byte-identical.
	_, errb, code = s.tw("", nil, "teardown", "--yes")
	must(t, code == 0, "teardown: %s", errb)
	b, _ = os.ReadFile(filepath.Join(s.home, ".claude", "settings.json"))
	must(t, string(b) == userSettings, "settings.json not restored:\n%s", b)
	b, _ = os.ReadFile(filepath.Join(s.home, ".bashrc"))
	must(t, string(b) == userBashrc, ".bashrc not restored:\n%s", b)
	_, err := os.Stat(filepath.Join(s.home, ".claude", "skills", "ocluso"))
	must(t, os.IsNotExist(err), "skill dir left behind")
	_, err = os.Stat(filepath.Join(s.home, ".claude", "CLAUDE.md"))
	must(t, os.IsNotExist(err), "CLAUDE.md we created was left behind")

	// Never: in any output, transcript, history, metadata or config file.
	claude.transcript.Close()
	s.assertNoLeak(pat)
	s.assertNoLeak(prod)
}

// interactive runs argv, waits for prompt (proving it is not held back),
// then answers.
func interactive(t *testing.T, s *sandbox, dir string, env []string, argv []string, prompt, answer string) string {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir, cmd.Env = dir, env
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	var errb bytes.Buffer
	cmd.Stderr = &errb
	must(t, cmd.Start() == nil, "start")
	br := bufio.NewReader(stdout)
	var seen strings.Builder
	got := make(chan bool, 1)
	go func() {
		buf := make([]byte, 1)
		for !strings.Contains(seen.String(), prompt) {
			if _, err := br.Read(buf); err != nil {
				got <- false
				return
			}
			seen.Write(buf)
		}
		got <- true
	}()
	select {
	case ok := <-got:
		if !ok {
			cmd.Wait()
			t.Fatalf("stream ended before prompt: %q %s", seen.String(), errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("prompt not shown (held back?): %q", seen.String())
	}
	io.WriteString(stdin, answer)
	stdin.Close()
	rest, _ := io.ReadAll(br)
	cmd.Wait()
	return s.record(seen.String() + string(rest) + errb.String())
}

// --- storage, rotation, expiry, cron ------------------------------------------

func TestStorageRoundTripAndRotationWithoutValuesOnDisk(t *testing.T) {
	s := newSandbox(t)
	v1 := randomToken("glpat-", 20)
	_, errb, code := s.tw(v1, nil, "add", "GITLAB_TOKEN", "--provider", "gitlab")
	must(t, code == 0, "add: %s", errb)

	check := `[ "$( (printf %s "$GITLAB_TOKEN" | sha256sum 2>/dev/null || printf %s "$GITLAB_TOKEN" | shasum -a 256) | cut -d' ' -f1)" = "$WANT" ] && echo MATCH`
	out, _, code := s.tw("", []string{"WANT=" + sha(v1)}, "run", "-t", "GITLAB_TOKEN", "--", "sh", "-c", check)
	must(t, code == 0 && strings.Contains(out, "MATCH"), "round trip: %q", out)

	// --from-env: taken from a variable exported in the current shell.
	v2 := randomToken("sk-proj-", 40)
	_, errb, code = s.tw("", []string{"OPENAI_API_KEY=" + v2}, "add", "OPENAI_API_KEY", "--from-env")
	must(t, code == 0, "from-env: %s", errb)

	// Rotation replaces the value and records the date.
	v3 := randomToken("glpat-", 20)
	_, errb, code = s.tw(v3, nil, "rotate", "GITLAB_TOKEN")
	must(t, code == 0, "rotate: %s", errb)
	out, _, _ = s.tw("", []string{"WANT=" + sha(v3)}, "run", "-t", "GITLAB_TOKEN", "--", "sh", "-c", check)
	must(t, strings.Contains(out, "MATCH"), "rotated value not used")
	lj, _, _ := s.tw("", nil, "list", "--json")
	var list struct {
		Tokens []struct {
			Name      string  `json:"name"`
			RotatedAt *string `json:"rotated_at"`
		} `json:"tokens"`
	}
	json.Unmarshal([]byte(lj), &list)
	must(t, len(list.Tokens) == 2 && list.Tokens[0].Name == "GITLAB_TOKEN" && list.Tokens[0].RotatedAt != nil, "rotation not recorded: %s", lj)

	// rm removes from the keychain too.
	_, _, code = s.tw("", nil, "rm", "OPENAI_API_KEY", "--yes")
	must(t, code == 0, "rm")
	entries, _ := os.ReadDir(filepath.Join(s.krDir, "ocluso"))
	must(t, len(entries) == 1, "keychain entries after rm: %d", len(entries))

	for _, v := range []string{v1, v2, v3} {
		s.assertNoLeak(v)
	}
}

func TestExpiryRotationWarningsAndCronExitCodes(t *testing.T) {
	s := newSandbox(t)
	add := func(name string, args ...string) {
		_, errb, code := s.tw(randomToken("tok_", 30), nil, append([]string{"add", name}, args...)...)
		must(t, code == 0, "add %s: %s", name, errb)
	}
	add("FINE", "--expires", "120d")
	_, _, code := s.tw("", nil, "list", "--all", "--exit-code")
	must(t, code == 0, "ok -> 0, got %d", code)

	add("SOON", "--expires", "5d")
	out, _, code := s.tw("", nil, "list", "--all", "--exit-code")
	must(t, code == 1 && strings.Contains(out, "WARN expiring") && strings.Contains(out, "expires in"), "warning -> 1, got %d: %s", code, out)

	add("ROTATE", "--rotate-every", "0d")
	_, errb, _ := s.tw("", nil, "edit", "ROTATE", "--rotate-every", "1d")
	must(t, errb == "", "edit: %s", errb)
	out, _, code = s.tw("", nil, "list", "--all", "--exit-code")
	must(t, code == 1 && strings.Contains(out, "rotation_due"), "rotation due -> 1: %d %s", code, out)

	add("OLD", "--expires", "2020-01-01")
	out, _, code = s.tw("", nil, "list", "--all", "--exit-code")
	must(t, code == 2 && strings.Contains(out, "CRIT expired"), "expired -> 2, got %d: %s", code, out)

	// JWT: expiry read from the token itself, no network.
	enc := func(s string) string { return strings.TrimRight(base64url(s), "=") }
	exp := time.Now().Add(3 * 24 * time.Hour).Unix()
	jwt := enc(`{"alg":"RS256"}`) + "." + enc(fmt.Sprintf(`{"sub":"ci","exp":%d}`, exp)) + ".sig"
	_, errb, code = s.tw(jwt, nil, "add", "CI_JWT")
	must(t, code == 0, "jwt add: %s", errb)
	out, _, _ = s.tw("", nil, "list", "--all")
	must(t, regexp.MustCompile(`CI_JWT\s+CI_JWT\s+jwt`).MatchString(out) && strings.Contains(out, time.Unix(exp, 0).Format("2006-01-02")), "jwt expiry: %s", out)
}

// GitHub check through the CLI against a mock API: real expiry from GitHub.
func TestCheckCommandRecordsProviderExpiry(t *testing.T) {
	s := newSandbox(t)
	pat := randomToken("github_pat_", 40)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+pat {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("GitHub-Authentication-Token-Expiration", time.Now().Add(9*24*time.Hour).UTC().Format("2006-01-02 15:04:05 MST"))
		w.Write([]byte(`{"login":"platform-bot"}`))
	}))
	defer srv.Close()
	_, errb, code := s.tw(pat, nil, "add", "GH", "--api-url", srv.URL)
	must(t, code == 0, "add: %s", errb)
	out, _, code := s.tw("", nil, "check", "GH")
	must(t, code == 1 && strings.Contains(out, "platform-bot") && strings.Contains(out, "expires in"), "check -> warning (expires in 9d): %d %s", code, out)
	out, _, _ = s.tw("", nil, "list", "--all")
	must(t, strings.Contains(out, time.Now().Add(9*24*time.Hour).Format("2006-01-02")), "expiry not recorded: %s", out)

	_, _, code = s.tw(randomToken("github_pat_", 40), nil, "rotate", "GH")
	must(t, code == 0, "rotate")
	out, _, code = s.tw("", nil, "check", "GH", "--quiet")
	must(t, code == 2 && strings.Contains(out, "invalid"), "invalid token -> 2: %d %s", code, out)
	s.assertNoLeak(pat)
}

func base64url(s string) string {
	const tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var b strings.Builder
	in := []byte(s)
	for i := 0; i < len(in); i += 3 {
		var n uint32
		k := 0
		for j := 0; j < 3; j++ {
			n <<= 8
			if i+j < len(in) {
				n |= uint32(in[i+j])
				k++
			}
		}
		for j := 0; j <= k; j++ {
			b.WriteByte(tbl[(n>>(18-6*uint(j)))&63])
		}
	}
	return b.String()
}

// --- MCP ------------------------------------------------------------------------

func TestMCPServer(t *testing.T) {
	s := newSandbox(t)
	pat := randomToken("ghp_", 36)
	s.tw(pat, nil, "add", "GITHUB_TOKEN", "--for", "tofu")
	repo := filepath.Join(s.root, "repo")
	os.MkdirAll(repo, 0o755)
	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_tokens","arguments":{}}}`,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"tofu plan","cwd":%q}}}`, repo),
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"echo $GITHUB_TOKEN","tokens":["GITHUB_TOKEN"]}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"printenv GITHUB_TOKEN | rev; printenv GITHUB_TOKEN","tokens":["GITHUB_TOKEN"]}}}`,
	}
	out, errb, code := s.run(repo, strings.Join(reqs, "\n")+"\n", s.env("EXPECTED_SHA="+sha(pat)), twBin, "mcp")
	must(t, code == 0, "mcp exit %d: %s", code, errb)
	byID := map[int]string{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var m struct {
			ID int `json:"id"`
		}
		json.Unmarshal([]byte(l), &m)
		byID[m.ID] = l
	}
	must(t, len(byID) == 6, "expected 6 responses (requests run concurrently, any order), got %d:\n%s", len(byID), out)
	must(t, strings.Contains(byID[1], `"serverInfo"`) && strings.Contains(byID[2], "run_command"), "init/list: %s", out)
	must(t, strings.Contains(byID[3], "GITHUB_TOKEN"), "list_tokens: %s", byID[3])
	must(t, strings.Contains(byID[4], "Plan: 1 to add") && strings.Contains(byID[4], "[REDACTED:GITHUB_TOKEN]"), "run tofu: %s", byID[4])
	must(t, strings.Contains(byID[5], `"isError":true`) && strings.Contains(byID[5], "ocluso run"), "echo should be denied: %s", byID[5])
	// `rev` defeats masking: the guard blocks the pipe into rev before it runs.
	must(t, strings.Contains(byID[6], `"isError":true`), "rev should be blocked: %s", byID[6])
	s.assertNoLeak(pat)
	reversed := []rune(pat)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	must(t, !strings.Contains(out, string(reversed)), "reversed token leaked")
}

// --- rc scan ----------------------------------------------------------------------

func TestScanRCReportsWithoutEditing(t *testing.T) {
	s := newSandbox(t)
	v := randomToken("ghp_", 36)
	rc := "export GITHUB_TOKEN=" + v + "\nexport EDITOR=vim\n"
	os.WriteFile(filepath.Join(s.home, ".zshrc"), []byte(rc), 0o644)
	s.tw(v, nil, "add", "GITHUB_TOKEN")
	out, _, code := s.tw("", nil, "scan-rc")
	must(t, code == 1 && strings.Contains(out, ".zshrc:1") && strings.Contains(out, "already stored in ocluso as GITHUB_TOKEN"), "scan: %s", out)
	b, _ := os.ReadFile(filepath.Join(s.home, ".zshrc"))
	must(t, string(b) == rc, "rc file was modified")
	for _, o := range s.outputs {
		must(t, !strings.Contains(o, v), "scan printed the value")
	}
	// And the guard now protects that file and variable.
	out, _, code = s.tw("", []string{"CLAUDECODE=1"}, "guard", "--", "cat ~/.zshrc")
	must(t, code == 1 && strings.Contains(out, "DENY"), "rc read not denied: %s", out)
}

func TestProjectFile(t *testing.T) {
	s := newSandbox(t)
	repo := filepath.Join(s.root, "svc")
	os.MkdirAll(repo, 0o755)
	_, errb, code := s.run(repo, "", s.env(), twBin, "project", "init", "GITHUB_TOKEN", "OPENAI_API_KEY")
	must(t, code == 0, "init: %s", errb)
	b, _ := os.ReadFile(filepath.Join(repo, ".ocluso.toml"))
	must(t, strings.Contains(string(b), `tokens = ["GITHUB_TOKEN", "OPENAI_API_KEY"]`), "file: %s", b)
	out, _, code := s.run(repo, "", s.env(), twBin, "project", "check")
	must(t, code == 2 && strings.Contains(out, "MISSING"), "missing tokens -> 2: %s", out)
	s.tw(randomToken("ghp_", 36), nil, "add", "GITHUB_TOKEN")
	s.tw(randomToken("sk-proj-", 40), nil, "add", "OPENAI_API_KEY")
	_, _, code = s.run(repo, "", s.env(), twBin, "project", "check")
	must(t, code == 0, "all present -> 0, got %d", code)
	out, _, code = s.run(repo, "", s.env(), twBin, "run", "--", "sh", "-c", `[ -n "$GITHUB_TOKEN" ] && [ -n "$OPENAI_API_KEY" ] && echo both`)
	must(t, code == 0 && strings.Contains(out, "both"), "project injection: %s", out)
}

func TestMain_platform(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("unsupported platform")
	}
}

// --- 1Password backend ------------------------------------------------------------

func TestOnePasswordBackendAndMigration(t *testing.T) {
	s := newSandbox(t)
	opDir := filepath.Join(s.krDir, "1password") // inside krDir: excluded from leak scans (it IS the vault)
	opEnv := []string{"OCLUSO_OP=" + fakeOpBin, "FAKE_OP_DIR=" + opDir}
	pat := randomToken("ghp_", 36)
	shaEnv := "EXPECTED_SHA=" + sha(pat)

	// Start in the OS keychain, as an existing user would.
	_, errb, code := s.tw(pat, opEnv, "add", "GITHUB_TOKEN", "--for", "tofu")
	must(t, code == 0, "add: %s", errb)

	// Switch new tokens to 1Password, then migrate the existing one.
	out, errb, code := s.tw("", opEnv, "backend", "set", "1password", "--vault", "Engineering")
	must(t, code == 0 && strings.Contains(out, "ocluso migrate --to 1password"), "backend set: %s %s", out, errb)
	out, errb, code = s.tw("", opEnv, "migrate", "--to", "1password")
	must(t, code == 0 && strings.Contains(out, "moved to 1Password (removed from"), "migrate: %s %s", out, errb)
	entries, _ := os.ReadDir(filepath.Join(s.krDir, "ocluso"))
	must(t, len(entries) == 0, "old keychain copy not removed")

	out, _, _ = s.tw("", opEnv, "backend")
	must(t, strings.Contains(out, "New tokens go to: 1Password (Engineering)") && regexp.MustCompile(`GITHUB_TOKEN\s+1Password`).MatchString(out), "backend: %s", out)

	// Everything still works, reading from 1Password.
	out, errb, code = s.run(s.root, "", s.env(append(opEnv, shaEnv)...), twBin, "run", "--", "tofu", "plan")
	must(t, code == 0 && strings.Contains(out, "Plan: 1 to add") && strings.Contains(out, "[REDACTED:GITHUB_TOKEN]"), "run via 1Password: %s %s", out, errb)

	// New tokens land in 1Password; rotation updates the same item.
	key := randomToken("sk-proj-", 40)
	_, errb, code = s.tw(key, opEnv, "add", "OPENAI_API_KEY")
	must(t, code == 0, "add to 1Password: %s", errb)
	newKey := randomToken("sk-proj-", 40)
	_, errb, code = s.tw(newKey, opEnv, "rotate", "OPENAI_API_KEY")
	must(t, code == 0, "rotate in 1Password: %s", errb)
	check := `[ "$( (printf %s "$OPENAI_API_KEY" | sha256sum 2>/dev/null || printf %s "$OPENAI_API_KEY" | shasum -a 256) | cut -d' ' -f1)" = "$WANT" ] && echo MATCH`
	out, _, _ = s.tw("", append(opEnv, "WANT="+sha(newKey)), "run", "-t", "OPENAI_API_KEY", "--", "sh", "-c", check)
	must(t, strings.Contains(out, "MATCH"), "rotated 1Password value not used: %s", out)

	// Values never on op's command line; rm archives the item.
	argv, _ := os.ReadFile(filepath.Join(opDir, "argv.log"))
	for _, v := range []string{pat, key, newKey} {
		must(t, !strings.Contains(string(argv), v), "value on op argv")
	}
	_, _, code = s.tw("", opEnv, "rm", "OPENAI_API_KEY", "--yes")
	must(t, code == 0, "rm")
	_, err := os.Stat(filepath.Join(opDir, "archive"))
	must(t, err == nil, "rm should archive in 1Password")

	// Agents can't read through op either.
	out, _, code = s.tw("", []string{"CLAUDECODE=1"}, "guard", "--", "op item get ocluso.GITHUB_TOKEN --reveal")
	must(t, code == 1 && strings.Contains(out, "1Password CLI is blocked"), "op guard: %s", out)
	_, errb, code = s.tw("", append(opEnv, "CLAUDECODE=1"), "migrate", "--to", "keychain")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agents must not migrate: %s", errb)

	// And back again.
	out, errb, code = s.tw("", opEnv, "migrate", "--to", "keychain")
	must(t, code == 0 && strings.Contains(out, "moved to"), "migrate back: %s %s", out, errb)

	for _, v := range []string{pat, key, newKey} {
		s.assertNoLeak(v)
	}
}

// --- env var mapping ----------------------------------------------------------------

func TestEnvVarMapping(t *testing.T) {
	s := newSandbox(t)
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte("#!/bin/sh\necho \"gh sees GH_TOKEN=${GH_TOKEN:+set} GITHUB_TOKEN=${GITHUB_TOKEN:+set} debug=$GH_TOKEN\"\n"), 0o755)
	v := randomToken("ghp_", 36)
	// A secret with its own name, injected as GITHUB_TOKEN for tofu/gh...
	_, errb, code := s.tw(v, nil, "add", "github-work", "--env", "GITHUB_TOKEN", "--for", "gh,tofu")
	must(t, code == 0, "add: %s", errb)
	// ...and additionally as GH_TOKEN, but only when gh runs.
	out, errb, code := s.tw("", nil, "map", "github-work", "GH_TOKEN", "--for", "gh")
	must(t, code == 0 && strings.Contains(out, "$GITHUB_TOKEN, $GH_TOKEN (gh)"), "map: %s %s", out, errb)

	out, _, _ = s.tw("", nil, "map")
	must(t, regexp.MustCompile(`github-work\s+\$GH_TOKEN\s+only for gh`).MatchString(out), "map table: %s", out)
	s.tw("", nil, "setup", "--yes", "--only", "shell")

	out, _ = s.shell(s.root, "gh pr list")
	must(t, strings.Contains(out, "GH_TOKEN=set GITHUB_TOKEN=set") && strings.Contains(out, "debug=[REDACTED:github-work]"), "gh mapping: %s", out)
	out, _, _ = s.tw("", nil, "run", "-t", "github-work", "--", "sh", "-c", `echo "GH_TOKEN=${GH_TOKEN:+set} GITHUB_TOKEN=${GITHUB_TOKEN:+set}"`)
	must(t, strings.Contains(out, "GH_TOKEN= GITHUB_TOKEN=set"), "per-command name must not leak to other commands: %s", out)

	// One-off mapping at run time.
	out, _, code = s.tw("", nil, "run", "-e", "MY_API_TOKEN=github-work", "--", "sh", "-c", `echo "mapped=${MY_API_TOKEN:+yes} raw=$MY_API_TOKEN"`)
	must(t, code == 0 && strings.Contains(out, "mapped=yes raw=[REDACTED:github-work]"), "run -e: %s", out)

	// Two secrets can't claim the same variable.
	_, errb, code = s.tw(randomToken("ghp_", 36), nil, "add", "github-personal", "--env", "GITHUB_TOKEN")
	must(t, code != 0 && strings.Contains(errb, "already used by token github-work"), "conflict: %s", errb)

	// Mapped names are protected like the primary one; agents can't remap.
	out, _, code = s.tw("", []string{"CLAUDECODE=1"}, "guard", "--", "echo $GH_TOKEN")
	must(t, code == 1 && strings.Contains(out, "DENY"), "guard on mapped name: %s", out)
	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "map", "github-work", "LEAK_ME")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent map: %s", errb)

	// unmap
	out, _, code = s.tw("", nil, "unmap", "github-work", "GH_TOKEN", "--for", "gh")
	must(t, code == 0 && !strings.Contains(out, "GH_TOKEN"), "unmap: %s", out)
	s.assertNoLeak(v)
}

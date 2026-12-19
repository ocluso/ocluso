package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// One variable, three ways to set it: per variable, this Mac's choice for the
// folder (ocluso use) wins, then the trusted .ocluso.toml, then the key bound
// to the command everywhere (--for).
func TestVariableOrder(t *testing.T) {
	b := newEnvBox(t)
	global, fromFile, chosen := randomToken("glo_", 30), randomToken("fil_", 30), randomToken("cho_", 30)
	_, errb, code := b.tw(global, nil, "add", "GLOBAL_GH", "--env", "GITHUB_TOKEN", "--for", "hashes")
	must(t, code == 0, "add global: %s", errb)
	b.tw(fromFile, nil, "add", "TEAM_GH")
	b.tw(chosen, nil, "add", "MINE_GH")
	b.write(filepath.Join(b.repo, ".ocluso.toml"), "[env]\nGITHUB_TOKEN = \"TEAM_GH\"\n")
	gh := func(via ...string) string {
		t.Helper()
		out, errb, code := b.in(b.repo, nil, via...)
		must(t, code == 0, "%v: %s %s", via, out, errb)
		return out
	}
	for _, via := range [][]string{{"shim-exec", "hashes"}, {"run", "--", "hashes"}} {
		out := gh(via...)
		must(t, strings.Contains(out, "GITHUB_TOKEN="+h8(global)+" "), "untrusted file: the --for key (%v): %s", via, out)
	}
	_, errb, code = b.in(b.repo, nil, "trust", "--yes")
	must(t, code == 0, "trust: %s", errb)
	for _, via := range [][]string{{"shim-exec", "hashes"}, {"run", "--", "hashes"}} {
		out := gh(via...)
		must(t, strings.Contains(out, "GITHUB_TOKEN="+h8(fromFile)+" "), "trusted file beats --for (%v): %s", via, out)
	}
	_, errb, code = b.in(b.repo, nil, "use", "GITHUB_TOKEN=MINE_GH")
	must(t, code == 0, "use: %s", errb)
	for _, via := range [][]string{{"shim-exec", "hashes"}, {"run", "--", "hashes"}} {
		out := gh(via...)
		must(t, strings.Contains(out, "GITHUB_TOKEN="+h8(chosen)+" "), "use beats the file (%v): %s", via, out)
	}
	os.Remove(filepath.Join(b.repo, ".ocluso.toml"))
	out := gh("shim-exec", "hashes")
	must(t, strings.Contains(out, "GITHUB_TOKEN="+h8(chosen)+" "), "use beats --for: %s", out)
	for _, v := range []string{global, fromFile, chosen} {
		b.assertNoLeak(v)
	}
}

// A key kept to some folders (--only) is given there, under them and in their
// git worktrees, standing in for the key of every folder. Everywhere else it
// is refused, however it is asked for, and no other key steps in for it.
func TestOnlyKeyFolders(t *testing.T) {
	b := newEnvBox(t)
	global, mine := randomToken("glo_", 30), randomToken("min_", 30)
	gitEnv := b.env("GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@b", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@b")
	git := func(dir string, args ...string) {
		t.Helper()
		_, errb, code := b.run(dir, "", gitEnv, "git", args...)
		must(t, code == 0, "git %v: %s", args, errb)
	}
	git(b.repo, "init", "-q")
	git(b.repo, "commit", "-q", "--allow-empty", "-m", "x")
	wt := filepath.Join(b.root, "trees", "wt")
	os.MkdirAll(filepath.Dir(wt), 0o755)
	git(b.repo, "worktree", "add", "-q", wt)
	sub := filepath.Join(b.repo, "src", "deep")
	os.MkdirAll(sub, 0o755)
	other := filepath.Join(b.root, "work", "other")
	os.MkdirAll(other, 0o755)

	_, errb, code := b.tw(global, nil, "add", "GLOBAL_GH", "--env", "GITHUB_TOKEN", "--for", "hashes")
	must(t, code == 0, "add global: %s", errb)
	// Only a person chooses where a key may be used.
	_, errb, code = b.run(b.repo, mine, b.env("CLAUDECODE=1"), twBin, "add", "MINE_GH", "--env", "GITHUB_TOKEN", "--only", ".")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent chose folders: %s", errb)
	out, errb, code := b.run(b.repo, mine, b.env(), twBin, "add", "MINE_GH", "--env", "GITHUB_TOKEN", "--only", ".")
	must(t, code == 0 && strings.Contains(out, "where: only in "), "add --only: %s %s", out, errb)

	for _, dir := range []string{b.repo, sub, wt} {
		for _, via := range [][]string{{"shim-exec", "hashes"}, {"run", "--", "hashes"}, {"run", "-t", "GLOBAL_GH", "--", "hashes"}} {
			out, errb, code := b.in(dir, nil, via...)
			must(t, code == 0 && strings.Contains(out, "GITHUB_TOKEN="+h8(mine)+" "), "in %s, %v: the folder's key: %s %s", dir, via, out, errb)
		}
	}
	// Elsewhere the key for every folder is what the command gets, quietly.
	out, errb, code = b.in(other, nil, "shim-exec", "hashes")
	must(t, code == 0 && strings.Contains(out, "GITHUB_TOKEN="+h8(global)+" ") && !strings.Contains(errb, "MINE_GH"), "elsewhere: %s %s", out, errb)

	// Asked for by name elsewhere, it is refused and the command does not run.
	mark := filepath.Join(b.root, "ran")
	for _, via := range [][]string{{"run", "-t", "MINE_GH", "--", "hashes"}, {"run", "-e", "GITHUB_TOKEN=MINE_GH", "--", "hashes"}} {
		_, errb, code = b.in(other, []string{"PROBE_MARK=" + mark}, via...)
		must(t, code != 0 && strings.Contains(errb, "MINE_GH is kept to its folders") && strings.Contains(errb, "ocluso edit MINE_GH --only"), "%v elsewhere: %s", via, errb)
		_, err := os.Stat(mark)
		must(t, os.IsNotExist(err), "%v ran without its key", via)
	}
	_, errb, code = b.in(other, []string{"CLAUDECODE=1"}, "run", "-t", "MINE_GH", "--", "hashes")
	must(t, code != 0 && strings.Contains(errb, "Ask the user") && !strings.Contains(errb, "ocluso edit"), "agent elsewhere: %s", errb)
	// Nor can this folder choose it.
	_, errb, code = b.in(other, nil, "use", "GITHUB_TOKEN=MINE_GH")
	must(t, code != 0 && strings.Contains(errb, "kept to other folders"), "use elsewhere: %s", errb)

	// A trusted project elsewhere that asks for it gets neither it nor the
	// other key in its place, nor what the shell had.
	b.write(filepath.Join(other, ".ocluso.toml"), "[env]\nGITHUB_TOKEN = \"MINE_GH\"\n")
	_, errb, code = b.in(other, nil, "trust", "--yes")
	must(t, code == 0, "trust: %s", errb)
	out, errb, code = b.in(other, []string{"GITHUB_TOKEN=from-the-shell"}, "shim-exec", "hashes")
	must(t, code == 0 && strings.Contains(out, "GITHUB_TOKEN= ") && strings.Contains(errb, "MINE_GH is kept to its folders"), "no fallback: %s %s", out, errb)
	_, errb, code = b.in(other, nil, "run", "--", "hashes")
	must(t, code != 0 && strings.Contains(errb, "MINE_GH is kept to its folders"), "run in the project elsewhere: %s", errb)
	os.Remove(filepath.Join(other, ".ocluso.toml"))

	// Bound to a command, with no other key: refused there, the variable cleared.
	_, errb, code = b.tw("", nil, "edit", "GLOBAL_GH", "--for", "")
	must(t, code == 0, "unbind: %s", errb)
	_, errb, code = b.tw("", nil, "edit", "MINE_GH", "--for", "hashes")
	must(t, code == 0, "bind: %s", errb)
	out, errb, code = b.in(other, []string{"GITHUB_TOKEN=from-the-shell"}, "shim-exec", "hashes")
	must(t, code == 0 && strings.Contains(out, "GITHUB_TOKEN= ") && strings.Contains(errb, "MINE_GH is kept to its folders"), "bound elsewhere: %s %s", out, errb)
	out, _, _ = b.in(b.repo, nil, "shim-exec", "hashes")
	must(t, strings.Contains(out, "GITHUB_TOKEN="+h8(mine)+" "), "bound in its folder: %s", out)
	// A program that works in another folder (npm --prefix) is judged there.
	os.WriteFile(filepath.Join(b.fakebin, "npm"), []byte(hashesStandIn), 0o755)
	b.tw("", nil, "edit", "MINE_GH", "--for", "npm")
	out, errb, _ = b.in(b.repo, nil, "shim-exec", "npm", "--prefix", other, "test")
	must(t, !strings.Contains(out, "GITHUB_TOKEN="+h8(mine)), "npm --prefix elsewhere got the key: %s %s", out, errb)

	// Agents can't change where it goes; a person can.
	_, errb, code = b.tw("", []string{"CLAUDECODE=1"}, "edit", "MINE_GH", "--only", other)
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent edit: %s", errb)
	out, errb, code = b.tw("", nil, "edit", "MINE_GH", "--only", b.repo+","+other)
	must(t, code == 0 && strings.Contains(out, "where: only in "), "edit --only: %s %s", out, errb)
	out, _, code = b.in(other, nil, "run", "-t", "MINE_GH", "--", "hashes")
	must(t, code == 0 && strings.Contains(out, "GITHUB_TOKEN="+h8(mine)+" "), "added folder: %s", out)
	// For every folder it would meet the other key's variable.
	_, errb, code = b.tw("", nil, "edit", "MINE_GH", "--everywhere")
	must(t, code != 0 && strings.Contains(errb, "already used by token GLOBAL_GH"), "--everywhere with a clash: %s", errb)
	_, errb, code = b.tw("", nil, "edit", "MINE_GH", "--elsewhere", "sometimes")
	must(t, code != 0, "bad --elsewhere: %s", errb)

	// Checking it with its provider is not using it in a folder.
	out, errb, _ = b.in(other, nil, "check", "MINE_GH")
	must(t, !strings.Contains(out+errb, "kept to"), "check elsewhere: %s %s", out, errb)

	out, _, _ = b.tw("", nil, "log", "--json", "-n", "200")
	must(t, strings.Contains(strings.ReplaceAll(out, `": "`, `":"`), `"event":"denied"`) && strings.Contains(out, "kept to other folders: "), "the refusal is logged: %s", out)
	for _, v := range []string{global, mine} {
		b.assertNoLeak(v)
	}
}

// An MCP client is refused a key kept to other folders than its cwd.
func TestOnlyKeyMCP(t *testing.T) {
	s := newSandbox(t)
	mine := randomToken("min_", 30)
	repo, other := filepath.Join(s.root, "repo"), filepath.Join(s.root, "other")
	os.MkdirAll(repo, 0o755)
	os.MkdirAll(other, 0o755)
	_, errb, code := s.run(repo, mine, s.env(), twBin, "add", "MINE_GH", "--only", ".")
	must(t, code == 0, "add: %s", errb)
	os.WriteFile(filepath.Join(s.fakebin, "hashes"), []byte(hashesStandIn), 0o755)
	c := startMCP(t, s)
	c.call(1, "run_command", map[string]any{"command": "hashes", "env": map[string]string{"GITHUB_TOKEN": "MINE_GH"}, "cwd": other})
	res, isErr := c.structured(1, 10*time.Second)
	must(t, (isErr || fmt.Sprint(res["exit_code"]) != "0") && strings.Contains(fmt.Sprint(res), "kept to its folders"), "elsewhere through MCP: %v", res)
	must(t, !strings.Contains(fmt.Sprint(res), h8(mine)), "MCP gave the key elsewhere: %v", res)
	c.call(2, "run_command", map[string]any{"command": "hashes", "env": map[string]string{"GITHUB_TOKEN": "MINE_GH"}, "cwd": repo})
	res, _ = c.structured(2, 10*time.Second)
	must(t, strings.Contains(fmt.Sprint(res), "GITHUB_TOKEN="+h8(mine)), "MCP in its folder: %v", res)
	s.assertNoLeak(mine)
}

// --elsewhere touch-id: outside its folders the key asks each time, never
// for a while, and never an agent.
func TestOnlyKeyElsewhereTouchID(t *testing.T) {
	b := newTouchBox(t)
	mine := randomToken("min_", 30)
	repo, other := filepath.Join(b.root, "repo"), filepath.Join(b.root, "other")
	os.MkdirAll(repo, 0o755)
	os.MkdirAll(other, 0o755)
	_, errb, code := b.run(repo, mine, b.sandbox.env(b.env...), twBin, "add", "MINE_GH", "--only", ".", "--elsewhere", "touch-id")
	must(t, code == 0, "add: %s", errb)
	in := func(dir string, extra []string, args ...string) (string, int) {
		t.Helper()
		out, errb, code := b.run(dir, "", b.sandbox.env(append(extra, b.env...)...), twBin, args...)
		return out + errb, code
	}
	check := `[ -n "$MINE_GH" ] && echo GOT`
	out, code := in(repo, nil, "run", "-t", "MINE_GH", "--", "sh", "-c", check)
	must(t, code == 0 && strings.Contains(out, "GOT") && len(b.prompts()) == 0, "its folder asks nothing: %s", out)

	b.person("yes")
	os.WriteFile(filepath.Join(b.mac, "for"), []byte("long"), 0o600) // the person would keep it open if offered
	for i := 0; i < 2; i++ {
		out, code = in(other, nil, "run", "-t", "MINE_GH", "--", "sh", "-c", check)
		p := b.prompts()
		must(t, code == 0 && strings.Contains(out, "GOT") && len(p) == 1 && strings.Contains(p[0], "kept to other folders"), "run %d elsewhere asks once: %s %v", i, out, p)
	}
	b.person("cancelled")
	out, code = in(other, nil, "run", "-t", "MINE_GH", "--", "sh", "-c", check)
	must(t, code != 0 && !strings.Contains(out, "GOT"), "declined: %s", out)
	b.prompts()
	b.person("yes")
	out, code = in(other, []string{"CLAUDECODE=1"}, "run", "-t", "MINE_GH", "--", "sh", "-c", check)
	must(t, code != 0 && strings.Contains(out, "not offered to AI agents") && len(b.prompts()) == 0, "agent elsewhere: %s", out)

	// A Touch ID key kept to folders asks once elsewhere, with its own prompt.
	b.do("", "edit", "MINE_GH", "--touch-id")
	b.prompts()
	out, code = in(repo, nil, "run", "-t", "MINE_GH", "--", "sh", "-c", check)
	must(t, code == 0 && strings.Contains(out, "GOT"), "touch key in its folder: %s", out)
	b.prompts()
	// In its folder the person may keep it open for a while; that window
	// doesn't answer for elsewhere, and no new one is opened there.
	before, _ := b.do("", "log", "--json", "-n", "200")
	for i := 0; i < 2; i++ {
		out, code = in(other, nil, "run", "-t", "MINE_GH", "--", "sh", "-c", check)
		p := b.prompts()
		must(t, code == 0 && strings.Contains(out, "GOT") && len(p) == 1, "touch key elsewhere, run %d: %s %v", i, out, p)
	}
	after, _ := b.do("", "log", "--json", "-n", "200")
	must(t, strings.Count(after, "open in ") == strings.Count(before, "open in "), "a window was opened elsewhere: %s", after)
	b.assertNoLeak(mine)
}

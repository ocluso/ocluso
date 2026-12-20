package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Phase 2 of the rules: they act. Rules files here are never applied, so
// they count as written.

// rulesBox is a timed box with a fake gh and git that say whether they got
// API_KEY, and a rules file.
type rulesBox struct {
	*timedBox
}

func newRulesBox(t *testing.T) *rulesBox {
	x, _, _ := newTimedBox(t)
	for _, p := range []string{"gh", "git", "aws"} {
		os.WriteFile(filepath.Join(x.sandbox.fakebin, p), []byte("#!/bin/sh\n[ -n \"$API_KEY\" ] && echo \"GOT $*\"\nexit 0\n"), 0o755)
	}
	return &rulesBox{x}
}

func (x *rulesBox) rules(src string) {
	x.t.Helper()
	must(x.t, os.WriteFile(filepath.Join(x.conf, "rules.toml"), []byte(src), 0o600) == nil, "write rules")
}

// with runs CMD with API_KEY in dir as whoever env says.
func (x *rulesBox) with(dir string, env []string, cmd ...string) (string, bool) {
	x.t.Helper()
	args := append([]string{"run", "-t", "API_KEY", "--"}, cmd...)
	out, errb, _ := x.run(dir, "", x.sandbox.env(append(append([]string{}, x.env...), env...)...), twBin, args...)
	return out + errb, strings.Contains(out, "GOT")
}

func (x *rulesBox) logOf(event string) string {
	out, _ := x.do("", "log", "--json", "--event", event)
	return out
}

func TestRulesAct(t *testing.T) {
	x := newRulesBox(t)
	x.rules(`watch = false
[key.API_KEY]
read    = "allow"
write   = "touch-id 1h"
admin   = "deny"
unknown = "touch-id each"

[key.API_KEY.agents]
write = "deny"

[[rule]]
keys = ["API_KEY"]
command = "gh issue *"
decision = "notify"
`)
	// Read: allowed, nobody asked.
	out, got := x.with(x.proj, nil, "gh", "pr", "list")
	must(t, got && len(x.prompts()) == 0, "read: %s", out)

	// Admin: refused, with the rule named, and logged.
	out, got = x.with(x.proj, nil, "gh", "secret", "set", "X")
	must(t, !got && strings.Contains(out, "API_KEY was not used") && strings.Contains(out, "key.API_KEY.admin"), "admin: %s", out)
	must(t, strings.Contains(x.logOf("denied"), "rules: "), "no denied entry: %s", x.logOf("denied"))

	// Write: asks once, then the window holds for this terminal; it doesn't open admin.
	out, got = x.with(x.proj, nil, "gh", "pr", "create", "--title", "x")
	p := x.prompts()
	must(t, got && len(p) == 1 && strings.Contains(p[0], "API_KEY") && strings.Contains(p[0], "change something: gh pr create"), "write asked: %s %q", out, p)
	out, got = x.with(x.proj, nil, "gh", "pr", "edit", "1", "--title", "y")
	must(t, got && len(x.prompts()) == 0, "the write window didn't hold: %s", out)
	_, got = x.with(x.proj, nil, "gh", "release", "create", "v1")
	must(t, !got, "a write window opened admin")
	must(t, strings.Contains(x.logOf("unlock"), "open for write actions until"), "no window in the log: %s", x.logOf("unlock"))

	// What ocluso can't sort asks every time.
	for i := range 2 {
		out, got = x.with(x.proj, nil, "sh", "-c", "echo GOT")
		must(t, got && len(x.prompts()) == 1, "unknown, use %d: %s", i, out)
	}

	// Declined: refused, and said so.
	x.person("cancelled")
	out, got = x.with(x.proj, nil, "sh", "-c", "echo GOT")
	must(t, !got && strings.Contains(out, "it was not given"), "declined: %s", out)
	x.prompts()
	x.person("yes")

	// An AI agent's write: refused by the agents' rule, with no question.
	out, got = x.with(x.proj, claude1, "gh", "pr", "create", "--title", "x")
	must(t, !got && strings.Contains(out, "agents.write") && strings.Contains(out, "Don't retry") && len(x.prompts()) == 0, "agent write: %s", out)

	// Over SSH a rule that asks refuses.
	out, got = x.with(x.proj, []string{"SSH_CONNECTION=10.0.0.1 22 10.0.0.2 22"}, "gh", "pr", "merge", "1")
	must(t, !got && strings.Contains(out, "over SSH") && len(x.prompts()) == 0, "ssh: %s", out)

	// Notify: allowed, and an alert of kind rule.
	out, got = x.with(x.proj, nil, "gh", "issue", "list")
	must(t, got && len(x.prompts()) == 0, "notify refused or asked: %s", out)
	al, _ := x.do("", "alerts", "--json")
	must(t, strings.Contains(al, `"kind":"rule"`) || strings.Contains(al, `"kind": "rule"`), "no rule alert: %s", al)

	// suggest drafts rules from the log, and changes nothing.
	out, _ = x.do("", "rules", "suggest")
	must(t, strings.Contains(out, "[key.API_KEY]") && strings.Contains(out, "read    = \"allow\"") && strings.Contains(out, "Nothing was changed"), "suggest: %s", out)

	// A broken file stops keys until it is fixed.
	x.rules("watch = false\n[key.API_KEY]\nread = \"maybe\"\n")
	out, got = x.with(x.proj, nil, "gh", "pr", "list")
	must(t, !got && strings.Contains(out, "can't be read") && strings.Contains(out, "line 3"), "broken file: %s", out)

	// rules test says it, and runs nothing.
	x.rules("watch = false\n[key.API_KEY]\nadmin = \"deny\"\n")
	out, _ = x.do("", "rules", "test", "--", "gh", "secret", "set", "X")
	must(t, strings.Contains(out, "API_KEY: deny") && !strings.Contains(out, "Watch mode"), "test: %s", out)
}

// londonAt is a fake /etc/localtime for London.
func londonAt(t *testing.T, name string) string {
	t.Helper()
	for _, d := range []string{"/var/db/timezone/zoneinfo", "/usr/share/zoneinfo"} {
		if _, err := os.Stat(filepath.Join(d, name)); err == nil {
			link := filepath.Join(t.TempDir(), "localtime")
			must(t, os.Symlink(filepath.Join(d, name), link) == nil, "link")
			return link
		}
	}
	t.Skip("no zoneinfo")
	return ""
}

func TestRulesWhen(t *testing.T) {
	x := newRulesBox(t)
	london := londonAt(t, "Europe/London")
	x.env = append(x.env, "OCLUSO_TEST_LOCALTIME="+london, "OCLUSO_TEST_UPTIME=100s")
	x.rules(`watch = false
[[rule]]
keys = ["API_KEY"]
who = "agents"
when = "weekends"
decision = "deny"

[key.API_KEY]
write = "touch-id 1h"

[[rule]]
keys = ["API_KEY"]
class = "write"
when = "Mon-Fri 18:00-19:00"
decision = "deny"
`)
	// Sunday 23:30 in London is Monday 08:30 in Tokyo. TZ must not open it.
	sunday := []string{"OCLUSO_TEST_NOW=2027-01-10T23:30:00Z", "TZ=Asia/Tokyo"}
	out, got := x.with(x.proj, append(sunday, claude1...), "gh", "pr", "list")
	must(t, !got && strings.Contains(out, "closed to AI agents at weekends") && strings.Contains(out, "opens again tomorrow 00:00 (Europe/London)"), "weekend with TZ: %s", out)
	out, got = x.with(x.proj, sunday, "gh", "pr", "list")
	must(t, got, "a person was held by an agents rule: %s", out)

	// A window opened at 17:30 for an hour ends at 18:00, when writes close.
	friday := []string{"OCLUSO_TEST_NOW=2027-01-08T17:30:00Z", "OCLUSO_TEST_UPTIME=200s"}
	out, got = x.with(x.proj, friday, "gh", "pr", "create", "--title", "x")
	must(t, got && len(x.prompts()) == 1, "17:30 write: %s", out)
	must(t, strings.Contains(x.logOf("unlock"), "until 18:00"), "the window was not cut at 18:00: %s", x.logOf("unlock"))
	out, got = x.with(x.proj, []string{"OCLUSO_TEST_NOW=2027-01-08T18:10:00Z", "OCLUSO_TEST_UPTIME=2600s"}, "gh", "pr", "create", "--title", "x")
	must(t, !got && strings.Contains(out, "opens again 19:00 (Europe/London)"), "18:10 write: %s", out)

	// The clock is checked where time rules are: a jump and a new zone are logged.
	x.with(x.proj, []string{"OCLUSO_TEST_NOW=2027-01-08T19:10:00Z", "OCLUSO_TEST_UPTIME=2700s"}, "gh", "pr", "create")
	clock := x.logOf("clock")
	must(t, strings.Contains(clock, "the clock jumped by"), "no jump logged: %s", clock)
	tokyo := londonAt(t, "Asia/Tokyo")
	x.with(x.proj, []string{"OCLUSO_TEST_LOCALTIME=" + tokyo, "OCLUSO_TEST_NOW=2027-01-08T19:10:30Z", "OCLUSO_TEST_UPTIME=2730s"}, "gh", "pr", "create")
	clock = x.logOf("clock")
	must(t, strings.Contains(clock, "time zone changed from Europe/London to Asia/Tokyo"), "no zone change logged: %s", clock)
}

func TestRulesRate(t *testing.T) {
	x := newRulesBox(t)
	x.rules(`watch = false
[[rule]]
who = "agents"
action = "clone"
rate = "2 repos / 10m"
decision = "deny"
then = "pause"
`)
	at := func(min string) string { return "OCLUSO_TEST_NOW=2027-01-08T12:" + min + ":00Z" }
	clone := func(env []string, when, url string) (string, bool) {
		return x.with(x.home, append(append([]string{}, env...), at(when)), "git", "clone", url)
	}
	for i, u := range []string{"https://github.com/o/a", "git@github.com:o/b.git", "https://github.com/O/A.git"} {
		out, got := clone(claude1, "00", u)
		must(t, got, "clone %d refused: %s", i, out)
	}
	out, got := clone(claude1, "01", "https://github.com/o/c")
	must(t, !got && strings.Contains(out, "after 2 repos / 10m"), "the 3rd repository passed: %s", out)
	// The conversation is paused, the other is not, and they count apart.
	out, got = x.with(x.home, append(append([]string{}, claude1...), at("02")), "gh", "pr", "list")
	must(t, !got && strings.Contains(out, "paused"), "conversation not paused: %s", out)
	out, got = clone(claude2, "02", "https://github.com/o/c")
	must(t, got, "the other conversation was counted or paused: %s", out)
	// A person is never counted.
	for _, u := range []string{"https://github.com/o/x", "https://github.com/o/y", "https://github.com/o/z"} {
		out, got = clone(nil, "03", u)
		must(t, got, "a person was counted: %s", out)
	}
	// An address that can't be read counts as a new repository.
	clone(claude2, "04", "/some/local/path")
	out, got = clone(claude2, "04", "/another")
	must(t, !got, "unreadable addresses didn't count: %s", out)
	// After the window a clone passes.
	x.do("", "resume", "--all")
	out, got = clone(claude1, "30", "https://github.com/o/d")
	must(t, got, "after the window: %s", out)
}

func TestConversationKeepsToProject(t *testing.T) {
	x := newRulesBox(t)
	acme, api := filepath.Join(x.home, "acme"), filepath.Join(x.home, "api")
	for _, d := range []string{filepath.Join(acme, ".git", "worktrees", "wt"), filepath.Join(api, ".git")} {
		os.MkdirAll(d, 0o755)
	}
	wt := filepath.Join(x.home, "elsewhere", "acme-wt") // a worktree of acme, in another folder
	os.MkdirAll(wt, 0o755)
	os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+filepath.Join(acme, ".git", "worktrees", "wt")+"\n"), 0o644)
	os.WriteFile(filepath.Join(api, ".ocluso.toml"), []byte("tokens = [\"API_KEY\"]\n"), 0o644)
	out, errb, code := x.run(api, "", x.sandbox.env(x.env...), twBin, "trust", "--yes")
	must(t, code == 0, "trust: %s %s", out, errb)

	start := func(env []string, cwd string) {
		id := strings.TrimPrefix(env[1], "CLAUDE_CODE_SESSION_ID=")
		in := `{"session_id":"` + id + `","cwd":"` + cwd + `"}`
		_, errb, code := x.run(cwd, in, x.sandbox.env(append(append([]string{}, x.env...), env...)...), twBin, "hook", "claude-session-start")
		must(t, code == 0, "hook: %s", errb)
	}
	start(claude1, acme)
	// In its own project nothing asks; in api, the key of api asks (the default).
	out, got := x.with(acme, claude1, "sh", "-c", "echo GOT")
	must(t, got && len(x.prompts()) == 0, "own project: %s", out)
	out, got = x.with(api, claude1, "sh", "-c", "echo GOT")
	p := x.prompts()
	must(t, got && len(p) == 1 && strings.Contains(p[0], "started in ~/acme"), "ask: %s %q", out, p)
	// People are never asked.
	out, got = x.with(api, nil, "sh", "-c", "echo GOT")
	must(t, got && len(x.prompts()) == 0, "a person was asked: %s", out)
	// Refuse, and off.
	x.rules("project = \"refuse\"\n")
	x.do("", "lock")
	out, got = x.with(api, claude1, "sh", "-c", "echo GOT")
	must(t, !got && strings.Contains(out, "belongs to ~/api") && strings.Contains(out, "started in ~/acme") && len(x.prompts()) == 0, "refuse: %s", out)
	x.rules("project = \"off\"\n")
	out, got = x.with(api, claude1, "sh", "-c", "echo GOT")
	must(t, got && len(x.prompts()) == 0, "off: %s", out)
	// A worktree of acme counts as acme: no question there for acme's conversation.
	x.rules("project = \"refuse\"\n")
	os.WriteFile(filepath.Join(acme, ".ocluso.toml"), []byte("tokens = [\"API_KEY\"]\n"), 0o644)
	x.run(acme, "", x.sandbox.env(x.env...), twBin, "trust", "--yes")
	start(claude2, wt)
	out, got = x.with(acme, claude2, "sh", "-c", "echo GOT")
	must(t, got, "a worktree's conversation was kept out of its repository: %s", out)
	// A conversation from /tmp gets no project's keys.
	tmpConv := []string{"CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=33333333-cccc-4ccc-8ccc-333333333333"}
	start(tmpConv, "/tmp")
	out, got = x.with(api, tmpConv, "sh", "-c", "echo GOT")
	must(t, !got && strings.Contains(out, "outside any project"), "/tmp conversation: %s", out)
	// A key for every project is not held.
	plain := randomToken("p_", 30)
	x.do(plain, "add", "EVERYWHERE")
	args := []string{"run", "-t", "EVERYWHERE", "--", "sh", "-c", `[ -n "$EVERYWHERE" ] && echo GOT`}
	out, errb, _ = x.run(api, "", x.sandbox.env(append(append([]string{}, x.env...), tmpConv...)...), twBin, args...)
	must(t, strings.Contains(out, "GOT"), "a key for every project was held: %s %s", out, errb)
}

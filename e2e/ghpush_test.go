package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fakeGitHub answers /user like GitHub: the scopes of a classic key in
// X-OAuth-Scopes, none for a fine-grained one.
func fakeGitHub(t *testing.T, scopes map[string]string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := scopes[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		if !ok {
			w.WriteHeader(401)
			return
		}
		if s != "-" {
			w.Header().Set("X-OAuth-Scopes", s)
		}
		w.Write([]byte(`{"login":"me"}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (x *timedBox) keyEvery(name string) string {
	x.t.Helper()
	js, _, _ := x.run(x.home, "", x.sandbox.env(x.env...), twBin, "lock", "--list", "--json")
	var l struct{ Keys map[string]string }
	must(x.t, json.Unmarshal([]byte(js), &l) == nil, "lock --list: %s", js)
	return l.Keys[name]
}

// ghWith runs gh with the key through ocluso, as whoever env says, and
// reports whether gh got it. The fake gh only says so.
func (x *timedBox) ghWith(key string, env []string, args ...string) (string, bool) {
	x.t.Helper()
	gh := filepath.Join(x.fakebin, "gh")
	if _, err := os.Stat(gh); err != nil {
		os.WriteFile(gh, []byte("#!/bin/sh\n[ -n \"$"+key+"\" ] && echo GOT\n"), 0o755)
	}
	out, errb, _ := x.run(x.other, "", x.sandbox.env(append(append([]string{}, x.env...), env...)...), twBin, append([]string{"run", "-t", key, "--", "gh"}, args...)...)
	return out + errb, strings.Contains(out, "GOT")
}

func (x *timedBox) askToPush(name string) bool {
	x.t.Helper()
	js, _, _ := x.run(x.home, "", x.sandbox.env(x.env...), twBin, "list", "--json")
	return strings.Contains(js, `"name": "`+name+`"`) && regexp.MustCompile(`"name": "`+name+`"[^}]*"ask_to_push": true`).MatchString(js)
}

// A GitHub key typed into add that can push stays where it is. Reads go
// through; a change, or what ocluso can't sort, asks once an hour; admin
// actions every time.
func TestGitHubPushKeyTyped(t *testing.T) {
	x, _, _ := newTimedBox(t)
	x.person("yes")
	pat := randomToken("github_pat_", 60)
	out, code := x.typed(pat, "add", "GITHUB_TOKEN", "--for", "gh,tofu")
	must(t, code == 0 && x.stored("ocluso", "GITHUB_TOKEN") && !x.stored("ocluso-touch-id", "GITHUB_TOKEN") && x.askToPush("GITHUB_TOKEN"), "not kept with ocluso's rules: %d %s", code, out)
	must(t, strings.Contains(out, "fine-grained") && strings.Contains(out, "rules for GitHub keys") && strings.Contains(out, "--no-ask-to-push") &&
		strings.Contains(out, "--read-only") && strings.Contains(out, "github-app://") && strings.Contains(out, "tofu does with it"), "the note: %s", out)
	must(t, len(x.prompts()) == 0, "add asked for Touch ID")

	for i, c := range []struct {
		args []string
		env  []string
		asks int
	}{
		{[]string{"pr", "list"}, nil, 0},
		{[]string{"pr", "create"}, nil, 1},
		{[]string{"pr", "merge", "1"}, nil, 0}, // the same window
		{[]string{"pr", "list"}, nil, 0},
		{[]string{"secret", "set", "X"}, nil, 1},
		{[]string{"secret", "set", "X"}, nil, 1}, // admin: every time
		{[]string{"pr", "create"}, claude1, 1},   // an agent's own window
		{[]string{"pr", "create"}, claude1, 0},
		{[]string{"pr", "list"}, claude2, 0},
	} {
		out, got := x.ghWith("GITHUB_TOKEN", c.env, c.args...)
		must(t, got, "%d gh %v: %s", i, c.args, out)
		must(t, len(x.prompts()) == c.asks, "%d gh %v asked a different number of times than %d", i, c.args, c.asks)
	}
	os.WriteFile(filepath.Join(x.mac, "screen"), []byte("locked"), 0o600)
	time.Sleep(500 * time.Millisecond)
	os.Remove(filepath.Join(x.mac, "screen"))
	_, got := x.ghWith("GITHUB_TOKEN", nil, "pr", "create")
	must(t, got && len(x.prompts()) == 1, "open after the screen locked")

	// A program ocluso can't sort (here sh) asks once per window too, not at every run.
	x.do("", "lock")
	for i, want := range []int{1, 0, 0} {
		out, got := x.uses(x.other, nil, "GITHUB_TOKEN")
		must(t, got && len(x.prompts()) == want, "unsorted %d: %s", i, out)
	}

	// A no refuses, and over SSH a change is refused at once.
	x.do("", "lock")
	x.person("cancelled")
	out, got = x.ghWith("GITHUB_TOKEN", nil, "pr", "create")
	must(t, !got && len(x.prompts()) == 1, "declined, and still got it: %s", out)
	x.person("yes")
	ssh := []string{"SSH_CONNECTION=10.0.0.1 50000 10.0.0.2 22"}
	_, got = x.ghWith("GITHUB_TOKEN", ssh, "pr", "list")
	must(t, got && len(x.prompts()) == 0, "a read over SSH")
	out, got = x.ghWith("GITHUB_TOKEN", ssh, "pr", "create")
	must(t, !got && len(x.prompts()) == 0 && strings.Contains(out, "SSH"), "a change over SSH: %s", out)

	// The user's rules in watch mode don't switch ocluso's off.
	out, code = x.do("", "rules", "init")
	must(t, code == 0, "%s", out)
	x.do("", "lock")
	_, got = x.ghWith("GITHUB_TOKEN", nil, "pr", "create")
	must(t, got && len(x.prompts()) == 1, "watch mode turned ocluso's rules off")
	out, _ = x.do("", "rules", "test", "-t", "GITHUB_TOKEN", "--", "git", "push")
	must(t, strings.Contains(out, "touch-id 1h") && strings.Contains(out, "rules for GitHub keys"), "rules test: %s", out)
	os.Remove(filepath.Join(x.conf, "rules.toml"))

	// Off for this key, by a person only.
	_, code = x.agent("edit", "GITHUB_TOKEN", "--no-ask-to-push")
	must(t, code != 0 && x.askToPush("GITHUB_TOKEN"), "an agent switched it off")
	out, code = x.do("", "edit", "GITHUB_TOKEN", "--read-only")
	must(t, code == 0, "%s", out)
	x.do("", "lock")
	_, got = x.ghWith("GITHUB_TOKEN", nil, "pr", "create")
	must(t, got && len(x.prompts()) == 0, "--read-only must leave it alone")

	// An App's token and a read-only key are left alone; a name that says admin asks at every use, behind Touch ID.
	for name, args := range map[string][]string{
		"GH_READER": {randomToken("github_pat_", 60), "--read-only"},
		"GH_APP":    {randomToken("ghs_", 36)},
	} {
		out, code = x.typed(args[0], append([]string{"add", name}, args[1:]...)...)
		must(t, code == 0 && x.stored("ocluso", name) && !x.askToPush(name) && !strings.Contains(out, "sensitive") && len(x.prompts()) == 0, "%s: %s", name, out)
	}
	out, code = x.typed(randomToken("ghp_", 36), "add", "GH_ADMIN")
	must(t, code == 0 && x.stored("ocluso-touch-id", "GH_ADMIN") && !x.askToPush("GH_ADMIN") && x.keyEvery("GH_ADMIN") == "", "admin keys ask at every use: %s", out)
	x.prompts()

	// From a pipe nothing changes: a hint.
	out, code = x.do(randomToken("ghp_", 36), "add", "GH_PIPED")
	must(t, code == 0 && x.stored("ocluso", "GH_PIPED") && !x.askToPush("GH_PIPED") && strings.Contains(out, "ocluso protect GH_PIPED") && len(x.prompts()) == 0, "pipe: %s", out)
	x.assertNoLeak(pat)
}

// Keys stored already are only offered, by `ocluso protect`, with what
// GitHub said at the last check. Protecting them asks nothing.
func TestGitHubPushKeysProtect(t *testing.T) {
	x, _, _ := newTimedBox(t)
	pusher, reader, fine := randomToken("ghp_", 36), randomToken("ghp_", 36), randomToken("github_pat_", 60)
	srv := fakeGitHub(t, map[string]string{pusher: "gist, read:org, read:packages, repo, workflow", reader: "read:org, gist", fine: "-"})
	for name, v := range map[string]string{"GH_PUSH": pusher, "GH_READ": reader, "GH_FINE": fine} {
		out, code := x.do(v, "add", name, "--api-url", srv.URL)
		must(t, code == 0 && x.stored("ocluso", name), "%s: %s", name, out)
		out, _ = x.do("", "check", name)
		must(t, strings.Contains(out, "me"), "check %s: %s", name, out)
	}
	before, _ := os.ReadFile(filepath.Join(x.conf, "tokens.json"))
	out, code := x.do("", "protect")
	must(t, code != 0 && strings.Contains(out, "GH_PUSH") && strings.Contains(out, "push code and change workflows") && strings.Contains(out, "reads go through") &&
		strings.Contains(out, "GH_FINE") && strings.Contains(out, "fine-grained") && !strings.Contains(out, "GH_READ"), "protect must offer: %d %s", code, out)
	after, _ := os.ReadFile(filepath.Join(x.conf, "tokens.json"))
	must(t, string(before) == string(after) && !x.askToPush("GH_PUSH"), "changed without a yes")
	out, _ = x.do("", "doctor")
	must(t, strings.Contains(out, "ocluso protect"), "doctor: %s", out)
	_, got := x.ghWith("GH_PUSH", nil, "pr", "create")
	must(t, got && len(x.prompts()) == 0, "asked before it was protected")

	// Read-only by the user's word: left alone from then on.
	out, code = x.do("", "edit", "GH_FINE", "--read-only")
	must(t, code == 0, "%s", out)
	_, code = x.agent("edit", "GH_PUSH", "--read-only")
	must(t, code != 0, "an agent marked a key read-only")
	js, _ := x.do("", "protect", "--json")
	var list struct {
		Keys []struct{ Name, How, Every, Why string }
	}
	must(t, json.Unmarshal([]byte(js), &list) == nil && len(list.Keys) == 1 && list.Keys[0].Name == "GH_PUSH" && list.Keys[0].How == "ask-to-push" && list.Keys[0].Every == "", "json: %s", js)

	out, code = x.do("", "protect", "--yes")
	must(t, code == 0 && x.stored("ocluso", "GH_PUSH") && x.askToPush("GH_PUSH") && strings.Contains(out, "github-app://") && !strings.Contains(out, "It can't push"), "protect: %s", out)
	must(t, len(x.prompts()) == 0, "protect asked for Touch ID")
	for i, want := range []int{0, 1, 0} {
		_, ok := x.ghWith("GH_PUSH", nil, [][]string{{"pr", "list"}, {"pr", "create"}, {"pr", "create"}}[i]...)
		must(t, ok && len(x.prompts()) == want, "use %d", i)
	}
	out, _ = x.do("", "protect")
	must(t, strings.Contains(out, "No production or admin key"), "%s", out)
	out, _ = x.do("", "rules", "explain", "GH_PUSH")
	must(t, strings.Contains(out, "rules for GitHub keys"), "explain: %s", out)

	// Signed rules of the user's for the key take the place of ocluso's.
	x.person("yes")
	os.WriteFile(filepath.Join(x.conf, "rules.toml"), []byte("watch = false\n[key.GH_PUSH]\nread = \"allow\"\nwrite = \"allow\"\n"), 0o600)
	out, code = x.do("", "rules", "apply")
	must(t, code == 0, "apply: %s", out)
	x.prompts()
	x.do("", "lock")
	_, got = x.ghWith("GH_PUSH", nil, "pr", "create")
	must(t, got && len(x.prompts()) == 0, "the user's signed rules must win")
	x.assertNoLeak(pusher)
	x.assertNoLeak(fine)
}

// gh's login, taken over in a terminal, goes behind Touch ID once an hour.
// From a pipe there is only a hint.
func TestGitHubPushLoginMoved(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		x, _, _ := newTimedBox(t)
		tok := randomToken("gho_", 36)
		os.WriteFile(filepath.Join(x.fakebin, "gh"), []byte(fakeGH), 0o755)
		os.MkdirAll(filepath.Join(x.home, ".config", "gh"), 0o755)
		os.WriteFile(filepath.Join(x.home, ".config", "gh", "hosts.yml"), []byte("github.com:\n    users:\n        me:\n    user: me\n"), 0o600)
		os.WriteFile(filepath.Join(x.home, "gh-keychain"), []byte(tok+"\n"), 0o600)
		x.env = append(x.env, "PATH="+filepath.Join(x.conf, "shims")+":"+x.fakebin+":/usr/bin:/bin", "NEWGH=1", "GH_TOKEN=")
		x.person("yes")
		if !terminal {
			out, code := x.do("", "logins", "move", "gh", "--yes")
			must(t, code == 0 && x.stored("ocluso", "GH_LOGIN") && strings.Contains(out, "ocluso protect GH_LOGIN") && len(x.prompts()) == 0, "pipe: %d %s", code, out)
			out, _ = x.do("", "protect")
			must(t, strings.Contains(out, "GH_LOGIN") && strings.Contains(out, "gh's login can push code"), "protect: %s", out)
			continue
		}
		out, code := x.typed("", "logins", "move", "gh", "--yes")
		must(t, code == 0 && x.stored("ocluso-touch-id", "GH_LOGIN") && !x.stored("ocluso", "GH_LOGIN") && x.read("gh-keychain") == "", "move: %d %s", code, out)
		must(t, strings.Contains(out, "gh's login can push code") && strings.Contains(out, "once per 1 hour") && strings.Contains(out, "--no-touch-id") && !strings.Contains(out, "--read-only"), "the note: %s", out)
		must(t, x.keyEvery("GH_LOGIN") == "1h0m0s", "no window")
		x.prompts()
		sh := x.sandbox.env(x.env...)
		// The shim itself, not sh -c: the window belongs to the program that
		// started ocluso, and some sh (dash) keep running for one command.
		ghShim := filepath.Join(x.conf, "shims", "gh")
		for i, want := range []int{1, 0} {
			out, _, code = x.run(x.other, "", sh, ghShim, "auth", "token")
			must(t, code == 0 && strings.Contains(out, "[REDACTED:GH_LOGIN]") && len(x.prompts()) == want, "gh %d: %d %s", i, code, out)
		}
		x.person("cancelled")
		x.do("", "lock")
		_, _, code = x.run(x.other, "", sh, ghShim, "auth", "token")
		must(t, code != 0 && len(x.prompts()) == 1, "gh got the login without a yes")
		x.assertNoLeak(tok)
	}
}

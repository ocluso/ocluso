package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// ghOwn is a gh with a login of its own, which like the real one prefers a key
// in the environment and refuses to sign in while there is one.
const ghOwn = `#!/bin/sh
key="${GH_TOKEN:-$GITHUB_TOKEN}"
case "$*" in
"auth token"*) if [ -n "$key" ]; then echo "$key"; else cat "$HOME/gh-keychain" 2>/dev/null || exit 1; fi;;
"auth git-credential"*) if [ -n "$key" ]; then echo "password=$key"; else echo "password=$(cat "$HOME/gh-keychain")"; fi;;
"auth login"*|"auth refresh"*|"auth switch"*|"auth logout"*) [ -z "$key" ] || { echo "GITHUB_TOKEN is being used for authentication" >&2; exit 1; }; echo signed;;
*) if [ -n "$key" ]; then echo with-key; else echo own-login; fi;;
esac
`

// A key of the user's own is linked to gh, which also has a login itself.
func TestGHAuthWithLinkedKey(t *testing.T) {
	s := newSandbox(t)
	key, own := randomToken("ghp_", 36), randomToken("gho_", 36)
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte(ghOwn), 0o755)
	_, errb, code := s.tw(key, nil, "add", "GITHUB_TOKEN", "--for", "gh")
	must(t, code == 0, "add: %s", errb)
	sh := append(s.withShims(), "GH_TOKEN=", "GITHUB_TOKEN=")
	gh := func(extra []string, args string) (string, string, int) {
		t.Helper()
		return s.run(s.home, "", s.env(append(append([]string{}, sh...), extra...)...), "/bin/sh", "-c", "gh "+args)
	}
	hosts := filepath.Join(s.home, ".config", "gh", "hosts.yml")

	// gh has no login yet: the key is all there is, and stays hidden.
	out, _, code := gh(nil, "auth token")
	must(t, code == 0 && strings.Contains(out, "[REDACTED:GITHUB_TOKEN]"), "without a login: %d %s", code, out)
	for _, c := range []string{"login", "refresh", "switch", "logout"} {
		out, errb, code = gh(nil, "auth "+c)
		must(t, code == 0 && strings.Contains(out, "signed"), "gh auth %s: %s%s", c, out, errb)
		must(t, strings.Contains(out+errb, "keep using GITHUB_TOKEN") == (c != "logout"), "gh auth %s, the note: %s%s", c, out, errb)
	}

	os.MkdirAll(filepath.Dir(hosts), 0o755)
	os.WriteFile(hosts, []byte("github.com:\n    users:\n        me:\n    user: me\n"), 0o600)
	os.WriteFile(filepath.Join(s.home, "gh-keychain"), []byte(own+"\n"), 0o600)

	// A program that asks gh for its login gets that, not a masked key, and no
	// word about it: nobody reads what it would say.
	out, errb, code = gh(nil, "auth token --hostname github.com")
	must(t, code == 0 && strings.TrimSpace(out) == own && !strings.Contains(errb, "ocluso:"), "gh auth token: %d, %d bytes, %s", code, len(out), errb)
	out, _, _ = gh(nil, "auth git-credential get")
	must(t, strings.TrimSpace(out) == "password="+own, "git-credential: %d bytes", len(out))

	// An agent doesn't, whatever it asks.
	for _, c := range []string{"auth token", "auth git-credential get"} {
		out, _, _ = gh([]string{"CLAUDECODE=1"}, c)
		must(t, strings.Contains(out, "[REDACTED:GITHUB_TOKEN]") && !strings.Contains(out, own) && !strings.Contains(out, key), "an agent's gh %s: %s", c, strings.ReplaceAll(out, own, "OWN"))
	}

	// Everything else has the key, and is in the log.
	for _, c := range []string{"pr list", "auth status"} {
		out, _, _ = gh(nil, c)
		must(t, strings.Contains(out, "with-key"), "gh %s: %s", c, out)
	}
	o, _, _ := s.tw("", nil, "log", "--json", "-n", "0", "--event", "access")
	var log struct {
		Entries []struct{ Command string } `json:"entries"`
	}
	must(t, json.Unmarshal([]byte(o), &log) == nil, "log: %s", o)
	seen := map[string]bool{}
	for _, e := range log.Entries {
		seen[e.Command] = true
	}
	must(t, seen["gh pr list"] && seen["gh auth status"] && !seen["gh auth login"] && !seen["gh auth token --hostname github.com"], "log: %v", seen)

	// Where the folder has a key of its own, gh's login doesn't step in for it.
	work := randomToken("ghp_", 36)
	s.tw(work, nil, "add", "GITHUB_TOKEN_WORK")
	_, errb, code = s.tw("", nil, "use", "GITHUB_TOKEN=GITHUB_TOKEN_WORK")
	must(t, code == 0, "use: %s", errb)
	out, _, _ = gh(nil, "auth token")
	must(t, strings.Contains(out, "[REDACTED:GITHUB_TOKEN_WORK]"), "with a folder's key: %s", strings.ReplaceAll(out, own, "OWN"))
	out, errb, code = gh(nil, "auth login")
	must(t, code == 0 && strings.Contains(out, "signed"), "gh auth login with a folder's key: %s%s", out, errb)
	s.assertNoLeak(key)
}

// git asks for a login it doesn't have: what an agent is told to run has to
// reach git with the key, not with its masked value.
func TestGitHintForAgents(t *testing.T) {
	s := newSandbox(t)
	key := randomToken("ghp_", 36)
	gh := filepath.Join(s.fakebin, "gh")
	os.WriteFile(gh, []byte(ghOwn), 0o755)
	_, errb, code := s.tw(key, nil, "add", "GITHUB_TOKEN", "--for", "gh")
	must(t, code == 0, "add: %s", errb)
	env := append(s.withShims(), "CLAUDECODE=1", "GH_TOKEN=", "GITHUB_TOKEN=", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=true")

	// 1 if git got the key itself, 0 if it got anything else.
	login := func(options string) string {
		t.Helper()
		out, _, _ := s.tw("protocol=https\nhost=github.com\nusername=x-access-token\n\n", env, "run", "-t", "GITHUB_TOKEN", "--",
			"/bin/sh", "-c", "git "+options+` credential fill | grep -cxF "password=$GITHUB_TOKEN"`)
		return strings.TrimSpace(out)
	}
	const throughShim = "-c credential.helper= -c credential.helper='!gh auth git-credential'"
	must(t, login("") == "0", "git has no login yet")
	must(t, login(throughShim) == "0", "gh through the shim gives an agent the key")

	// What `gh auth setup-git` writes: gh by its full path.
	os.WriteFile(filepath.Join(s.home, ".gitconfig"), []byte("[credential \"https://github.com\"]\n\thelper = \n\thelper = !"+gh+" auth git-credential\n"), 0o644)
	must(t, login("") == "1", "after gh auth setup-git, git didn't get the key")

	in := `{"conversation_id":"g","tool_input":{"command":"git push"},"failure_type":"error","error_message":"fatal: could not read Username for 'https://github.com': terminal prompts disabled"}`
	hint, _, _ := s.run(s.home, in, s.env(env...), twBin, "hook", "cursor-after-tool")
	must(t, strings.Contains(hint, "ocluso run -t GITHUB_TOKEN -- ") && strings.Contains(hint, "gh auth setup-git") && !strings.Contains(hint, "git-credential"), "hint: %s", hint)

	in = `{"tool_name":"Bash","tool_input":{"command":"git clone https://x:$GITHUB_TOKEN@github.com/a/b"}}`
	out, errb, _ := s.run(s.home, in, s.env(env...), twBin, "hook", "claude-pre-tool-use")
	must(t, strings.Contains(out+errb, "ocluso run -t GITHUB_TOKEN -- git clone") && !strings.Contains(out+errb, "git-credential"), "guard: %s%s", out, errb)
	s.assertNoLeak(key)
}

// The Claude app asks gh for its login itself, each minute, and says on that gh
// that its own program is asking, not a command its model runs. It gets gh's
// login. Whatever else says that an agent is asking still decides.
func TestGHAuthForAnAIToolsOwnProgram(t *testing.T) {
	s := newSandbox(t)
	key, own := randomToken("ghp_", 36), randomToken("gho_", 36)
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte(ghOwn), 0o755)
	_, errb, code := s.tw(key, nil, "add", "GITHUB_TOKEN", "--for", "gh")
	must(t, code == 0, "add: %s", errb)
	hosts := filepath.Join(s.home, ".config", "gh", "hosts.yml")
	os.MkdirAll(filepath.Dir(hosts), 0o755)
	os.WriteFile(hosts, []byte("github.com:\n    users:\n        me:\n    user: me\n"), 0o600)
	os.WriteFile(filepath.Join(s.home, "gh-keychain"), []byte(own+"\n"), 0o600)
	gh := func(args string, extra ...string) string {
		t.Helper()
		out, _, _ := s.run(s.home, "", s.env(append(append(s.withShims(), "GH_TOKEN=", "GITHUB_TOKEN="), extra...)...), "/bin/sh", "-c", "gh "+args)
		return strings.ReplaceAll(strings.TrimSpace(out), own, "OWN")
	}

	// As the app starts it: from the home folder, with nothing else set.
	const app = "AI_AGENT=claude-desktop_1-5-2_harness"
	must(t, gh("auth token --hostname github.com", app) == "OWN", "the app's gh auth token: %s", gh("auth token --hostname github.com", app))
	must(t, gh("auth git-credential get", app) == "password=OWN", "the app's git-credential: %s", gh("auth git-credential get", app))

	// What a model runs, and the app's words on a command that anything else
	// marks as an agent's: the key, hidden.
	for _, env := range [][]string{
		{"AI_AGENT=claude-code_2-1-0_agent"}, {"AI_AGENT=claude-desktop"}, {"AI_AGENT=claude-desktop_1-5-2"},
		{app, "CLAUDECODE=1"}, {app, "OCLUSO_AGENT=claude-desktop"}, {app, "CURSOR_AGENT=1"}, {app, "AGENT=goose"},
	} {
		out := gh("auth token --hostname github.com", env...)
		must(t, strings.Contains(out, "[REDACTED:GITHUB_TOKEN]") && !strings.Contains(out, "OWN") && !strings.Contains(out, key), "%v: %s", env, out)
	}

	// The app's other gh commands get the key, as the person's do, and the
	// question about gh's login used none: it is not in the log.
	must(t, gh("pr list", app) == "with-key", "the app's gh pr list: %s", gh("pr list", app))
	o, _, _ := s.tw("", nil, "log", "--json", "-n", "0", "--event", "access")
	var log struct {
		Entries []struct{ Actor, Command string } `json:"entries"`
	}
	must(t, json.Unmarshal([]byte(o), &log) == nil, "log: %s", o)
	who := map[string]string{}
	for _, e := range log.Entries {
		if _, seen := who[e.Command]; !seen || e.Actor == "human" {
			who[e.Command] = e.Actor
		}
	}
	_, asked := who["gh auth git-credential get"]
	must(t, who["gh pr list"] == "human" && !asked, "log: %v", who)
	s.assertNoLeak(key)
}

// A person keeps gh's login in a variable, as `export GITHUB_TOKEN=$(gh auth
// token)` does. It is gh's, so not hidden, and an echo would print it: they are
// told when gh gives it, and at the next prompt that the terminal now has it.
func TestGHLoginExportedInATerminal(t *testing.T) {
	for _, sh := range []struct{ bin, rc string }{{"zsh", ".zshrc"}, {"bash", ".bashrc"}} {
		t.Run(sh.bin, func(t *testing.T) {
			bin, err := exec.LookPath(sh.bin)
			if err != nil {
				t.Skip(sh.bin + " not installed")
			}
			s := newSandbox(t)
			key, own := randomToken("ghp_", 36), randomToken("gho_", 36)
			env := s.env("SHELL="+bin, "TERM=dumb", "PS1=$ ")
			os.WriteFile(filepath.Join(s.home, sh.rc), nil, 0o644)
			os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte(ghOwn), 0o755)
			os.WriteFile(filepath.Join(s.fakebin, "tofu"), []byte("#!/bin/sh\necho tofu\n"), 0o755)
			_, errb, code := s.run(s.home, key, env, twBin, "add", "GITHUB_TOKEN", "--for", "gh,tofu")
			must(t, code == 0, "add: %s", errb)
			hosts := filepath.Join(s.home, ".config", "gh", "hosts.yml")
			os.MkdirAll(filepath.Dir(hosts), 0o755)
			os.WriteFile(hosts, []byte("github.com:\n    users:\n        me:\n    user: me\n"), 0o600)
			os.WriteFile(filepath.Join(s.home, "gh-keychain"), []byte(own+"\n"), 0o600)
			_, errb, code = s.run(s.home, "", env, twBin, "setup", "--yes", "--only", "shell")
			must(t, code == 0, "setup: %s", errb)
			const keep = "export GITHUB_TOKEN=$(gh auth token); echo n=${#GITHUB_TOKEN}-kept"

			x := openTerminal(t, s, bin, env, own)
			x.ask("echo open-$((1+1))", "open-2")
			got := x.ask(keep, "n=40-kept") + x.ask("echo next-$((1+1))", "next-2")
			got = strings.ReplaceAll(got, own, "<value>")
			must(t, strings.Count(got, "gh's own login, which ocluso does not keep, so it is not hidden") == 1 &&
				strings.Contains(got, "gh and tofu already get GITHUB_TOKEN."), "when gh gives it: %q", got)
			must(t, strings.Count(got, "$GITHUB_TOKEN is in plain text in this terminal") == 1 && strings.Contains(got, "unset GITHUB_TOKEN"), "at the next prompt: %q", got)
			must(t, !strings.Contains(got, "<value>") && !strings.Contains(got, key), "a value was printed: %q", got)
			x.exit()

			quiet := openTerminal(t, s, bin, append(env, "OCLUSO_NO_ENV_NOTE=1"), own)
			quiet.ask("echo open-$((1+1))", "open-2")
			got = quiet.ask(keep, "n=40-kept") + quiet.ask("echo next-$((1+1))", "next-2")
			must(t, !strings.Contains(got, "ocluso:"), "switched off: %q", strings.ReplaceAll(got, own, "<value>"))
			quiet.exit()
		})
	}
}

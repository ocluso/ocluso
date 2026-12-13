package e2e

import (
	"encoding/json"
	"os"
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

	// A program that asks gh for its login gets that, not a masked key.
	out, _, code = gh(nil, "auth token --hostname github.com")
	must(t, code == 0 && strings.TrimSpace(out) == own, "gh auth token: %d, %d bytes", code, len(out))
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

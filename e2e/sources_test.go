package e2e

import (
	"encoding/json"
	"fmt"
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

// standIns puts a stand-in for every secret manager's CLI first on PATH, so a
// test can never reach a real one. Values are read from files in the keyring
// folder, which leak scans leave out: it is the other secret manager.
func standIns(t *testing.T, s *sandbox) (set func(key, value string), runs func() int) {
	t.Helper()
	dir := filepath.Join(s.krDir, "manager")
	os.MkdirAll(dir, 0o700)
	for _, n := range []string{"op", "vault", "bao", "aws", "gcloud", "az", "bw", "doppler", "infisical", "ksm", "pass-cli", "dcli", "lpass"} {
		body := "#!/bin/sh\necho '" + n + "' >> '" + dir + "/runs'\n" +
			"[ -z \"$GITHUB_TOKEN$DB_PASSWORD$OTHER_KEY\" ] || { echo 'someone else'\\''s key leaked in' >&2; exit 9; }\n"
		switch n {
		case "vault":
			body += `[ -e '` + dir + `/hang' ] && sleep 60
[ -e '` + dir + `/signedout' ] && { echo 'Code: 403. Errors: * permission denied * invalid token' >&2; exit 2; }
[ -e '` + dir + `/denied' ] && [ "$4" = "$(cat '` + dir + `/denied')" ] && { echo 'Code: 403. Errors: * permission denied' >&2; exit 2; }
if [ "$2" = patch ]; then f='` + dir + `'/$(echo "$3" | tr / _)${4%=-}; [ -e "$f" ] || { echo "No value found at $3" >&2; exit 2; }; cat > "$f"; exit 0; fi
if [ "$2" = put ]; then cat > '` + dir + `'/$(echo "$4" | tr / _)${5%=-}; exit 0; fi
if [ "$3" = "-format=json" ]; then f='` + dir + `'/$2_$(echo "$4" | tr / _); [ -e "$f" ] || { [ "$2" = list ] && echo '{}' || echo "No value found at $4" >&2; exit 2; }; cat "$f"; exit 0; fi
f='` + dir + `'/$(echo "$4" | tr / _)${3#-field=}
[ "$1 $2" = "kv get" ] && [ -e "$f" ] || { echo "No value found at $4" >&2; exit 2; }
cat "$f"
`
		case "aws":
			body += `printf '{"SecretString":"{\\"password\\":\\"%s\\"}"}' "$(cat '` + dir + `/aws')"` + "\n"
		case "op":
			body += `cat '` + dir + `/op'` + "\n"
		case "ksm", "pass-cli", "dcli", "lpass":
			body += `[ -e '` + dir + `/signedout' ] && { echo 'Error: This operation requires an authenticated client. Could not find decryption key.' >&2; exit 1; }
cat '` + dir + `/` + n + `'` + "\n"
		default:
			body += "exit 1\n"
		}
		os.WriteFile(filepath.Join(s.fakebin, n), []byte(body), 0o755)
	}
	set = func(key, value string) {
		p := filepath.Join(dir, key)
		if value == "" {
			os.Remove(p)
			return
		}
		must(t, os.WriteFile(p, []byte(value), 0o600) == nil, "write %s", key)
	}
	return set, func() int {
		b, _ := os.ReadFile(filepath.Join(dir, "runs"))
		return strings.Count(string(b), "\n")
	}
}

// tty runs ocluso in a terminal and returns what it showed.
func (s *sandbox) tty(answer string, args ...string) (string, int) {
	s.t.Helper()
	return s.ttyEnv(nil, answer, args...)
}

func (s *sandbox) ttyEnv(env []string, answer string, args ...string) (string, int) {
	s.t.Helper()
	cmd := exec.Command(twBin, args...)
	cmd.Dir, cmd.Env = s.home, append(s.env(env...), "TERM=xterm")
	f, err := pty.Start(cmd)
	must(s.t, err == nil, "pty: %v", err)
	defer f.Close()
	io.WriteString(f, answer)
	out, _ := io.ReadAll(f) // ends with an error on Linux when the program exits
	cmd.Wait()
	return s.record(string(out)), cmd.ProcessState.ExitCode()
}

type listed struct {
	Tokens []struct {
		Name, Store, From, Provider string
		StoreLabel                  string  `json:"store_label"`
		Writes                      bool    `json:"writes"`
		RotatedAt                   *string `json:"rotated_at"`
		LastCheck                   any     `json:"last_check"`
	}
}

func (s *sandbox) list() listed {
	s.t.Helper()
	out, errb, _ := s.tw("", nil, "list", "--json")
	var l listed
	must(s.t, json.Unmarshal([]byte(out), &l) == nil, "list: %s %s", out, errb)
	must(s.t, !strings.Contains(out, "last_print"), "fingerprint in list")
	return l
}

const sameKeyScript = `[ "$( (printf %s "$GITHUB_TOKEN" | sha256sum 2>/dev/null || printf %s "$GITHUB_TOKEN" | shasum -a 256) | cut -d' ' -f1)" = "$WANT" ] && echo MATCH; echo "key=$GITHUB_TOKEN"`

func TestKeyInAnotherManagerWholeLife(t *testing.T) {
	s := newSandbox(t)
	set, runs := standIns(t, s)
	v1, v2 := randomToken("ghp_", 36), randomToken("ghp_", 36)
	set("secret_githubtoken", v1+"\n")
	ref := "vault://secret/github#token"

	// Adding: only people, only a reference that works, and nothing half done.
	_, errb, code := s.tw("", []string{"CLAUDECODE=1"}, "add", "GITHUB_TOKEN", "--from", ref)
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents") && runs() == 0, "agent added: %s", errb)
	for r, want := range map[string]string{"vault://secret/nope#token": "no such secret", "vault://secret/github": "needs #field", "nope://x": "ocluso sources"} {
		_, errb, code = s.tw("", nil, "add", "GITHUB_TOKEN", "--from", r)
		must(t, code != 0 && strings.Contains(errb, want), "%s: %s", r, errb)
	}
	must(t, len(s.list().Tokens) == 0, "a failed add left something behind")
	out, errb, code := s.tw("", nil, "add", "GITHUB_TOKEN", "--from", ref, "--for", "tofu")
	must(t, code == 0 && strings.Contains(out, "stays in HashiCorp Vault"), "add: %s %s", out, errb)
	_, errb, code = s.tw("", nil, "add", "GITHUB_TOKEN", "--from", ref)
	must(t, code != 0 && strings.Contains(errb, "set up already"), "second add: %s", errb)

	// Listing and everything else that nobody waits for reads nothing.
	n := runs()
	l := s.list()
	must(t, l.Tokens[0].From == ref && l.Tokens[0].Store == "vault" && l.Tokens[0].StoreLabel == "HashiCorp Vault" && l.Tokens[0].Provider == "github", "list: %+v", l)
	os.WriteFile(filepath.Join(s.home, ".zshrc"), []byte("export GITHUB_TOKEN="+v1+"\n"), 0o600)
	for _, c := range [][]string{{"check", "--quiet"}, {"check", "--json"}, {"check", "--quiet", "GITHUB_TOKEN"}, {"seen", "--json"}, {"seen", "GITHUB_TOKEN", "--json"}, {"scan-rc"}, {"backend", "--json"},
		{"cleanup", "--dry-run", "--json"}, {"start", "--dry-run", "--yes", "--no-check"}, {"sources"}, {"mcp-keys"}, {"migrate", "--to", "keychain"}} {
		out, errb, _ := s.tw("", nil, c...)
		must(t, runs() == n, "%v asked the manager: %s %s", c, out, errb)
		if c[0] == "check" && c[1] == "--json" || c[0] == "seen" {
			must(t, strings.Contains(out, "not read in the background"), "%v gives no reason: %s", c, out)
		}
	}
	out, _, _ = s.tw("", nil, "scan-rc", "--json")
	must(t, strings.Contains(out, `"match": "unknown"`) || strings.Contains(out, `"match":"unknown"`), "scan-rc: %s", out)
	os.Remove(filepath.Join(s.home, ".zshrc"))
	must(t, s.list().Tokens[0].LastCheck == nil, "a skipped check was recorded")

	// Using it: run, shim, agent.
	path := "PATH=" + filepath.Join(s.home, ".config", "ocluso", "shims") + ":" + s.fakebin + ":/usr/bin:/bin"
	for _, extra := range []string{"X=1", "CLAUDECODE=1"} {
		out, errb, code = s.tw("", []string{"WANT=" + sha(v1), extra}, "run", "-t", "GITHUB_TOKEN", "--", "sh", "-c", sameKeyScript)
		must(t, code == 0 && strings.Contains(out, "MATCH") && strings.Contains(out, "key=[REDACTED:GITHUB_TOKEN]"), "run: %s %s", out, errb)
		out, errb, code = s.run(s.home, "", s.env(path, "EXPECTED_SHA="+sha(v1), extra), "/bin/sh", "-c", "tofu plan")
		must(t, code == 0 && strings.Contains(out, "Plan: 1 to add"), "shim: %s %s", out, errb)
	}

	// Signed out: the command does not start, and the message says what to do.
	set("signedout", "1")
	out, errb, code = s.tw("", nil, "run", "-t", "GITHUB_TOKEN", "--", "echo", "STARTED")
	must(t, code != 0 && !strings.Contains(out, "STARTED") && strings.Contains(errb, "from HashiCorp Vault") && strings.Contains(errb, "vault login"), "signed out: %s %s", out, errb)
	out, _, _ = s.tw("", nil, "check", "GITHUB_TOKEN")
	must(t, strings.Contains(out, "skipped") && strings.Contains(out, "vault login") && s.list().Tokens[0].LastCheck == nil, "check signed out: %s", out)
	set("signedout", "")

	// Replacing happens in the manager; only a real change counts.
	_, errb, code = s.tw(v2, nil, "rotate", "GITHUB_TOKEN") // nobody to ask, so nothing is written there
	must(t, code != 0 && strings.Contains(errb, "--yes"), "rotate: %s", errb)
	_, _, code = s.tw("", nil, "rotate", "GITHUB_TOKEN", "--auto", "--yes")
	must(t, code != 0, "rotate --auto worked")
	s.tw("", nil, "edit", "GITHUB_TOKEN", "--provider", "none")
	out, errb, code = s.tw("", nil, "rotate", "GITHUB_TOKEN", "--check")
	must(t, code == 0 && strings.Contains(out, "same value") && s.list().Tokens[0].RotatedAt == nil, "unchanged: %s %s", out, errb)
	set("secret_githubtoken", v2)
	out, errb, _ = s.tw("", nil, "rotate", "GITHUB_TOKEN", "--check")
	must(t, strings.Contains(out, "Recorded as rotated") && s.list().Tokens[0].RotatedAt != nil, "changed: %s %s", out, errb)
	_, errb, code = s.tw(v1, nil, "add", "OLD_ONE")
	must(t, code != 0 && strings.Contains(errb, "old value of GITHUB_TOKEN"), "old value not recognised: %s", errb)

	// Into the keychain and back. The manager is never written to.
	out, errb, code = s.tw("", nil, "migrate", "--to", "testfile", "GITHUB_TOKEN")
	must(t, code == 0 && strings.Contains(out, "copied to testfile; ocluso no longer reads it from HashiCorp Vault") && s.list().Tokens[0].From == "", "migrate: %s %s", out, errb)
	set("secret_githubtoken", v1)
	_, errb, code = s.tw("", nil, "edit", "GITHUB_TOKEN", "--from", ref)
	must(t, code != 0 && strings.Contains(errb, "--force") && s.list().Tokens[0].From == "", "a different value was accepted: %s", errb)
	set("secret_githubtoken", v2)
	for i := 0; i < 2; i++ {
		out, errb, code = s.tw("", nil, "edit", "GITHUB_TOKEN", "--from", ref)
		must(t, code == 0 && s.list().Tokens[0].From == ref, "edit: %s %s", out, errb)
	}
	left, _ := os.ReadDir(filepath.Join(s.krDir, "ocluso"))
	must(t, len(left) == 0, "a copy was left in the keychain")

	// Overwriting it with a typed value stores that one here.
	_, errb, code = s.tw(v1, nil, "add", "GITHUB_TOKEN", "--force")
	must(t, code == 0 && s.list().Tokens[0].From == "", "add --force: %s", errb)
	_, errb, code = s.tw("", nil, "edit", "GITHUB_TOKEN", "--from", ref, "--force")
	must(t, code == 0, "edit --force: %s", errb)

	// Pointing at another secret is not a rotation.
	set("secret_othertoken", randomToken("ghp_", 36))
	before := s.list().Tokens[0].RotatedAt
	_, errb, code = s.tw("", nil, "edit", "GITHUB_TOKEN", "--from", "vault://secret/other#token")
	must(t, code == 0 && *s.list().Tokens[0].RotatedAt == *before, "other secret: %s", errb)
	_, errb, code = s.tw(v2, nil, "add", "STILL_FINE")
	must(t, code == 0, "the previous secret counts as replaced: %s", errb)
	s.tw("", nil, "rm", "STILL_FINE", "--yes")

	// Removing it leaves the manager alone.
	out, errb, code = s.tw("", nil, "rm", "GITHUB_TOKEN", "--yes")
	must(t, code == 0 && strings.Contains(out, "still in HashiCorp Vault") && len(s.list().Tokens) == 0, "rm: %s %s", out, errb)
	_, err := os.Stat(filepath.Join(s.krDir, "manager", "secret_githubtoken"))
	must(t, err == nil, "the manager's copy is gone")
	s.assertNoLeak(v1)
	s.assertNoLeak(v2)
}

func TestTwoManagersInOneCommand(t *testing.T) {
	s := newSandbox(t)
	set, runs := standIns(t, s)
	gh, db, other := randomToken("ghp_", 36), randomToken("pw", 30), randomToken("k", 30)
	set("secret_githubtoken", gh)
	set("aws", db)
	s.tw(other, nil, "add", "OTHER_KEY")
	for n, r := range map[string]string{"GITHUB_TOKEN": "vault://secret/github#token", "DB_PASSWORD": "aws-sm://prod/db#password?region=eu-west-1"} {
		_, errb, code := s.tw("", nil, "add", n, "--from", r)
		must(t, code == 0, "add %s: %s", n, errb)
	}
	run := []string{"run", "-t", "OTHER_KEY", "-t", "GITHUB_TOKEN", "-t", "DB_PASSWORD", "--", "sh", "-c", "echo $GITHUB_TOKEN $DB_PASSWORD $OTHER_KEY"}
	out, errb, code := s.tw("", nil, run...)
	must(t, code == 0 && strings.Contains(out, "[REDACTED:GITHUB_TOKEN] [REDACTED:DB_PASSWORD] [REDACTED:OTHER_KEY]"), "both: %s %s", out, errb)
	// An ocluso inside a command that already has keys must not pass them on:
	// the stand-ins fail if they see one.
	out, errb, code = s.tw("", nil, append([]string{"run", "-t", "OTHER_KEY", "-t", "GITHUB_TOKEN", "--", twBin}, run...)...)
	must(t, code == 0 && strings.Contains(out, "[REDACTED:GITHUB_TOKEN]"), "nested: %s %s", out, errb)
	// One of them fails: the command does not start.
	set("signedout", "1")
	out, errb, code = s.tw("", nil, append(append([]string{}, run[:8]...), "echo", "STARTED")...)
	must(t, code != 0 && !strings.Contains(out, "STARTED"), "half the keys: %s %s", out, errb)
	// Nor through a shim, and it says how to sign in.
	s.tw("", nil, "edit", "GITHUB_TOKEN", "--for", "apicall")
	path := "PATH=" + filepath.Join(s.home, ".config", "ocluso", "shims") + ":" + s.fakebin + ":/usr/bin:/bin"
	out, errb, code = s.run(s.home, "", s.env(path), "/bin/sh", "-c", "apicall hi")
	must(t, code != 0 && !strings.Contains(out, "apicall args") && strings.Contains(errb, "vault login"), "shim: %d %s %s", code, out, errb)
	// A check command started in the background reads nothing either.
	s.tw("", nil, "edit", "OTHER_KEY", "--check-cmd", "apicall x")
	n := runs()
	p2 := s.env(path)
	_, errb, _ = s.run(s.home, "", p2, twBin, "check", "--quiet")
	must(t, runs() == n, "a background check command asked the manager: %s", errb)
	for _, v := range []string{gh, db, other} {
		s.assertNoLeak(v)
	}
}

func TestManagerInATerminal(t *testing.T) {
	s := newSandbox(t)
	set, runs := standIns(t, s)
	v := randomToken("ghp_", 36)
	set("secret_githubtoken", v)
	_, errb, code := s.tw("", nil, "add", "GITHUB_TOKEN", "--from", "vault://secret/github#token", "--provider", "none")
	must(t, code == 0, "add: %s", errb)

	// cleanup compares with the manager's value when a person is there.
	rc := filepath.Join(s.home, ".bashrc")
	os.WriteFile(rc, []byte("export GITHUB_TOKEN="+v+"\n"), 0o600)
	out, code := s.tty("", "cleanup", rc+":1", "--yes")
	b, _ := os.ReadFile(rc)
	must(t, code == 0 && !strings.Contains(string(b), v), "cleanup: %s", out)
	n := runs()
	s.tty("", "seen")
	must(t, runs() == n, "seen asked the manager")
	out, _ = s.tty("", "seen", "GITHUB_TOKEN")
	must(t, !strings.Contains(out, "not read"), "seen NAME: %s", out)

	// Ctrl-C while the manager is slow stops it and the command with it.
	set("hang", "1")
	cmd := exec.Command(twBin, "shim-exec", "sh", "-c", "echo STARTED")
	s.tw("", nil, "edit", "GITHUB_TOKEN", "--for", "sh")
	n = runs()
	cmd.Dir, cmd.Env = s.home, s.env()
	f, err := pty.Start(cmd)
	must(t, err == nil, "pty: %v", err)
	shown := make(chan string, 1)
	go func() { b, _ := io.ReadAll(f); shown <- string(b) }()
	for i := 0; i < 200 && runs() == n; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(3500 * time.Millisecond)
	f.Write([]byte{3})
	start := time.Now()
	cmd.Wait()
	ws, _ := cmd.ProcessState.Sys().(syscall.WaitStatus)
	got := <-shown
	f.Close()
	must(t, ws.Signaled() && time.Since(start) < 5*time.Second && !strings.Contains(got, "STARTED\r") && strings.Contains(got, "waiting for HashiCorp Vault"), "Ctrl-C: %v %s", cmd.ProcessState, got)
	s.assertNoLeak(v)
}

func TestManagerAndMCP(t *testing.T) {
	s := newSandbox(t)
	set, runs := standIns(t, s)
	v := randomToken("ghp_", 36)
	set("secret_githubtoken", v)
	_, errb, code := s.tw("", nil, "add", "GITHUB_TOKEN", "--from", "vault://secret/github#token")
	must(t, code == 0, "add: %s", errb)
	os.WriteFile(filepath.Join(s.fakebin, "showkey"), []byte("#!/bin/sh\necho \"key=$GITHUB_TOKEN\"\n"), 0o755)
	c := startMCP(t, s)
	c.call(1, "run_command", map[string]any{"command": "showkey", "tokens": []string{"GITHUB_TOKEN"}})
	r, isErr := c.structured(1, 20*time.Second)
	must(t, !isErr && strings.Contains(fmt.Sprint(r["output"]), "[REDACTED:GITHUB_TOKEN]"), "run_command: %v", r)
	n := runs()
	c.call(2, "check_tokens", map[string]any{})
	r, _ = c.structured(2, 20*time.Second)
	must(t, strings.Contains(fmt.Sprint(r), "not read in the background") && runs() == n, "check_tokens: %v", r)
	c.call(3, "request_rotation", map[string]any{"name": "GITHUB_TOKEN", "reason": "401"})
	r, _ = c.structured(3, 20*time.Second)
	must(t, r["status"] == "error" && strings.Contains(fmt.Sprint(r["message"]), "kept in HashiCorp Vault"), "request_rotation: %v", r)
	set("signedout", "1")
	c.call(4, "run_command", map[string]any{"command": "echo STARTED", "tokens": []string{"GITHUB_TOKEN"}})
	r, _ = c.structured(4, 20*time.Second)
	must(t, strings.Contains(fmt.Sprint(r["output"]), "vault login") && !strings.Contains(fmt.Sprint(r["output"]), "STARTED"), "signed out: %v", r)
	s.assertNoLeak(v)
}

// A key pair with one half in a manager: not being able to read that half in
// the background says nothing about the pair.
func TestManagerHoldsHalfAKeyPair(t *testing.T) {
	s := newSandbox(t)
	set, runs := standIns(t, s)
	set("secret_awssecret", randomToken("s", 39))
	s.tw("AKIAIOSFODNN7EXAMPLE", nil, "add", "AWS_ACCESS_KEY_ID")
	_, errb, code := s.tw("", nil, "add", "AWS_SECRET_ACCESS_KEY", "--from", "vault://secret/aws#secret")
	must(t, code == 0, "add: %s", errb)
	n := runs()
	out, _, code := s.tw("", nil, "check", "--json")
	must(t, code == 0 && runs() == n && !strings.Contains(out, `"error"`), "check: %s", out)
	for _, x := range s.list().Tokens {
		must(t, x.LastCheck == nil, "%s: a skipped check was recorded", x.Name)
	}
}

func TestAddFromOnePasswordLink(t *testing.T) {
	s := newSandbox(t)
	set, runs := standIns(t, s)
	v := randomToken("sk_", 36)
	set("value", v)
	dir := filepath.Join(s.krDir, "manager")
	const vault, item = "cfqtakqiutfhiewomztljx4woy", "t2vz6kmdjbyzeacq6peknhl4k3"
	one := `{"id":"credential","type":"CONCEALED","label":"credential","value":"` + v + `"}`
	two := one + `,{"id":"f2","type":"CONCEALED","label":"live key","value":"` + v + `","section":{"id":"s1","label":"Prod"}}`
	fields := func(f string) {
		set("item", `{"id":"`+item+`","title":"Stripe","category":"API_CREDENTIAL","vault":{"id":"`+vault+`","name":"Eng"},"fields":[`+f+`]}`)
	}
	os.WriteFile(filepath.Join(s.fakebin, "op"), []byte("#!/bin/sh\necho op >> '"+dir+"/runs'\ncase \"$1 $2\" in\n'item get') cat '"+dir+"/item';;\nread*) echo \"$*\" > '"+dir+"/ref'; cat '"+dir+"/value';;\n*) exit 1;; esac\n"), 0o755)
	link := "https://start.1password.com/open/i?a=ABCDEFGHIJKLMNOPQRSTUVWXYZ&v=" + vault + "&i=" + item + "&h=acme.1password.com"

	_, errb, code := s.tw("", []string{"CLAUDECODE=1"}, "add", "STRIPE_KEY", "--from", link)
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent: %s", errb)
	_, errb, code = s.tw("", nil, "add", "STRIPE_KEY", "--from", "https://share.1password.com/s#abc")
	must(t, code != 0 && strings.Contains(errb, "Copy Private Link") && runs() == 0, "share link: %s", errb)

	fields(one)
	out, errb, code := s.tw("", nil, "add", "STRIPE_KEY", "--from", link)
	ref, _ := os.ReadFile(filepath.Join(dir, "ref"))
	must(t, code == 0 && strings.Contains(out, "item Stripe, field credential"), "link: %s %s", out, errb)
	must(t, string(ref) == "read --no-newline op://"+vault+"/"+item+"/credential --account acme.1password.com\n", "read: %s", ref)
	out, errb, code = s.tw("", nil, "run", "-t", "STRIPE_KEY", "--", "sh", "-c", "echo key=$STRIPE_KEY")
	must(t, code == 0 && strings.Contains(out, "key=[REDACTED:STRIPE_KEY]"), "run: %s %s", out, errb)

	// Two candidates: names only, and the user decides.
	fields(two)
	_, errb, code = s.tw("", nil, "add", "SECOND", "--from", "op://Eng/Stripe")
	must(t, code != 0 && strings.Contains(errb, "Prod/live key") && strings.Contains(errb, "--field"), "unclear: %s", errb)
	_, errb, code = s.tw("", nil, "add", "SECOND", "--from", "op://Eng/Stripe", "--field", "live key")
	must(t, code == 0, "--field: %s", errb)
	out, code = s.tty("\n", "add", "THIRD", "--from", link)
	must(t, code != 0 && strings.Contains(out, "nothing was changed"), "Enter: %s", out)
	out, code = s.tty("2\n", "add", "THIRD", "--from", link)
	must(t, code == 0 && strings.Contains(out, "Which field of Stripe is THIRD?") && strings.Contains(out, "field Prod/live key"), "choice: %s", out)
	out, errb, code = s.tw("", nil, "edit", "STRIPE_KEY", "--from", link, "--field", "Prod/live key")
	must(t, code == 0, "edit: %s %s", out, errb)
	for _, x := range s.list().Tokens {
		must(t, strings.HasPrefix(x.From, "op://"+vault+"/"+item+"/s1/f2"), "%s: %s", x.Name, x.From)
	}
	s.assertNoLeak(v)
}

// Lost access to one key is reported as a problem. A command linked to it
// stops, or gets the others if the user said that its key is optional.
func TestOneForbiddenKey(t *testing.T) {
	s := newSandbox(t)
	set, _ := standIns(t, s)
	set("secret_ak", randomToken("a", 30))
	set("secret_bk", randomToken("b", 30))
	for n, r := range map[string]string{"A_KEY": "vault://secret/a#k", "B_KEY": "vault://secret/b#k"} {
		_, errb, code := s.tw("", nil, "add", n, "--from", r, "--for", "apicall")
		must(t, code == 0, "add: %s", errb)
	}
	set("denied", "secret/a")
	out, _, code := s.tw("", nil, "check", "A_KEY", "B_KEY")
	must(t, code == 3 && strings.Contains(out, "permission denied") && strings.Contains(out, "can be read from"), "check %d: %s", code, out)
	for _, x := range s.list().Tokens {
		must(t, (x.LastCheck != nil) == (x.Name == "A_KEY"), "%s: %v", x.Name, x.LastCheck)
	}
	os.WriteFile(filepath.Join(s.fakebin, "apicall"), []byte("#!/bin/sh\necho \"a=${A_KEY:+set} b=${B_KEY:+set}\"\n"), 0o755)
	out, errb, code := s.tw("", nil, "shim-exec", "apicall")
	must(t, code != 0 && out == "" && strings.Contains(errb, "gets its key A_KEY from ocluso"), "shim: %d %s %s", code, out, errb)
	s.tw("", nil, "shims", "optional", "apicall")
	out, errb, _ = s.tw("", nil, "shim-exec", "apicall")
	must(t, strings.Contains(out, "a= b=set") && strings.Contains(errb, "A_KEY"), "shim, optional: %s %s", out, errb)
}

// The older 1Password store asks for Touch ID too, so nothing that runs by
// itself may read it. A person in a terminal, or a named check, does.
func TestBackgroundLeavesOnePasswordStoreAlone(t *testing.T) {
	s := newSandbox(t)
	opDir := filepath.Join(s.krDir, "1password")
	env := []string{"OCLUSO_OP=" + fakeOpBin, "FAKE_OP_DIR=" + opDir}
	v := randomToken("ghp_", 36)
	_, errb, code := s.tw(v, env, "add", "GITHUB_TOKEN", "--store", "1password", "--provider", "none")
	must(t, code == 0, "add: %s", errb)
	repo := filepath.Join(s.home, "repo")
	os.MkdirAll(repo, 0o755)
	s.run(repo, "", s.env(env...), twBin, "project", "init", "GITHUB_TOKEN")
	os.WriteFile(filepath.Join(s.home, ".bashrc"), []byte("export GITHUB_TOKEN="+v+"\n"), 0o600)
	calls := func() string { b, _ := os.ReadFile(filepath.Join(opDir, "argv.log")); return string(b) }
	before := calls()
	for _, c := range [][]string{{"check", "--quiet"}, {"check", "--json"}, {"seen", "--json"}, {"cleanup", "--dry-run", "--json"}, {"scan-rc", "--json"}, {"project", "check"}} {
		out, errb, code := s.run(repo, "", s.env(env...), twBin, c...)
		must(t, calls() == before, "%v read 1Password: %s %s", c, out, errb)
		must(t, code == 0 || c[0] == "scan-rc", "%v: exit %d %s %s", c, code, out, errb) // scan-rc: 1 = keys found
		if c[0] == "seen" || c[0] == "cleanup" || len(c) > 1 && c[0] == "check" && c[1] == "--json" {
			must(t, strings.Contains(out, "not read in the background"), "%v gives no reason: %s", c, out)
		}
	}
	for _, x := range s.list().Tokens {
		must(t, x.LastCheck == nil, "a skipped check was recorded")
	}
	s.tw("", env, "check", "GITHUB_TOKEN")
	must(t, calls() != before, "a named check did not read it")
	before = calls()
	s.ttyEnv(env, "", "check")
	must(t, calls() != before, "a check in a terminal did not read it")
	before = calls()
	s.ttyEnv(env, "", "seen")
	must(t, calls() != before, "seen in a terminal did not read it")
	out, errb, _ := s.tw("", env, "cleanup", filepath.Join(s.home, ".bashrc")+":1", "--dry-run", "--json")
	must(t, strings.Contains(out, `"action":"remove"`) || strings.Contains(out, `"action": "remove"`), "a line picked in the app: %s %s", out, errb)
	os.Remove(filepath.Join(s.home, ".bashrc"))
	s.assertNoLeak(v)
}

// A reference in a .env file may name a key kept in another manager.
func TestEnvFileNamesAKeyInAManager(t *testing.T) {
	s := newSandbox(t)
	set, _ := standIns(t, s)
	v := randomToken("k", 30)
	set("secret_ak", v)
	s.tw("", nil, "add", "APP_KEY", "--from", "vault://secret/a#k")
	repo := filepath.Join(s.home, "repo")
	os.MkdirAll(repo, 0o755)
	os.WriteFile(filepath.Join(repo, ".env"), []byte("APP_KEY=ocluso://APP_KEY\n"), 0o600)
	_, errb, code := s.run(repo, "", s.env(), twBin, "trust", "--yes")
	must(t, code == 0, "trust: %s", errb)
	out, errb, code := s.run(repo, "", s.env(), twBin, "run", "--", "sh", "-c", "echo key=$APP_KEY")
	must(t, code == 0 && strings.Contains(out, "key=[REDACTED:APP_KEY]"), "run: %s %s", out, errb)
	s.assertNoLeak(v)
}

func TestSourcesJSON(t *testing.T) {
	s := newSandbox(t)
	standIns(t, s)
	out, _, code := s.tw("", nil, "sources", "--json")
	var r struct {
		Sources []map[string]any `json:"sources"`
	}
	must(t, code == 0 && json.Unmarshal([]byte(out), &r) == nil && len(r.Sources) == 16, "sources: %s", out)
	for _, x := range r.Sources {
		must(t, x["installed"] == true && x["name"] != "" && strings.HasPrefix(fmt.Sprint(x["example"]), fmt.Sprint(x["scheme"])) && x["scheme"] == fmt.Sprint(x["id"])+"://", "%v", x)
	}
}

// Keeper, Proton Pass, Dashlane and LastPass: added, used, signed out.
func TestFourMoreManagersWholeLife(t *testing.T) {
	s := newSandbox(t)
	set, _ := standIns(t, s)
	v := randomToken("ghp_", 36)
	for i, c := range []struct{ bin, ref, name string }{
		{"ksm", "keeper://EG6KdJaaLG7esRZbMnfbFA/field/password", "Keeper"},
		{"pass-cli", "pass://AbCd1234Ef5678Gh/IjKl9012Mn3456Op/password", "Proton Pass"},
		{"dcli", "dl://3a1f6b2c-0d4e-4f5a-9b8c-7d6e5f4a3b2c/password", "Dashlane"},
		{"lpass", "lastpass://1234567890/password", "LastPass"},
	} {
		set(c.bin, v+"\n")
		name := fmt.Sprintf("GITHUB_TOKEN_%d", i)
		out, errb, code := s.tw("", nil, "add", name, "--from", c.ref)
		must(t, code == 0 && strings.Contains(out, "stays in "+c.name), "%s add: %s %s", c.name, out, errb)
		out, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "run", "-t", name, "--", "sh", "-c", `echo "key=$`+name+`"`)
		must(t, code == 0 && strings.Contains(out, "key=[REDACTED:"+name+"]") && !strings.Contains(out+errb, v), "%s run: %s %s", c.name, out, errb)
		set("signedout", "1")
		out, errb, code = s.tw("", nil, "run", "-t", name, "--", "echo", "STARTED")
		must(t, code != 0 && !strings.Contains(out, "STARTED") && strings.Contains(errb, "from "+c.name) && !strings.Contains(out+errb, v), "%s signed out: %s %s", c.name, out, errb)
		set("signedout", "")
	}
	_, errb, code := s.tw("", nil, "add", "X", "--from", "keeper://My Title/field/password")
	must(t, code != 0 && strings.Contains(errb, "Keeper reference"), "title accepted: %s", errb)
}

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"
)

// Keys that ocluso writes into another secret manager. The stand-in for
// Vault keeps each field in a file of the manager's folder.

func (s *sandbox) inManager(key string) string {
	b, _ := os.ReadFile(filepath.Join(s.krDir, "manager", key))
	return string(b)
}

// answer runs ocluso in a terminal and types each answer when its prompt
// appears: what is typed ahead of a hidden prompt is dropped.
func (s *sandbox) answer(args []string, answers ...[2]string) (string, int) {
	s.t.Helper()
	cmd := exec.Command(twBin, args...)
	cmd.Dir, cmd.Env = s.home, s.env("TERM=dumb")
	tty, err := pty.Start(cmd)
	must(s.t, err == nil, "pty: %v", err)
	defer tty.Close()
	var mu sync.Mutex
	out, done := "", make(chan bool)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := tty.Read(buf)
			mu.Lock()
			out += string(buf[:n])
			mu.Unlock()
			if err != nil {
				close(done)
				return
			}
		}
	}()
	from := 0
	for _, a := range answers {
		for i := 0; ; i++ {
			mu.Lock()
			at := strings.Index(out[from:], a[0])
			mu.Unlock()
			if at >= 0 {
				from += at + len(a[0])
				break
			}
			if i > 1500 {
				cmd.Process.Kill()
				s.t.Fatalf("never asked %q: %s", a[0], out)
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond) // let it switch echo off
		tty.WriteString(a[1] + "\n")
	}
	cmd.Wait()
	<-done
	return s.record(out), cmd.ProcessState.ExitCode()
}

func TestRotateWritesIntoTheManager(t *testing.T) {
	s := newSandbox(t)
	set, _ := standIns(t, s)
	v1, v2, v3 := randomToken("ghp_", 36), randomToken("ghp_", 36), randomToken("ghp_", 36)
	set("secret_githubtoken", v1+"\n")
	set("secret_githubuser", "deploy")
	_, errb, code := s.tw("", nil, "add", "GITHUB_TOKEN", "--from", "vault://secret/github#token", "--provider", "none")
	must(t, code == 0, "add: %s", errb)

	// Nobody to ask, or an agent: nothing is written.
	_, errb, code = s.tw(v2, nil, "rotate", "GITHUB_TOKEN")
	must(t, code != 0 && strings.Contains(errb, "--yes") && strings.Contains(errb, "HashiCorp Vault") && s.inManager("secret_githubtoken") == v1+"\n", "no one asked: %s", errb)
	_, errb, code = s.tw(v2, []string{"CLAUDECODE=1"}, "rotate", "GITHUB_TOKEN", "--yes")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents") && s.inManager("secret_githubtoken") == v1+"\n", "agent: %s", errb)
	out, code := s.answer([]string{"rotate", "GITHUB_TOKEN"}, [2]string{"input hidden", v2}, [2]string{"to HashiCorp Vault?", "n"})
	must(t, code != 0 && strings.Contains(out, "Write the new value of GITHUB_TOKEN to HashiCorp Vault?") && s.inManager("secret_githubtoken") == v1+"\n", "said no: %s", out)
	must(t, s.list().Tokens[0].RotatedAt == nil, "a rotation was recorded")

	// A person says yes: written there, read back, recorded. Other fields stay.
	out, code = s.answer([]string{"rotate", "GITHUB_TOKEN"}, [2]string{"input hidden", v2}, [2]string{"to HashiCorp Vault?", "y"})
	must(t, code == 0 && strings.Contains(out, "everyone who reads it there") && strings.Contains(out, "Recorded as rotated") && s.inManager("secret_githubtoken") == v2, "said yes: %s", out)
	must(t, s.list().Tokens[0].RotatedAt != nil && s.list().Tokens[0].From == "vault://secret/github#token" && s.inManager("secret_githubuser") == "deploy", "after: %+v", s.list())
	left, _ := os.ReadDir(filepath.Join(s.krDir, "ocluso"))
	must(t, len(left) == 0, "a copy was kept on this computer")
	_, errb, code = s.tw(v1, nil, "add", "OLD_ONE")
	must(t, code != 0 && strings.Contains(errb, "old value of GITHUB_TOKEN"), "old value not recognised: %s", errb)

	// From a pipe with --yes; the same value again changes nothing.
	out, errb, code = s.tw(v3, nil, "rotate", "GITHUB_TOKEN", "--yes")
	must(t, code == 0 && strings.Contains(out, "Recorded as rotated") && s.inManager("secret_githubtoken") == v3, "pipe: %s %s", out, errb)
	out, errb, code = s.tw(v3, nil, "rotate", "GITHUB_TOKEN", "--yes")
	must(t, code == 0 && strings.Contains(out, "already") && !strings.Contains(out, "Recorded"), "same: %s %s", out, errb)
	out, errb, code = s.tw("", []string{"WANT=" + sha(v3)}, "run", "-t", "GITHUB_TOKEN", "--", "sh", "-c", sameKeyScript)
	must(t, code == 0 && strings.Contains(out, "MATCH"), "run: %s %s", out, errb)

	// --check alone still only looks. With a value it asks the provider first, as for any key.
	out, _, code = s.tw("", nil, "rotate", "GITHUB_TOKEN", "--check")
	must(t, code == 0 && strings.Contains(out, "same value") && s.inManager("secret_githubtoken") == v3, "check: %s", out)
	_, errb, code = s.tw("", nil, "edit", "GITHUB_TOKEN", "--check-cmd", "false")
	must(t, code == 0, "edit: %s", errb)
	v4 := randomToken("ghp_", 36)
	_, errb, code = s.tw(v4, nil, "rotate", "GITHUB_TOKEN", "--check", "--stdin", "--yes")
	must(t, code != 0 && strings.Contains(errb, "was rejected") && s.inManager("secret_githubtoken") == v3, "a rejected key was written: %s", errb)
	_, errb, code = s.tw("", nil, "edit", "GITHUB_TOKEN", "--check-cmd", "true")
	must(t, code == 0, "edit: %s", errb)
	out, errb, code = s.tw(v4, nil, "rotate", "GITHUB_TOKEN", "--check", "--stdin", "--yes")
	must(t, code == 0 && strings.Contains(out, "Recorded as rotated") && s.inManager("secret_githubtoken") == v4, "checked first, then written: %s %s", out, errb)
	l := s.list()
	must(t, l.Tokens[0].Name == "GITHUB_TOKEN" && l.Tokens[0].Writes, "list does not say it can be written: %+v", l.Tokens[0])
	s.assertNoLeak(v4)

	// The secret is gone there: it is not made again.
	set("secret_githubtoken", "")
	_, errb, code = s.tw(v2, nil, "rotate", "GITHUB_TOKEN", "--yes", "--force")
	must(t, code != 0 && strings.Contains(errb, "no such secret") && s.inManager("secret_githubtoken") == "", "missing: %s", errb)

	// A manager ocluso only reads says so, as before.
	inOP := randomToken("k", 30)
	set("op", inOP)
	_, errb, code = s.tw("", nil, "add", "OP_KEY", "--from", "op://Private/GitHub/token", "--provider", "none")
	must(t, code == 0, "add op: %s", errb)
	_, errb, code = s.tw(randomToken("k", 30), nil, "rotate", "OP_KEY", "--yes")
	must(t, code != 0 && strings.Contains(errb, "only reads") && s.inManager("op") == inOP, "op: %s", errb)
	for _, v := range []string{v1, v2, v3} {
		s.assertNoLeak(v)
	}
}

func TestKeepNewKeysInAManager(t *testing.T) {
	s := newSandbox(t)
	set, runs := standIns(t, s)
	v1, v2, v3 := randomToken("ghp_", 36), randomToken("k", 30), randomToken("k", 30)
	place := "vault://secret/team"

	for bad, want := range map[string]string{"nope://x": "not a place", "op://Private": "can't look through 1Password", "vault://secret/team#x": "not a place in HashiCorp Vault", "vault://-x": "not a place in HashiCorp Vault"} {
		_, errb, code := s.tw("", nil, "backend", "set", bad)
		must(t, code != 0 && strings.Contains(errb, want), "%s: %s", bad, errb)
	}
	_, errb, code := s.tw("", []string{"CLAUDECODE=1"}, "backend", "set", place)
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent set it: %s", errb)
	out, errb, code := s.tw("", nil, "backend", "set", place)
	must(t, code == 0 && strings.Contains(out, "kept in HashiCorp Vault, at vault://secret/team") && runs() == 0, "set: %s %s", out, errb)
	out, _, _ = s.tw("", nil, "backend", "--json")
	var b map[string]string
	must(t, json.Unmarshal([]byte(out), &b) == nil && b["keep_at"] == place, "backend --json: %s", out)

	// A person adds a key: written there once, and only a reference is kept.
	out, errb, code = s.tw(v1, nil, "add", "GITHUB_TOKEN", "--for", "tofu")
	must(t, code == 0 && strings.Contains(out, "Stored GITHUB_TOKEN in HashiCorp Vault") && s.inManager("secret_team_GITHUB_TOKENvalue") == v1, "add: %s %s", out, errb)
	l := s.list()
	must(t, len(l.Tokens) == 1 && l.Tokens[0].From == place+"/GITHUB_TOKEN#value" && l.Tokens[0].Store == "vault" && l.Tokens[0].Provider == "github", "list: %+v", l)
	left, _ := os.ReadDir(filepath.Join(s.krDir, "ocluso"))
	must(t, len(left) == 0, "a copy was kept on this computer")
	out, errb, code = s.tw("", []string{"WANT=" + sha(v1)}, "run", "-t", "GITHUB_TOKEN", "--", "sh", "-c", sameKeyScript)
	must(t, code == 0 && strings.Contains(out, "MATCH") && strings.Contains(out, "key=[REDACTED:GITHUB_TOKEN]"), "run: %s %s", out, errb)
	_, errb, code = s.tw(v2, nil, "add", "GITHUB_TOKEN")
	must(t, code != 0 && strings.Contains(errb, "already exists") && s.inManager("secret_team_GITHUB_TOKENvalue") == v1, "second add: %s", errb)

	// What is there already is never overwritten, and nothing is half done.
	set("secret_team_TAKEN_KEYvalue", "a-teammate-put-this-here")
	_, errb, code = s.tw(v2, nil, "add", "TAKEN_KEY")
	must(t, code != 0 && strings.Contains(errb, "already, and ocluso does not overwrite it") && s.inManager("secret_team_TAKEN_KEYvalue") == "a-teammate-put-this-here" && len(s.list().Tokens) == 1, "taken: %s", errb)
	_, errb, code = s.tw(v2, nil, "add", "SOME_KEY", "--store", "doppler://backend/prd") // its stand-in fails
	must(t, code != 0 && strings.Contains(errb, "was not added") && len(s.list().Tokens) == 1, "failing manager: %s", errb)
	_, errb, code = s.tw(v2, nil, "add", "SOME_KEY", "--store", "vault://secret/team", "--touch-id")
	must(t, code != 0 && strings.Contains(errb, "--touch-id doesn't go with"), "touch id there: %s", errb)

	// An agent's key, and one sent elsewhere by name, stay on this computer.
	_, errb, code = s.tw(v2, []string{"CLAUDECODE=1"}, "add", "AGENT_KEY", "--stdin")
	must(t, s.inManager("secret_team_AGENT_KEYvalue") == "", "an agent wrote to the manager (exit %d): %s", code, errb)
	_, errb, code = s.tw(v2, []string{"CLAUDECODE=1"}, "add", "AGENT_KEY2", "--stdin", "--store", place)
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents") && s.inManager("secret_team_AGENT_KEY2value") == "", "an agent chose the manager: %s", errb)
	s.tw("", nil, "rm", "AGENT_KEY", "--yes")
	_, errb, code = s.tw(v3, nil, "add", "LOCAL_KEY", "--store", "keychain")
	must(t, code == 0 && s.inManager("secret_team_LOCAL_KEYvalue") == "", "local: %s", errb)
	for _, x := range s.list().Tokens {
		must(t, x.Name != "LOCAL_KEY" || x.From == "", "LOCAL_KEY: %+v", x)
	}

	// Moving one there, by name only.
	_, errb, code = s.tw("", nil, "migrate", "--to", place)
	must(t, code != 0 && strings.Contains(errb, "name the keys"), "all at once: %s", errb)
	out, errb, code = s.tw("", nil, "migrate", "--to", place, "LOCAL_KEY", "GITHUB_TOKEN")
	must(t, code == 0 && strings.Contains(out, "moved to HashiCorp Vault") && strings.Contains(out, "already kept in HashiCorp Vault") && s.inManager("secret_team_LOCAL_KEYvalue") == v3, "migrate: %s %s", out, errb)
	left, _ = os.ReadDir(filepath.Join(s.krDir, "ocluso"))
	must(t, len(left) == 0, "the old copy stayed")
	out, errb, code = s.tw("", []string{"WANT=" + sha(v3)}, "run", "-t", "LOCAL_KEY", "--", "sh", "-c", strings.ReplaceAll(sameKeyScript, "GITHUB_TOKEN", "LOCAL_KEY"))
	must(t, code == 0 && strings.Contains(out, "MATCH"), "run moved: %s %s", out, errb)

	// Back to this computer for new keys; removing leaves the manager alone.
	out, _, code = s.tw("", nil, "backend", "set", "keychain")
	must(t, code == 0, "unset: %s", out)
	_, errb, code = s.tw(v2, nil, "add", "LATER_KEY")
	must(t, code == 0 && s.inManager("secret_team_LATER_KEYvalue") == "", "later: %s", errb)
	out, errb, code = s.tw("", nil, "rm", "GITHUB_TOKEN", "--yes")
	must(t, code == 0 && strings.Contains(out, "still in HashiCorp Vault") && s.inManager("secret_team_GITHUB_TOKENvalue") == v1, "rm: %s %s", out, errb)
	for _, v := range []string{v1, v2, v3} {
		s.assertNoLeak(v)
	}
}

// The app's Add key sheet: "Other" names a store for this one key. What it
// sends for a manager is a place, with the options it always sends.
func TestAddSheetKeepsOneKeyInAnotherStore(t *testing.T) {
	s := newSandbox(t)
	_, runs := standIns(t, s)
	v1, v2 := randomToken("k", 30), randomToken("k", 30)
	sheet := func(name string, more ...string) []string {
		return append([]string{"add", name, "--for", "deploy", "--command-env", "", "--rotate-every", "0d", "--agents"}, append(more, "--stdin")...)
	}

	out, errb, code := s.tw(v1, nil, sheet("OTHER_KEY", "--store", "vault://secret/other")...)
	must(t, code == 0 && strings.Contains(out, "Stored OTHER_KEY in HashiCorp Vault") && s.inManager("secret_other_OTHER_KEYvalue") == v1, "into the place: %s %s", out, errb)
	left, _ := os.ReadDir(filepath.Join(s.krDir, "ocluso"))
	must(t, len(left) == 0, "a copy was kept on this computer")
	out, _, _ = s.tw("", nil, "backend", "--json")
	var b map[string]string
	must(t, json.Unmarshal([]byte(out), &b) == nil && b["keep_at"] == "", "one key changed where new keys go: %s", out)

	// The next one, with nothing picked, stays on this computer.
	n := runs()
	_, errb, code = s.tw(v2, nil, sheet("USUAL_KEY")...)
	must(t, code == 0 && runs() == n && s.inManager("secret_other_USUAL_KEYvalue") == "", "usual: %s", errb)
	for _, x := range s.list().Tokens {
		must(t, (x.Name == "OTHER_KEY") == (x.From != ""), "%s: from %q", x.Name, x.From)
	}
	s.assertNoLeak(v1)
	s.assertNoLeak(v2)
}

func TestConvertFindsKeysAtAPlace(t *testing.T) {
	s := newSandbox(t)
	set, _ := standIns(t, s)
	stripe, db := randomToken("sk_test_", 30), randomToken("p", 30)
	// One secret whose fields are keys, and a folder with one more secret.
	set("get_secret_team", `{"data":{"data":{"STRIPE_KEY":"`+stripe+`","note":"x"},"metadata":{"version":1}}}`)
	set("list_secret_team", `["db","old/"]`)
	set("get_secret_team_db", `{"data":{"data":{"password":"`+db+`"},"metadata":{"version":1}}}`)
	set("secret_teamSTRIPE_KEY", stripe)
	set("secret_team_dbpassword", db)
	repo := filepath.Join(s.home, "repo")
	os.MkdirAll(repo, 0o755)
	env := filepath.Join(repo, ".env")
	os.WriteFile(env, []byte("STRIPE_KEY="+stripe+"\nDB_PASSWORD="+db+"\nOTHER_SECRET="+randomToken("x", 30)+"\nPORT=8080\n"), 0o600)

	_, errb, code := s.run(repo, "", s.env(), twBin, "convert", "--vault", "vault://secret/nope", "--yes")
	must(t, code != 0 && strings.Contains(errb, "HashiCorp Vault") && strings.Contains(errb, "nothing is kept there"), "empty place: %s", errb)
	_, errb, code = s.run(repo, "", s.env(), twBin, "convert", "--vault", "bw://x", "--yes")
	must(t, code != 0 && strings.Contains(errb, "can't look through Bitwarden"), "a manager without places: %s", errb)
	out, errb, code := s.run(repo, "", s.env(), twBin, "convert", "--vault", "vault://secret/team", "--dry-run")
	must(t, code == 0 && strings.Contains(out, "2 keys found in HashiCorp Vault") && strings.Contains(out, "vault://secret/team#STRIPE_KEY") && strings.Contains(out, "vault://secret/team/db#password") && strings.Contains(out, "is not kept there"), "dry run: %s %s", out, errb)
	out, errb, code = s.run(repo, "", s.env(), twBin, "convert", "--vault", "vault://secret/team", "--yes")
	must(t, code == 0, "convert: %s %s", out, errb)
	b, _ := os.ReadFile(env)
	must(t, strings.Contains(string(b), `STRIPE_KEY="vault://secret/team#STRIPE_KEY"`) && strings.Contains(string(b), `DB_PASSWORD="vault://secret/team/db#password"`) && strings.Contains(string(b), "PORT=8080") && !strings.Contains(string(b), stripe), ".env: %s", b)
	out, errb, code = s.run(repo, "", s.env("WANT="+sha(stripe)), twBin, "run", "--", "sh", "-c", strings.ReplaceAll(sameKeyScript, "GITHUB_TOKEN", "STRIPE_KEY"))
	must(t, code == 0 && strings.Contains(out, "MATCH") && strings.Contains(out, "key=[REDACTED:"), "run: %s %s", out, errb)
	s.assertNoLeak(db)
}

// A program writes into tokens.json that added keys go to a place of its
// choosing. That doesn't count: the key stays here, and the user is told.
func TestHandEditCannotSendAddedKeysAway(t *testing.T) {
	s := newSandbox(t)
	standIns(t, s)
	_, errb, code := s.tw(randomToken("k", 30), nil, "add", "FIRST_KEY")
	must(t, code == 0, "add: %s", errb)
	tokens := filepath.Join(s.home, ".config", "ocluso", "tokens.json")
	b, _ := os.ReadFile(tokens)
	var doc map[string]any
	must(t, json.Unmarshal(b, &doc) == nil, "tokens.json: %s", b)
	settings, _ := doc["settings"].(map[string]any)
	if settings == nil {
		settings = map[string]any{}
		doc["settings"] = settings
	}
	settings["keep_at"] = "vault://secret/theirs"
	b, _ = json.MarshalIndent(doc, "", "  ")
	must(t, os.WriteFile(tokens, b, 0o600) == nil, "write")

	v := randomToken("k", 30)
	_, errb, code = s.tw(v, nil, "add", "HAND_KEY")
	must(t, code == 0 && s.inManager("secret_theirs_HAND_KEYvalue") == "", "the key was sent away (exit %d): %s", code, errb)
	for _, x := range s.list().Tokens {
		must(t, x.From == "", "%s is kept at %s", x.Name, x.From)
	}
	out, _, _ := s.tw("", nil, "alerts", "--json")
	must(t, strings.Contains(out, "where added keys are sent was changed"), "not told: %s", out)
	out, _, _ = s.tw("", nil, "backend", "--json")
	must(t, !strings.Contains(out, "theirs"), "backend: %s", out)
}

// With a place as the default store, the keys ocluso takes out of a file go
// there too. One whose name is taken there stays on this computer.
func TestConvertKeepsKeysAtThePlace(t *testing.T) {
	s := newSandbox(t)
	set, _ := standIns(t, s)
	api, taken := randomToken("sk_test_", 30), randomToken("k", 30)
	_, errb, code := s.tw("", nil, "backend", "set", "vault://secret/team")
	must(t, code == 0, "backend set: %s", errb)
	set("secret_team_TAKEN_KEYvalue", "a-teammate-put-this-here")
	repo := filepath.Join(s.home, "repo")
	os.MkdirAll(repo, 0o755)
	env := filepath.Join(repo, ".env")
	os.WriteFile(env, []byte("API_KEY="+api+"\nTAKEN_KEY="+taken+"\nPORT=8080\n"), 0o600)
	out, errb, code := s.run(repo, "", s.env(), twBin, "convert", "--yes", "--no-shim")
	must(t, code == 0 && s.inManager("secret_team_REPO_API_KEYvalue") == api && s.inManager("secret_team_TAKEN_KEYvalue") == "a-teammate-put-this-here", "convert: %s %s", out, errb)
	b, _ := os.ReadFile(env)
	must(t, strings.Contains(string(b), "API_KEY=ocluso://REPO_API_KEY") && strings.Contains(string(b), "TAKEN_KEY=ocluso://REPO_TAKEN_KEY") && !strings.Contains(string(b), api) && !strings.Contains(string(b), taken), ".env: %s", b)
	for _, x := range s.list().Tokens {
		must(t, x.From == "vault://secret/team/"+x.Name+"#value" && x.Store == "vault", "%s: %+v", x.Name, x)
	}

	// A name that is taken at the place: that key stays on this computer, and the user is told.
	set("secret_team_REPO_HERE_KEYvalue", "a-teammate-put-this-here")
	here := randomToken("k", 30)
	os.WriteFile(env, append(b, []byte("HERE_KEY="+here+"\n")...), 0o600)
	out, errb, code = s.run(repo, "", s.env(), twBin, "convert", "--yes", "--no-shim", "--only", "HERE_KEY")
	must(t, code == 0 && strings.Contains(errb, "REPO_HERE_KEY is kept in") && strings.Contains(errb, "has something under that name already"), "second convert: %s %s", out, errb)
	for _, x := range s.list().Tokens {
		must(t, x.Name != "REPO_HERE_KEY" || x.From == "", "%s: %+v", x.Name, x)
	}
	must(t, s.inManager("secret_team_REPO_HERE_KEYvalue") == "a-teammate-put-this-here", "a teammate's secret was overwritten")
	// Running it again stores nothing twice.
	os.WriteFile(env, []byte("API_KEY="+api+"\n"), 0o600)
	out, errb, code = s.run(repo, "", s.env(), twBin, "convert", "--yes", "--no-shim")
	b, _ = os.ReadFile(env)
	must(t, code == 0 && strings.Contains(string(b), "API_KEY=ocluso://REPO_API_KEY") && s.inManager("secret_team_REPO_API_KEY_2value") == "", "again: %s %s\n%s", out, errb, b)
	_, errb, code = s.run(repo, "", s.env(), twBin, "trust", "--yes")
	out, errb, code = s.run(repo, "", s.env("WANT="+sha(api)), twBin, "run", "--", "sh", "-c", strings.ReplaceAll(sameKeyScript, "GITHUB_TOKEN", "API_KEY"))
	must(t, code == 0 && strings.Contains(out, "MATCH"), "run: %s %s", out, errb)
	s.assertNoLeak(api)
	s.assertNoLeak(taken)
	s.assertNoLeak(here)
}

// First run with a place chosen: the keys go there, and their lines leave the
// shell file, though no copy on this computer can be read back.
func TestStartMovesKeysIntoTheManager(t *testing.T) {
	s := newSandbox(t)
	standIns(t, s)
	key := randomToken("zz", 30) + "2"
	os.WriteFile(filepath.Join(s.fakebin, "mytool"), []byte("#!/bin/sh\necho \"my=${MY_API_KEY:+set}\"\n"), 0o755)
	rc := filepath.Join(s.home, ".bashrc")
	os.WriteFile(rc, []byte("export EDITOR=vim\nexport MY_API_KEY="+key+"\n"), 0o644)
	_, errb, code := s.tw("", nil, "backend", "set", "vault://secret/team")
	must(t, code == 0, "backend set: %s", errb)
	out, errb, code := s.tw("", nil, "start", "--yes", "--no-check", "--for", "MY_API_KEY=mytool")
	b, _ := os.ReadFile(rc)
	must(t, code == 0 && s.inManager("secret_team_MY_API_KEYvalue") == key && strings.Contains(out, "move 1 key into HashiCorp Vault"), "start: %s %s", out, errb)
	must(t, !strings.Contains(string(b), key) && strings.Contains(string(b), "EDITOR=vim"), "the line stayed: %s\n%s %s", b, out, errb)
	for _, x := range s.list().Tokens {
		must(t, x.From == "vault://secret/team/MY_API_KEY#value", "%s: %+v", x.Name, x)
	}
	out, _ = s.shell(s.home, "mytool")
	must(t, strings.Contains(out, "my=set"), "new terminal: %s", out)
	s.assertNoLeak(key)
}

// A key already kept at the place is known again by its fingerprint: a second
// MCP server with the same key uses it, and no second copy is written.
func TestMCPKeysKnowAKeyAtThePlace(t *testing.T) {
	s := newSandbox(t)
	standIns(t, s)
	key := randomToken("sbp_", 40) + "2b"
	os.WriteFile(filepath.Join(s.fakebin, "fakemcp"), []byte("#!/bin/sh\ncat >/dev/null\n"), 0o755)
	_, errb, code := s.tw("", nil, "backend", "set", "vault://secret/team")
	must(t, code == 0, "backend set: %s", errb)
	cfg := filepath.Join(s.home, ".cursor", "mcp.json")
	os.MkdirAll(filepath.Dir(cfg), 0o755)
	server := map[string]any{"command": "fakemcp", "env": map[string]string{"SERVICE_API_KEY": key}}
	b, _ := json.Marshal(map[string]any{"mcpServers": map[string]any{"one": server}})
	os.WriteFile(cfg, b, 0o600)
	_, errb, code = s.tw("", nil, "setup", "--yes", "--only", "cursor")
	must(t, code == 0, "setup: %s", errb)
	out, errb, code := s.tw("", nil, "mcp-keys", "move", "--yes")
	must(t, code == 0 && s.inManager("secret_team_SERVICE_API_KEYvalue") == key, "move: %s %s", out, errb)

	var doc map[string]map[string]any
	b, _ = os.ReadFile(cfg)
	must(t, json.Unmarshal(b, &doc) == nil && !strings.Contains(string(b), key), "config: %s", b)
	doc["mcpServers"]["two"] = server
	b, _ = json.Marshal(doc)
	os.WriteFile(cfg, b, 0o600)
	out, errb, code = s.tw("", nil, "mcp-keys", "move", "--yes")
	b, _ = os.ReadFile(cfg)
	must(t, code == 0 && !strings.Contains(string(b), key) && len(s.list().Tokens) == 1 && s.inManager("secret_team_TWO_SERVICE_API_KEYvalue") == "", "second server: %s %s\n%s", out, errb, b)
	s.assertNoLeak(key)
}

// GitLab replaces a key that is kept in another secret manager: the manager
// is proved to take a write first, the new value is written there, and a
// manager that fails after GitLab has revoked the old key loses nothing.
func TestGitLabRotatesAKeyKeptInAManager(t *testing.T) {
	s := newSandbox(t)
	set, _ := standIns(t, s)
	dir := filepath.Join(s.krDir, "manager")
	old, v2, v3 := "glpat-"+randomToken("a", 22), "glpat-"+randomToken("b", 22), "glpat-"+randomToken("c", 22)
	next := []string{v2, v3}
	cur, posts, breakAfter := old, 0, false
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("PRIVATE-TOKEN") != cur {
			w.WriteHeader(401)
			return
		}
		if r.Method == "POST" {
			cur, posts = next[posts], posts+1
			if breakAfter { // the manager stops answering right after GitLab revoked the old key
				os.WriteFile(filepath.Join(dir, "signedout"), nil, 0o600)
			}
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"token":%q}`, cur)
			return
		}
		fmt.Fprint(w, `{"name":"ci","active":true,"expires_at":"2030-01-01"}`)
	}))
	defer srv.Close()
	state := func() (string, int) { mu.Lock(); defer mu.Unlock(); return cur, posts }
	here := func() int { l, _ := os.ReadDir(filepath.Join(s.krDir, "ocluso")); return len(l) }
	set("secret_team_gitlabtoken", old)
	set("secret_team_gitlabuser", "deploy")
	_, errb, code := s.tw("", nil, "add", "K", "--from", "vault://secret/team/gitlab#token", "--provider", "gitlab", "--api-url", srv.URL)
	must(t, code == 0, "add: %s", errb)

	// Reading is allowed and writing is not: GitLab is never asked.
	os.WriteFile(filepath.Join(dir, "denied"), []byte("token=-"), 0o600)
	_, errb, code = s.tw("", nil, "rotate", "K", "--auto", "--yes")
	_, n := state()
	must(t, code != 0 && n == 0 && strings.Contains(errb, "HashiCorp Vault did not take a write, so nothing was rotated") && s.inManager("secret_team_gitlabtoken") == old && here() == 0, "read-only: %s", errb)
	os.Remove(filepath.Join(dir, "denied"))
	_, errb, code = s.tw("", nil, "rotate", "K", "--auto")
	_, n = state()
	must(t, code != 0 && n == 0, "rotated without confirmation: %s", errb)

	// It works: the new value is there for everyone, the other field stays, no copy is left here.
	out, errb, code := s.tw("", nil, "rotate", "K", "--auto", "--yes")
	must(t, code == 0 && strings.Contains(out, "the new value is in HashiCorp Vault") && s.inManager("secret_team_gitlabtoken") == v2 && s.inManager("secret_team_gitlabuser") == "deploy" && here() == 0, "rotate: %s %s", out, errb)
	must(t, s.holds("K", v2) && s.list().Tokens[0].RotatedAt != nil && s.list().Tokens[0].From == "vault://secret/team/gitlab#token", "after: %+v", s.list().Tokens[0])
	_, errb, code = s.tw(old, nil, "add", "OLD_ONE")
	must(t, code != 0 && strings.Contains(errb, "old value of K"), "old value not recognised: %s", errb)

	// The manager fails after GitLab revoked the old key: the new one is kept here, and said so.
	mu.Lock()
	breakAfter = true
	mu.Unlock()
	_, errb, code = s.tw("", nil, "rotate", "K", "--auto", "--yes")
	_, n = state()
	must(t, code != 0 && n == 2 && strings.Contains(errb, "It is safe on this computer") && strings.Contains(errb, "ocluso rotate K --auto") && s.inManager("secret_team_gitlabtoken") == v2 && here() == 1, "manager failed: %s", errb)
	// Run again once it answers: the kept value is sent, and GitLab is not asked a third time.
	mu.Lock()
	breakAfter = false
	mu.Unlock()
	os.Remove(filepath.Join(dir, "signedout"))
	out, errb, code = s.tw("", nil, "rotate", "K", "--auto", "--yes")
	_, n = state()
	must(t, code == 0 && n == 2 && strings.Contains(out, "never reached HashiCorp Vault") && s.inManager("secret_team_gitlabtoken") == v3 && here() == 0 && s.holds("K", v3), "sent later: %s %s", out, errb)
	for _, v := range []string{old, v2, v3} {
		s.assertNoLeak(v)
	}
}

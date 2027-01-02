package e2e

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// linkedDeploy stores DEPLOY_KEY for a program called deploy, which says what
// it got. Without a key it would go on with another login, as real ones do.
func linkedDeploy(t *testing.T) (s *sandbox, shim func(env []string, args ...string) (out, errb string, code int)) {
	s = newSandbox(t)
	os.WriteFile(filepath.Join(s.fakebin, "deploy"), []byte("#!/bin/sh\necho \"RAN n=${#DEPLOY_KEY} args: $*\"\n"), 0o755)
	_, errb, code := s.tw(randomToken("zz_", 36), nil, "add", "DEPLOY_KEY", "--for", "deploy")
	must(t, code == 0, "add: %s", errb)
	return s, func(env []string, args ...string) (string, string, int) {
		t.Helper()
		return s.run(s.home, "", s.env(env...), filepath.Join(s.home, ".config", "ocluso", "shims", "deploy"), args...)
	}
}

// lose takes a key's value out of the keychain behind ocluso's back.
func (s *sandbox) lose(name string) {
	s.t.Helper()
	err := os.Remove(filepath.Join(s.krDir, "ocluso", hex.EncodeToString([]byte(name))))
	must(s.t, err == nil, "lose %s: %v", name, err)
}

// A linked command whose key can't be read does not start: it could go on with
// another login that it finds.
func TestShimStopsWithoutItsKey(t *testing.T) {
	s, shim := linkedDeploy(t)
	out, errb, code := shim(nil, "prod")
	must(t, code == 0 && strings.Contains(out, "RAN n=39 args: prod"), "with the key: %d %s%s", code, out, errb)

	stops := func(what, why string, env ...string) {
		t.Helper()
		out, errb, code := shim(env, "prod")
		must(t, code != 0 && !strings.Contains(out, "RAN"), "%s: it ran without its key: %d %s%s", what, code, out, errb)
		must(t, strings.Contains(errb, "not run: deploy gets its key DEPLOY_KEY from ocluso") && strings.Contains(errb, why), "%s: %s", what, errb)
	}
	file := filepath.Join(s.krDir, "ocluso", hex.EncodeToString([]byte("DEPLOY_KEY")))
	value, _ := os.ReadFile(file)
	os.Remove(file)
	os.Mkdir(file, 0o700)
	stops("the keychain gives an error", "is a directory")
	os.Remove(file)
	stops("no keychain", "KEYRING_DIR not set", "OCLUSO_TEST_KEYRING_DIR=")
	os.WriteFile(file, nil, 0o600)
	stops("an empty value", "its value is empty")
	os.WriteFile(file, value, 0o600)
	s.lose("DEPLOY_KEY")
	stops("a missing value", "not found in keychain")

	// The user reads how to go on without it. An agent is sent to the user.
	_, errb, _ = shim(nil, "prod")
	must(t, strings.Contains(errb, "OCLUSO_NO_INJECT=1 deploy ...") && strings.Contains(errb, "ocluso shims optional deploy") && strings.Contains(errb, "ocluso check DEPLOY_KEY"), "the way out: %s", errb)
	_, errb, code = shim([]string{"CLAUDECODE=1"}, "prod")
	must(t, code != 0 && strings.Contains(errb, "Ask the user") && !strings.Contains(errb, "NO_INJECT") && !strings.Contains(errb, "shims optional"), "an agent: %d %s", code, errb)

	// It is in the log.
	log, _, _ := s.tw("", nil, "log", "--json", "--event", "failed")
	must(t, strings.Contains(log, "DEPLOY_KEY"), "log: %s", log)
}

// Who wants the old way back can have it: for one run, for a command, for all.
func TestShimOptionalKey(t *testing.T) {
	s, shim := linkedDeploy(t)
	s.lose("DEPLOY_KEY")
	runs := func(what string, want bool, env ...string) string {
		t.Helper()
		out, errb, code := shim(env, "prod")
		must(t, want == (code == 0 && strings.Contains(out, "RAN n=0 args: prod")), "%s: %d %s%s", what, code, out, errb)
		return errb
	}
	runs("before", false)
	runs("this once", true, "OCLUSO_NO_INJECT=1")
	runs("after once", false)

	_, errb, code := s.tw("", []string{"CLAUDECODE=1"}, "shims", "optional", "deploy")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "an agent chose it: %s", errb)
	runs("after an agent tried", false)

	out, errb, code := s.tw("", nil, "shims", "optional", "deploy")
	must(t, code == 0 && strings.Contains(out, "deploy"), "optional: %s%s", out, errb)
	must(t, strings.Contains(runs("optional", true), "warning: cannot read DEPLOY_KEY"), "it must still say so")
	out, _, _ = s.tw("", nil, "shims")
	must(t, strings.Contains(out, "DEPLOY_KEY   (key optional)"), "shims: %s", out)
	s.tw("", nil, "shims", "required", "deploy")
	runs("required", false)

	s.tw("", nil, "shims", "optional", "--all")
	runs("all optional", true)
	_, errb, code = s.tw("", nil, "shims", "required", "deploy")
	must(t, code != 0 && strings.Contains(errb, "shims required --all"), "one of all: %s", errb)
	s.tw("", nil, "shims", "required", "--all")
	runs("all required", false)
	for _, args := range [][]string{{"optional"}, {"optional", "--all", "deploy"}, {"optional", "../x"}} {
		_, _, code = s.tw("", nil, append([]string{"shims"}, args...)...)
		must(t, code == 64, "%q: exit %d", args, code)
	}
}

// What must go on without a key: commands with no use for one, and keys that
// ocluso, the user or the project decided not to give.
func TestShimRunsWithoutKeyOnPurpose(t *testing.T) {
	s, shim := linkedDeploy(t)

	// Off-limits to agents: the agent is told to ask, the command runs.
	s.tw("", nil, "edit", "DEPLOY_KEY", "--no-agents")
	out, errb, code := shim([]string{"CLAUDECODE=1"}, "prod")
	must(t, code == 0 && strings.Contains(out, "RAN n=0") && strings.Contains(errb, "ask the user to run this command"), "off-limits: %d %s%s", code, out, errb)

	// Not even whether it could be read matters then.
	s.lose("DEPLOY_KEY")
	out, errb, code = shim([]string{"CLAUDECODE=1"}, "prod")
	must(t, code == 0 && strings.Contains(out, "RAN n=0") && strings.Contains(errb, "off-limits"), "off-limits and lost: %d %s%s", code, out, errb)

	for _, args := range [][]string{{"--help"}, {"-h"}, {"prod", "--help"}, {"--version"}, {"completion", "zsh"}} {
		out, errb, code = shim(nil, args...)
		must(t, code == 0 && strings.Contains(out, "RAN n=0 args: "+strings.Join(args, " ")), "%q: %d %s%s", args, code, out, errb)
	}
	for _, args := range [][]string{{}, {"-h", "db.example"}, {"--version", "1.2"}, {"--title", "--help"}, {"exec", "--", "ls", "--help"}, {"comp"}} {
		out, errb, code = shim(nil, args...)
		must(t, code != 0 && !strings.Contains(out, "RAN"), "%q: %d %s%s", args, code, out, errb)
	}
}

// A project's file: what isn't approved, isn't stored or is kept from package
// installs stops nothing. What is approved counts like a key of the command's own.
func TestShimStopsForProjectKeys(t *testing.T) {
	b := newEnvBox(t)
	os.WriteFile(filepath.Join(b.fakebin, "npm"), []byte("#!/bin/sh\necho \"RAN n=${#SITE_KEY}\"\n"), 0o755)
	_, errb, code := b.tw(randomToken("zz_", 36), nil, "add", "SITE_KEY")
	must(t, code == 0, "add: %s", errb)
	b.tw("", nil, "shims", "add", "npm")
	b.write(filepath.Join(b.repo, ".ocluso.toml"), "tokens = [\"SITE_KEY\"]\ncommands = [\"npm\"]\n")
	b.lose("SITE_KEY")
	npm := func(what string, runs bool, says string, args ...string) {
		t.Helper()
		out, errb, code := b.in(b.repo, nil, append([]string{"shim-exec", "npm"}, args...)...)
		must(t, runs == (code == 0 && strings.Contains(out, "RAN n=0")) && strings.Contains(errb, says), "%s: %d %s%s", what, code, out, errb)
	}
	npm("not approved", true, "not trusted", "test")
	_, errb, code = b.in(b.repo, nil, "trust", "--yes")
	must(t, code == 0, "trust: %s", errb)
	npm("approved", false, "not run: npm gets its key SITE_KEY", "test")
	npm("an install", true, "keys were not given to it", "install")

	// The same for a reference in an approved .env.
	os.Remove(filepath.Join(b.repo, ".ocluso.toml"))
	b.write(filepath.Join(b.repo, ".env"), "SITE_KEY=ocluso://SITE_KEY\n")
	_, errb, code = b.in(b.repo, nil, "trust", "--yes")
	must(t, code == 0, "trust .env: %s", errb)
	npm(".env", false, "$SITE_KEY not set: cannot read SITE_KEY", "test")
	npm(".env, an install", true, "", "install")

	// A key that was removed is not stored: the warning says what to add.
	_, errb, code = b.tw("", nil, "rm", "SITE_KEY", "--yes")
	if code != 0 { // its value is gone already
		_, errb, code = b.tw("", nil, "rm", "SITE_KEY", "--yes", "--force")
	}
	must(t, code == 0, "rm: %s", errb)
	npm("not stored", true, "ocluso add SITE_KEY", "test")
}

// A no to Touch ID, and a helper that doesn't work, stop the command too.
func TestShimStopsWhenTouchIDSaysNo(t *testing.T) {
	b := newTouchBox(t)
	os.WriteFile(filepath.Join(b.fakebin, "deploy"), []byte("#!/bin/sh\necho \"RAN n=${#DEPLOY_KEY}\"\n"), 0o755)
	out, code := b.do(randomToken("zz_", 36), "add", "DEPLOY_KEY", "--for", "deploy", "--touch-id")
	must(t, code == 0, "add: %s", out)
	out, code = b.do("", "shim-exec", "deploy", "prod")
	must(t, code == 0 && strings.Contains(out, "RAN n=39"), "yes: %d %s", code, out)

	b.person("cancelled")
	out, code = b.do("", "shim-exec", "deploy", "prod")
	must(t, code != 0 && !strings.Contains(out, "RAN") && strings.Contains(out, "not run: deploy gets its key DEPLOY_KEY"), "no: %d %s", code, out)
	out, code = b.agent("shim-exec", "deploy", "prod")
	must(t, code != 0 && !strings.Contains(out, "RAN") && strings.Contains(out, "Ask the user"), "no to an agent: %d %s", code, out)
	b.prompts()
	out, code = b.agent("shim-exec", "deploy", "prod")
	must(t, code != 0 && !strings.Contains(out, "RAN") && len(b.prompts()) == 0, "again, right after: %d %s", code, out)

	b.person("yes")
	b.env = append(b.env, "OCLUSO_TEST_TOUCHID=/nowhere/ocluso-touch-id")
	out, code = b.do("", "shim-exec", "deploy", "prod")
	must(t, code != 0 && !strings.Contains(out, "RAN") && strings.Contains(out, "DEPLOY_KEY"), "no helper: %d %s", code, out)
}

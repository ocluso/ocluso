package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// agentsOnlyHome is a sandbox with Claude Code in it and a shell file of the
// user's own. rc is its name in the sandbox's home, as s.read takes it.
func agentsOnlyHome(t *testing.T) (s *sandbox, rc, mine string) {
	s = newSandbox(t)
	os.MkdirAll(filepath.Join(s.home, ".claude"), 0o755)
	rc, mine = ".bashrc", "alias ll='ls -l'\n"
	os.WriteFile(filepath.Join(s.home, rc), []byte(mine), 0o644)
	return s, rc, mine
}

// A person who wants ocluso for their AI agents only says so at the question
// setup asks anyway. Their shell file stays as it is from then on: a later
// setup doesn't put ocluso there, and nothing calls it missing.
func TestSetupLeavesTheTerminalWhenAsked(t *testing.T) {
	s, rc, mine := agentsOnlyHome(t)
	shellOf := func() string {
		out, _, _ := s.tw("", nil, "setup", "--status")
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "shell ") {
				return strings.TrimSpace(strings.TrimPrefix(l, "shell"))
			}
		}
		return ""
	}

	out, code := s.typed(s.home, []string{"Apply?", "a"}, "setup")
	must(t, code == 0 && strings.Contains(out, "[a] yes, but leave my terminal as it is"), "the answer is offered beside yes: %d\n%s", code, out)
	must(t, strings.Contains(out, "Your terminal is left as it is") && strings.Contains(out, "ocluso run -- COMMAND") && strings.Contains(out, "ocluso setup --only shell"),
		"it says what that means and the way back:\n%s", out)
	must(t, !strings.Contains(out, "Open a new terminal"), "no new terminal is needed:\n%s", out)
	must(t, s.read(rc) == mine, "the shell file changed:\n%s", s.read(rc))
	must(t, strings.Contains(s.read(".claude/settings.json"), "ocluso"), "Claude Code was not connected")
	must(t, shellOf() == "left out", "status says %q", shellOf())

	// Later: a plain setup keeps to it, without asking again.
	out, errb, code := s.tw("", nil, "setup", "--yes")
	must(t, code == 0 && strings.Contains(out, "Nothing to change") && strings.Contains(out, "Your terminal is left as it is"), "plain setup: %d %s %s", code, out, errb)
	must(t, s.read(rc) == mine, "a later setup changed the shell file:\n%s", s.read(rc))
	out, code = s.typed(s.home, nil, "setup")
	must(t, code == 0 && !strings.Contains(out, "Apply?"), "nothing is left to ask about:\n%s", out)

	// Nothing calls it missing.
	s.tw(randomToken("gh"+"p_", 36), nil, "add", "TW_E2E_LEFT", "--for", "tofu")
	out, _, _ = s.tw("", []string{"SHLVL=1"}, "doctor")
	must(t, !strings.Contains(out, "your shell is not connected") && strings.Contains(out, "left as it is, as you chose") && strings.Contains(out, "left out, as you chose: your shell"),
		"doctor:\n%s", out)

	// The way back is to name it.
	out, errb, code = s.tw("", nil, "setup", "--only", "shell", "--yes")
	must(t, code == 0 && strings.Contains(s.read(rc), ">>> ocluso") && !strings.Contains(out, "left as it is"), "connect it after all: %d %s %s", code, out, errb)
	must(t, shellOf() == "set up", "status says %q", shellOf())
	out, _, _ = s.tw("", nil, "setup", "--yes")
	must(t, strings.Contains(out, "Nothing to change") && !strings.Contains(out, "left as it is"), "the choice was not taken back:\n%s", out)

	// Disconnecting the terminal alone is the same choice.
	out, errb, code = s.tw("", nil, "teardown", "--only", "shell", "--yes")
	must(t, code == 0 && s.read(rc) == mine && strings.Contains(out, "Your terminal is left as it is"), "teardown --only shell: %d %s %s\n%s", code, out, errb, s.read(rc))
	must(t, shellOf() == "left out", "status says %q", shellOf())
	s.tw("", nil, "setup", "--yes")
	must(t, s.read(rc) == mine, "setup put the shell back after it was disconnected:\n%s", s.read(rc))

	// Undoing everything forgets the choice too.
	_, errb, code = s.tw("", nil, "teardown", "--yes")
	must(t, code == 0 && shellOf() == "not set up", "teardown: %d %s, status %q", code, errb, shellOf())
}

// The same for a script, and what the option refuses.
func TestSetupAgentsOnlyOption(t *testing.T) {
	s, rc, mine := agentsOnlyHome(t)

	out, _, code := s.tw("", nil, "setup", "--agents-only", "--dry-run")
	must(t, code == 0 && !strings.Contains(out, ".bashrc") && strings.Contains(out, ".claude"), "the plan leaves the shell file out:\n%s", out)
	out, _, _ = s.tw("", nil, "setup", "--status")
	must(t, strings.Contains(out, "not set up") && !strings.Contains(out, "left out"), "a dry run keeps no choice:\n%s", out)

	out, errb, code := s.tw("", nil, "setup", "--agents-only", "--yes")
	must(t, code == 0 && s.read(rc) == mine && strings.Contains(out, "Your terminal is left as it is"), "setup --agents-only: %d %s %s", code, out, errb)
	out, _, _ = s.tw("", nil, "setup", "--status")
	must(t, strings.Contains(out, "left out"), "status:\n%s", out)

	_, errb, code = s.tw("", nil, "setup", "--agents-only", "--only", "claude", "--yes")
	must(t, code == 64 && strings.Contains(errb, "two different things"), "with --only: %d %s", code, errb)
	_, errb, code = s.tw("", nil, "teardown", "--agents-only", "--yes")
	must(t, code == 64, "teardown has no such option: %d %s", code, errb)

	// A terminal that is connected isn't disconnected by setup: it says how.
	s.tw("", nil, "setup", "--only", "shell", "--yes")
	_, errb, code = s.tw("", nil, "setup", "--agents-only", "--yes")
	must(t, code != 0 && strings.Contains(errb, "connected already") && strings.Contains(errb, "ocluso teardown --only shell"), "connected: %d %s", code, errb)
	must(t, strings.Contains(s.read(rc), ">>> ocluso"), "setup took the shell's lines away")
}

// Somebody who says yes, or names the tools, is offered nothing else.
func TestSetupOffersTheChoiceOnlyWhereItFits(t *testing.T) {
	s, rc, _ := agentsOnlyHome(t)

	out, code := s.typed(s.home, []string{"Apply?", "n"}, "setup", "--only", "shell,claude")
	must(t, code != 0 && !strings.Contains(out, "[a]"), "they named the shell themselves:\n%s", out)

	out, code = s.typed(s.home, []string{"Apply?", "y"}, "setup")
	must(t, code == 0 && strings.Contains(out, "[a] yes, but leave my terminal as it is") && strings.Contains(out, "Open a new terminal") && !strings.Contains(out, "left as it is:"),
		"yes connects both: %d\n%s", code, out)
	must(t, strings.Contains(s.read(rc), ">>> ocluso"), "yes did not connect the shell")
}

// The first run asks the same thing, since that is the setup a new user
// meets. Their keys still leave the shell file, so the answer says what stays
// out, and the end says what the terminal no longer gets by itself.
func TestStartLeavesTheTerminalWhenAsked(t *testing.T) {
	s, rc, mine := agentsOnlyHome(t)
	gh := randomToken("gh"+"p_", 35) + "1"
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte("#!/bin/sh\necho \"gh=${GITHUB_TOKEN:+set}\"\n"), 0o755)
	os.WriteFile(filepath.Join(s.home, rc), []byte(mine+"export GITHUB_TOKEN="+gh+"\n"), 0o644)

	out := onTTY(t, s, s.home, []string{"GITHUB_TOKEN=" + gh}, [][2]string{{"Go ahead?", "a\n"}, {"Done.", ""}}, "start", "--no-check")
	must(t, strings.Contains(out, "[a] yes, but leave ocluso out of my terminal") && strings.Contains(out, "Left out:") && strings.Contains(out, rc),
		"the answer is offered, and the shell file is named as left out:\n%s", out)
	must(t, strings.Contains(out, "no longer gets the keys it moved by itself") && strings.Contains(out, "ocluso run -- COMMAND") && strings.Contains(out, "ocluso setup --only shell"),
		"it says what that means and the way back:\n%s", out)
	must(t, strings.Contains(out, "unset GITHUB_TOKEN") && !strings.Contains(out, "New terminals are ready"), "this terminal still holds the key:\n%s", out)
	want := mine + ": # GITHUB_TOKEN is now in ocluso\n" // the key's line, and nothing of ocluso's own
	must(t, s.read(rc) == want, "the key is gone and nothing was added:\n%s", s.read(rc))
	must(t, strings.Contains(s.read(".claude/settings.json"), "ocluso"), "Claude Code was not connected")
	s.assertNoLeak(gh)
	st, _, _ := s.tw("", nil, "setup", "--status")
	must(t, strings.Contains(st, "left out"), "status:\n%s", st)
	run, errb, code := s.tw("", nil, "run", "--", "gh")
	must(t, code == 0 && strings.Contains(run, "gh=set"), "ocluso run gives the key: %d %s %s", code, run, errb)

	// Later runs keep to it.
	out, errb, code = s.tw("", nil, "start", "--yes", "--no-check")
	must(t, code == 0 && s.read(rc) == want, "a later start changed the shell file: %d %s %s\n%s", code, out, errb, s.read(rc))
}

// With no key in a shell file, the terminal does stay as it is, and the
// answer says so in setup's words.
func TestStartLeavesTheTerminalWithNoKeysThere(t *testing.T) {
	s, rc, mine := agentsOnlyHome(t)
	out := onTTY(t, s, s.home, nil, [][2]string{{"Go ahead?", "a\n"}, {"op://Private/GitHub/token: ", "\n"}}, "start", "--no-check")
	must(t, strings.Contains(out, "[a] yes, but leave my terminal as it is") && strings.Contains(out, "Your terminal is left as it is: ocluso is not in your shell file"),
		"setup's words:\n%s", out)
	must(t, s.read(rc) == mine && strings.Contains(s.read(".claude/settings.json"), "ocluso"), "shell file:\n%s", s.read(rc))

	// Yes alone connects both, as before.
	s2, rc2, _ := agentsOnlyHome(t)
	out = onTTY(t, s2, s2.home, nil, [][2]string{{"Go ahead?", "y\n"}, {"op://Private/GitHub/token: ", "\n"}}, "start", "--no-check")
	must(t, strings.Contains(s2.read(rc2), ">>> ocluso") && !strings.Contains(out, "left as it is:"), "yes:\n%s", out)

	// Nothing to choose with no AI tool to connect.
	s3 := newSandbox(t)
	out = onTTY(t, s3, s3.home, nil, [][2]string{{"Go ahead?", "n\n"}}, "start", "--no-check")
	must(t, !strings.Contains(out, "[a]"), "no AI tool here:\n%s", out)
}

// The same for the app and for scripts, which don't answer questions.
func TestStartAgentsOnlyOption(t *testing.T) {
	s, rc, mine := agentsOnlyHome(t)
	gh := randomToken("gh"+"p_", 35) + "1"
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(filepath.Join(s.home, rc), []byte(mine+"export GITHUB_TOKEN="+gh+"\n"), 0o644)

	out, _, code := s.tw("", nil, "start", "--dry-run", "--agents-only")
	must(t, code == 0 && strings.Contains(out, "connect Claude Code") && !strings.Contains(out, "your shell"), "the plan leaves the shell out:\n%s", out)
	out, errb, code := s.tw("", nil, "start", "--yes", "--no-check", "--agents-only")
	must(t, code == 0 && s.read(rc) == mine+": # GITHUB_TOKEN is now in ocluso\n" && strings.Contains(out, "no longer gets the keys it moved by itself"),
		"start --agents-only: %d %s %s\n%s", code, out, errb, s.read(rc))
	st, _, _ := s.tw("", nil, "setup", "--status")
	must(t, strings.Contains(st, "left out"), "status:\n%s", st)

	s.tw("", nil, "setup", "--only", "shell", "--yes")
	_, errb, code = s.tw("", nil, "start", "--yes", "--agents-only")
	must(t, code != 0 && strings.Contains(errb, "connected already"), "connected: %d %s", code, errb)
}

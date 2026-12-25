package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
)

// onTTY runs ocluso in a terminal, answering each prompt as it appears.
func onTTY(t *testing.T, s *sandbox, dir string, env []string, steps [][2]string, args ...string) string {
	t.Helper()
	cmd := exec.Command(twBin, args...)
	cmd.Dir, cmd.Env = dir, s.env(append([]string{"TERM=dumb"}, env...)...)
	tty, err := pty.Start(cmd)
	must(t, err == nil, "pty: %v", err)
	defer tty.Close()
	all, from := "", 0
	buf := make([]byte, 4096)
	tty.SetReadDeadline(time.Now().Add(40 * time.Second))
	for _, st := range steps {
		for !strings.Contains(all[from:], st[0]) {
			n, err := tty.Read(buf)
			all += string(buf[:n])
			must(t, err == nil || strings.Contains(all[from:], st[0]), "waiting for %q: %s", st[0], all)
		}
		from += strings.Index(all[from:], st[0]) + len(st[0])
		tty.WriteString(st[1])
	}
	for {
		n, err := tty.Read(buf)
		all += string(buf[:n])
		if err != nil {
			break
		}
	}
	cmd.Wait()
	return s.record(strings.ReplaceAll(all, "\r\n", "\n"))
}

// One command and one "y": shell file, .env, MCP settings, tools.
func TestPlainOclusoSetsEverythingUp(t *testing.T) {
	s := newSandbox(t)
	gh, stripe, mcp := randomToken("ghp_", 35)+"1", randomToken("sk_"+"test_", 30)+"2", randomToken("zz", 34)+"3"
	for _, c := range []string{"gh", "npm"} {
		os.WriteFile(filepath.Join(s.fakebin, c), []byte("#!/bin/sh\necho \""+c+" gh=${GITHUB_TOKEN:+set} stripe=${STRIPE_KEY:+set} $STRIPE_KEY\"\n"), 0o755)
	}
	rc := filepath.Join(s.home, ".bashrc")
	os.WriteFile(rc, []byte("export GITHUB_TOKEN="+gh+"\n"), 0o644)
	app := filepath.Join(s.home, "my app")
	os.MkdirAll(app, 0o755)
	_, _, code := s.run(app, "", s.env(), "git", "init", "-q") // a real one: if git can't tell, the file counts as tracked
	must(t, code == 0, "git init")
	// The same GitHub key in both places must end up as one stored key.
	os.WriteFile(filepath.Join(app, ".env"), []byte("PORT=3000\nSTRIPE_KEY="+stripe+"\nGITHUB_TOKEN="+gh+"\n"), 0o600)
	os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"scripts":{"dev":"x"}}`), 0o644)
	os.WriteFile(filepath.Join(app, "package-lock.json"), []byte("{}"), 0o644)
	cur := filepath.Join(s.home, ".cursor", "mcp.json")
	os.MkdirAll(filepath.Dir(cur), 0o755)
	os.WriteFile(cur, []byte(`{"mcpServers":{"linear":{"command":"gh","args":["x"],"env":{"LINEAR_API_KEY":"`+mcp+`"}}}}`), 0o600)

	out, _, code := s.run(app, "", s.env(), twBin)
	must(t, code == 0 && strings.Contains(out, "ocluso help all"), "not a terminal: usage: %s", out)

	out = onTTY(t, s, app, []string{"GITHUB_TOKEN=" + gh}, [][2]string{{"Go ahead?", "n\n"}})
	b, _ := os.ReadFile(rc)
	must(t, strings.Contains(string(b), gh), "no means no: %s", out)

	out = onTTY(t, s, app, []string{"GITHUB_TOKEN=" + gh}, [][2]string{{"Go ahead?", "y\n"}}, "start", "--no-check")
	t.Log(out)
	must(t, strings.Count(out, "Go ahead?") == 1, "one question: %s", out) // it offers a third answer here, so not "[y/N]"
	must(t, strings.Contains(out, "unset GITHUB_TOKEN; . "), "refresh line: %s", out)
	for _, f := range []string{rc, cur, filepath.Join(app, ".env")} {
		b, _ := os.ReadFile(f)
		for _, v := range []string{gh, stripe, mcp} {
			must(t, !strings.Contains(string(b), v), "%s still holds a key", f)
		}
	}
	for _, v := range []string{gh, stripe, mcp} {
		s.assertNoLeak(v)
	}
	list, _, _ := s.tw("", nil, "list", "--json")
	must(t, strings.Count(list, `"name": "`) == 3, "three keys, none twice: %s", list)
	got, _ := s.shell(app, "npm run dev; cd /; npm run dev; gh")
	must(t, strings.Contains(got, "npm gh=set stripe=set [REDACTED:MY_APP_STRIPE_KEY]") && strings.Contains(got, "npm gh= stripe= ") && strings.Contains(got, "gh gh=set stripe= "), "usual commands work: %s", got)

	// Again: nothing left to do, and the short screen from now on.
	out, errb, code := s.run(app, "", s.env(), twBin, "start", "--yes", "--no-check")
	must(t, code == 0 && strings.Contains(out, "Everything is set up already"), "twice: %s %s", out, errb)
	out = onTTY(t, s, app, nil, nil)
	t.Log(out)
	must(t, strings.Contains(out, "npm run dev") && !strings.Contains(out, "[y/N]") && !strings.Contains(out, "Go ahead?") && strings.Contains(out, "ocluso doctor"), "home: %s", out)
	out, _, _ = s.run(app, "", s.env("CLAUDECODE=1"), twBin)
	must(t, strings.Contains(out, "ocluso help all"), "agents get the usage text: %s", out)
}

// Nobody has keys lying around on a new computer: the setup ends with the first one.
func TestPlainOclusoTakesTheFirstKey(t *testing.T) {
	s := newSandbox(t)
	gh, own := randomToken("ghp_", 35)+"1", randomToken("zz", 34)+"2"
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte("#!/bin/sh\necho \"gh ${GITHUB_TOKEN:+set}\"\n"), 0o755)
	out := onTTY(t, s, s.home, nil, [][2]string{{"Go ahead?", "y\n"}, {"input hidden", "\n"}})
	must(t, strings.Contains(out, "ocluso add NAME") && strings.Contains(out, ". ~/.config/ocluso/shell/init.sh"), "skipped: %s", out)
	must(t, !strings.Contains(out, "was updated"), "a first use is no update: %s", out)
	out = onTTY(t, s, s.home, nil, [][2]string{{"input hidden", gh + "\n"}}, "start", "--no-check")
	must(t, !strings.Contains(out, gh) && strings.Contains(out, "Ocluso calls it GITHUB_TOKEN") && strings.Contains(out, "[REDACTED:GITHUB_TOKEN]"), "first key: %s", strings.ReplaceAll(out, gh, "<value>"))
	got, _ := s.shell(s.home, "gh")
	must(t, strings.Contains(got, "gh set"), "gh gets it: %s", got)
	s.assertNoLeak(gh)

	// A key ocluso doesn't know needs a name, and the key is no name.
	s = newSandbox(t)
	out = onTTY(t, s, s.home, nil, [][2]string{{"Go ahead?", "y\n"}, {"input hidden", own + "\n"}, {"What should it be called", "ACME_API_KEY\n"}, {"only `ocluso run`", "\n"}}, "start", "--no-check")
	must(t, strings.Contains(out, "ocluso run -t ACME_API_KEY"), "own name: %s", strings.ReplaceAll(out, own, "<value>"))
	s.assertNoLeak(own)
}

// One broken part must not stop the others, and the home folder's own .env
// is nobody's project.
func TestStartPartsStandAlone(t *testing.T) {
	s := newSandbox(t)
	gh, v := randomToken("ghp_", 35)+"1", randomToken("zz", 34)+"3"
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte("#!/bin/sh\n"), 0o755)
	rc := filepath.Join(s.home, ".bashrc")
	os.WriteFile(rc, []byte("export GITHUB_TOKEN="+gh+"\n"), 0o644)
	os.WriteFile(filepath.Join(s.home, ".env"), []byte("MY_API_KEY="+v+"\n"), 0o600)
	os.MkdirAll(filepath.Join(s.home, ".cursor"), 0o755)
	os.WriteFile(filepath.Join(s.home, ".codeium"), nil, 0o600)
	proj := filepath.Join(s.home, "p")
	os.MkdirAll(filepath.Join(proj, ".git"), 0o755)
	os.Symlink(filepath.Join(s.home, ".env"), filepath.Join(proj, ".env"))
	out, errb, code := s.run(s.home, "", s.env(), twBin, "start", "--dry-run")
	must(t, code == 0 && !strings.Contains(out, "MY_API_KEY"), "home .env: %s %s", out, errb)
	out, errb, code = s.run(proj, "", s.env(), twBin, "start", "--yes", "--no-check")
	b, _ := os.ReadFile(rc)
	e, _ := os.ReadFile(filepath.Join(s.home, ".env"))
	must(t, code == 0 && !strings.Contains(string(b), gh) && strings.Contains(string(e), v) && strings.Contains(out, "Left for you"), "start: %s %s", out, errb)
}

// A new teammate: clone, `ocluso`, one yes for the machine and one for the
// repository, paste the key.
func TestPlainOclusoJoinsATeamRepo(t *testing.T) {
	s := newSandbox(t)
	v := randomToken("zz", 34) + "1"
	os.WriteFile(filepath.Join(s.fakebin, "npm"), []byte("#!/bin/sh\necho \"npm ${STRIPE_KEY:+set}\"\n"), 0o755)
	s.put("repo/.env.example", "PORT=\nSTRIPE_KEY=ocluso://STRIPE_KEY\n")
	s.put("repo/package.json", `{"scripts":{"dev":"x"}}`)
	s.put("repo/package-lock.json", "{}")
	repo := filepath.Join(s.home, "repo")
	c := exec.Command("git", "init", "-q")
	c.Dir, c.Env = repo, append(s.env(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TEMPLATE_DIR=")
	must(t, c.Run() == nil, "git init")

	out := onTTY(t, s, repo, nil, [][2]string{{"Go ahead?", "y\n"}, {"Do you trust this project", "\n"}})
	must(t, strings.Contains(out, "nothing changed"), "no is the default: %s", out)
	out = onTTY(t, s, repo, nil, [][2]string{{"Do you trust this project", "y\n"}, {"STRIPE_KEY: ", v + "\n"}})
	must(t, strings.Contains(out, "npm run dev") && !strings.Contains(out, v), "join: %s", strings.ReplaceAll(out, v, "<value>"))
	got, _ := s.shell(repo, "npm run dev; npm install")
	must(t, strings.Contains(got, "npm set\nnpm \n"), "keys for the app, none for installs: %s", got)
	out = onTTY(t, s, repo, nil, nil)
	must(t, !strings.Contains(out, "[y/N]") && !strings.Contains(out, "Go ahead?"), "asked again: %s", out)
	s.assertNoLeak(v)
}

// Two lines pasted at once, or before the prompt is ready, stay hidden.
func TestHiddenPromptHidesQuickPastes(t *testing.T) {
	s := newSandbox(t)
	for range 15 {
		v, more := randomToken("zz", 34)+"1", randomToken("yy", 34)+"2"
		out := onTTY(t, s, s.home, nil, [][2]string{{"input hidden", v + "\n" + more + "\n"}}, "add", "X_KEY", "--force")
		must(t, !strings.Contains(out, v) && !strings.Contains(out, more), "shown on screen")
	}
}

// `npm run dev &`: a background job may not touch the terminal's settings.
func TestLinkedCommandInBackground(t *testing.T) {
	s := newSandbox(t)
	os.WriteFile(filepath.Join(s.fakebin, "npm"), []byte("#!/bin/sh\necho \"ready ${X_KEY:+set}\"\n"), 0o755)
	s.tw(randomToken("zz", 34)+"1", nil, "add", "X_KEY", "--for", "npm")
	s.tw("", nil, "setup", "--yes", "--only", "shell")
	cmd := exec.Command("bash", "-c", "set -m; . ~/.config/ocluso/shell/init.sh; npm run dev & sleep 3; jobs; kill -9 %1 2>/dev/null; echo over")
	cmd.Dir, cmd.Env = s.home, s.env("TERM=dumb")
	tty, err := pty.Start(cmd)
	must(t, err == nil, "pty: %v", err)
	defer tty.Close()
	tty.SetReadDeadline(time.Now().Add(20 * time.Second))
	all, buf := "", make([]byte, 4096)
	for {
		n, err := tty.Read(buf)
		all += string(buf[:n])
		if err != nil {
			break
		}
	}
	cmd.Wait()
	must(t, strings.Contains(all, "ready set") && !strings.Contains(strings.ToLower(all), "stopped"), "background job: %s", all)
}

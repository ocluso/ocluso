package e2e

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The programs above ocluso, made up (the test build's OCLUSO_TEST_PROCS):
// a shell in an SSH session, started with SSH_CONNECTION. The command itself
// has none, as after `env -u SSH_CONNECTION`.
const sshdChain = `[{"pid":23,"ppid":22,"exe":"/bin/zsh","env":["SSH_CONNECTION=192.0.2.7 50122 192.0.2.1 22"]},` +
	`{"pid":22,"ppid":21,"exe":"/usr/libexec/sshd-session"},{"pid":21,"ppid":1,"exe":"sshd-session"},{"pid":1,"ppid":0,"exe":"/sbin/launchd"}]`

// A tmux server started at the Mac, with a client attached over SSH too.
const tmuxChain = `[{"pid":71,"ppid":70,"exe":"/bin/zsh"},{"pid":70,"ppid":1,"exe":"/opt/homebrew/bin/tmux","argv":["tmux","new"]},{"pid":1,"ppid":0,"exe":"/sbin/launchd"},` +
	`{"pid":80,"ppid":1,"exe":"/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"},{"pid":81,"ppid":80,"exe":"/bin/zsh"},{"pid":82,"ppid":81,"exe":"/opt/homebrew/bin/tmux","argv":["tmux","attach"]},` +
	`{"pid":90,"ppid":1,"exe":"sshd-session"},{"pid":91,"ppid":90,"exe":"/bin/zsh","env":["SSH_CONNECTION=198.51.100.3 4000 192.0.2.1 22"]},{"pid":92,"ppid":91,"exe":"/opt/homebrew/bin/tmux","argv":["tmux","a"]}]`

var viaSSH = []string{"OCLUSO_TEST_PROCS=" + sshdChain}

type remoteAlert struct {
	Kind    string   `json:"kind"`
	Tokens  []string `json:"tokens"`
	Addr    string   `json:"addr"`
	Remote  string   `json:"remote"`
	Refused bool     `json:"refused"`
	Count   int      `json:"count"`
	Open    bool     `json:"open"`
}

func (s *sandbox) remoteAlerts() (out []remoteAlert) {
	s.t.Helper()
	b, _, _ := s.tw("", nil, "alerts", "--all", "--json")
	var v struct{ Alerts []remoteAlert }
	if err := json.Unmarshal([]byte(b), &v); err != nil {
		s.t.Fatalf("alerts --json: %v %s", err, b)
	}
	for _, a := range v.Alerts {
		if a.Kind == "remote" {
			out = append(out, a)
		}
	}
	return out
}

func (s *sandbox) useKey(env []string, name string) (string, int) {
	s.t.Helper()
	out, errb, code := s.tw("", env, "run", "-t", name, "--", "/bin/sh", "-c", "test -n \"$"+name+"\" && echo has-key")
	return out + errb, code
}

func TestRemoteKeysOverSSH(t *testing.T) {
	s := newSandbox(t)
	for _, n := range []string{"GH_TOKEN", "NPM_TOKEN", "OTHER_TOKEN"} {
		if out, errb, code := s.tw(randomToken("ghp_", 36)+"\n", nil, "add", n); code != 0 {
			t.Fatalf("add %s: %s%s", n, out, errb)
		}
	}

	// Handed out, logged as over SSH with the address, and one alert a day.
	for range 3 {
		out, code := s.useKey(viaSSH, "GH_TOKEN")
		must(t, code == 0 && strings.Contains(out, "has-key"), "over ssh: %d %s", code, out)
	}
	log, _, _ := s.tw("", nil, "log", "--json", "-n", "20")
	must(t, regexp.MustCompile(`"remote": ?"ssh from 192.0.2.7"`).MatchString(log), "log has no remote: %s", log)
	al := s.remoteAlerts()
	must(t, len(al) == 1 && al[0].Tokens[0] == "GH_TOKEN" && al[0].Addr == "192.0.2.7" && al[0].Count == 3 && !al[0].Refused, "alerts: %+v", al)
	text, _, _ := s.tw("", nil, "alerts")
	must(t, strings.Contains(text, "GH_TOKEN was used in an SSH session from 192.0.2.7") && strings.Contains(text, "ocluso edit GH_TOKEN --remote"), "alerts: %s", text)
	// At the Mac: nothing new.
	out, code := s.useKey(nil, "GH_TOKEN")
	must(t, code == 0, "at the Mac: %s", out)
	must(t, len(s.remoteAlerts()) == 1, "an alert at the Mac")

	// Letting it out quietly can't be done from SSH; at the Mac it can.
	_, errb, code := s.tw("", viaSSH, "edit", "GH_TOKEN", "--remote")
	must(t, code != 0 && strings.Contains(errb, "can't be done from one") && strings.Contains(errb, "ssh from 192.0.2.7"), "--remote over ssh: %d %s", code, errb)
	out, errb, code = s.tw("", nil, "edit", "GH_TOKEN", "--remote")
	must(t, code == 0 && strings.Contains(out, "without an alert"), "--remote at the Mac: %s%s", out, errb)
	s.tw("", nil, "alerts", "ok")
	out, code = s.useKey(viaSSH, "GH_TOKEN")
	must(t, code == 0, "marked key over ssh: %s", out)
	al = s.remoteAlerts()
	must(t, len(al) == 1 && al[0].Count == 3 && !al[0].Open, "a marked key raised an alert: %+v", al)

	// --no-remote works from anywhere, and refuses with a way out.
	_, errb, code = s.tw("", viaSSH, "edit", "NPM_TOKEN", "--no-remote")
	must(t, code == 0, "--no-remote over ssh: %s", errb)
	out, code = s.useKey(viaSSH, "NPM_TOKEN")
	must(t, code != 0 && !strings.Contains(out, "has-key") && strings.Contains(out, "kept from SSH sessions") && strings.Contains(out, "ocluso edit NPM_TOKEN --remote"), "refused: %d %s", code, out)
	out, code = s.useKey(nil, "NPM_TOKEN")
	must(t, code == 0 && strings.Contains(out, "has-key"), "--no-remote at the Mac: %s", out)
	denied, _, _ := s.tw("", nil, "log", "--event", "denied", "--json")
	must(t, strings.Contains(denied, "NPM_TOKEN") && strings.Contains(denied, "remote: it is kept from SSH sessions"), "not logged: %s", denied)
	found := false
	for _, a := range s.remoteAlerts() {
		found = found || a.Tokens[0] == "NPM_TOKEN" && a.Refused
	}
	must(t, found, "no alert for the refusal")

	// The setting, for keys without a mark.
	_, errb, code = s.tw("", viaSSH, "remote", "refuse")
	must(t, code == 0, "refuse over ssh: %s", errb)
	out, code = s.useKey(viaSSH, "OTHER_TOKEN")
	must(t, code != 0 && strings.Contains(out, "ocluso remote refuse"), "setting: %s", out)
	out, code = s.useKey(viaSSH, "GH_TOKEN")
	must(t, code == 0, "the key's own mark wins: %s", out)
	_, errb, code = s.tw("", viaSSH, "remote", "alert")
	must(t, code != 0 && strings.Contains(errb, "can't be done from one"), "loosened over ssh: %s", errb)
	shown, _, _ := s.tw("", viaSSH, "remote")
	must(t, strings.Contains(shown, "are refused") && strings.Contains(shown, "came in ssh from 192.0.2.7"), "remote: %s", shown)
	_, errb, code = s.tw("", nil, "remote", "alert")
	must(t, code == 0, "alert at the Mac: %s", errb)
	out, code = s.useKey(viaSSH, "OTHER_TOKEN")
	must(t, code == 0, "after remote alert: %s", out)
}

// What else counts as SSH: the variables alone, and tmux with a client that
// is attached over SSH.
func TestRemoteHowSeen(t *testing.T) {
	s := newSandbox(t)
	if out, errb, code := s.tw(randomToken("ghp_", 36)+"\n", nil, "add", "GH_TOKEN"); code != 0 {
		t.Fatalf("add: %s%s", out, errb)
	}
	if out, errb, code := s.tw("", nil, "edit", "GH_TOKEN", "--no-remote"); code != 0 {
		t.Fatalf("--no-remote: %s%s", out, errb)
	}
	out, code := s.useKey([]string{"SSH_CONNECTION=203.0.113.9 1234 192.0.2.1 22"}, "GH_TOKEN")
	must(t, code != 0 && strings.Contains(out, "ssh (only the variables say so) from 203.0.113.9"), "variables: %s", out)
	out, code = s.useKey([]string{"OCLUSO_TEST_PROCS=" + tmuxChain}, "GH_TOKEN")
	must(t, code != 0 && strings.Contains(out, "tmux attached over ssh from 198.51.100.3"), "tmux: %s", out)
	// Without the client over SSH, it is the Mac's tmux.
	local := strings.Replace(tmuxChain, `"exe":"sshd-session"`, `"exe":"/usr/bin/login"`, 1)
	out, code = s.useKey([]string{"OCLUSO_TEST_PROCS=" + local}, "GH_TOKEN")
	must(t, code == 0 && strings.Contains(out, "has-key"), "tmux at the Mac: %s", out)
	shown, _, _ := s.tw("", []string{"OCLUSO_TEST_PROCS=" + local}, "remote", "--json")
	must(t, strings.Contains(shown, `"mux":"tmux"`) && strings.Contains(shown, `"ssh":false`), "remote --json: %s", shown)
}

// A Touch ID key is refused over SSH before anything asks, also when the
// variables were unset. Letting another key out is one Touch ID, at the Mac.
func TestRemoteTouchID(t *testing.T) {
	b := newTouchBox(t)
	b.person("yes")
	out, code := b.do(randomToken("prod_", 36), "add", "PROD_KEY", "--touch-id")
	must(t, code == 0, "add: %s", out)
	b.prompts()
	out, errb, code := b.tw("", append(append([]string{}, b.env...), viaSSH...), "run", "-t", "PROD_KEY", "--", "/bin/sh", "-c", "echo has-key")
	must(t, code != 0 && !strings.Contains(out, "has-key") && strings.Contains(errb, "Touch ID") && strings.Contains(errb, "not over SSH"), "touch id key over ssh: %s%s", out, errb)
	must(t, len(b.prompts()) == 0, "a prompt was shown for an SSH session")
	out, code = b.do("", "edit", "PROD_KEY", "--remote")
	must(t, code != 0 && strings.Contains(out, "stays refused there"), "--remote on a Touch ID key: %s", out)

	b.do(randomToken("ghp_", 36), "add", "GH_TOKEN")
	b.do(randomToken("ghp_", 36), "add", "NPM_TOKEN")
	b.person("cancelled")
	out, code = b.do("", "edit", "NPM_TOKEN", "--remote")
	must(t, code != 0 && len(b.prompts()) == 1, "declined: %s", out)
	b.person("yes")
	out, code = b.do("", "edit", "GH_TOKEN", "--remote")
	must(t, code == 0 && len(b.prompts()) == 1, "--remote at the Mac: %s", out)
	out, code = b.do("", "edit", "GH_TOKEN", "--no-remote") // stricter: no question
	must(t, code == 0 && len(b.prompts()) == 0, "--no-remote asked: %s", out)
	shown, _ := b.do("", "remote", "--json")
	must(t, strings.Contains(shown, `"name":"NPM_TOKEN","gets":"alert"`) && strings.Contains(shown, `"name":"PROD_KEY","gets":"refuse","by":"touch-id"`), "remote --json: %s", shown)
}

// ocluso's SSH agent: an ssh typed in an SSH session signs with the key as
// before, with an alert; --no-remote refuses it there and nowhere else.
func TestRemoteSSHAgent(t *testing.T) {
	s, env := sshBox(t)
	h := newSSHHost(t)
	path := filepath.Join(s.home, ".ssh", "id_work")
	h.allow(keygen(t, path, "ed25519", ""))
	if out, errb, code := s.tw("", env, "keep", path, "--yes"); code != 0 {
		t.Fatalf("keep: %s%s", out, errb)
	}
	remote := append(append([]string{}, env...), viaSSH...)
	out, code := s.ssh(h, remote, path)
	must(t, code == 0 && strings.Contains(out, "welcome"), "ssh in an ssh session: %d %s", code, out)
	time.Sleep(200 * time.Millisecond)
	log, _, _ := s.tw("", env, "log", "--json", "-n", "20")
	must(t, regexp.MustCompile(`"via": ?"ssh"`).MatchString(log) && strings.Contains(log, "ssh from 192.0.2.7"), "log: %s", log)
	b, _, _ := s.tw("", env, "alerts", "--all", "--json")
	must(t, regexp.MustCompile(`"kind": ?"remote"`).MatchString(b) && strings.Contains(b, "ssh-work"), "alerts: %s", b)

	_, errb, code := s.tw("", env, "edit", "ssh-work", "--no-remote")
	must(t, code == 0, "--no-remote: %s", errb)
	out, code = s.ssh(h, remote, path, "-o", "IdentitiesOnly=yes")
	must(t, code != 0 && !strings.Contains(out, "welcome"), "signed in an ssh session: %s", out)
	time.Sleep(200 * time.Millisecond)
	denied, _, _ := s.tw("", env, "log", "--event", "denied", "--json")
	must(t, strings.Contains(denied, "ssh-work") && strings.Contains(denied, "kept from SSH sessions"), "not logged: %s", denied)
	out, code = s.ssh(h, env, path)
	must(t, code == 0 && strings.Contains(out, "welcome"), "at the Mac: %s", out)
}

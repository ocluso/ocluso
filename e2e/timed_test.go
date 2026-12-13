package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type timedBox struct {
	*touchBox
	proj, other string
	conf        string
}

// newTimedBox has a plain key API_KEY and a Touch ID key PROD, and two
// folders. Its settings sit in a short path: sockets have short names.
func newTimedBox(t *testing.T) (*timedBox, string, string) {
	b := newTouchBox(t)
	conf, err := os.MkdirTemp("/tmp", "oc")
	must(t, err == nil, "%v", err)
	conf, _ = filepath.EvalSymlinks(conf)
	b.env = append(b.env, "OCLUSO_HOME="+conf, "OCLUSO_TEST_UNLOCK_IDLE=1s")
	x := &timedBox{touchBox: b, conf: conf, proj: filepath.Join(b.home, "shop"), other: filepath.Join(b.home, "blog")}
	for _, d := range []string{x.proj, filepath.Join(x.proj, "src"), x.other} {
		os.MkdirAll(d, 0o755)
	}
	t.Cleanup(func() {
		b.do("", "lock")
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if _, err := os.Stat(filepath.Join(conf, "unlock.sock")); os.IsNotExist(err) {
				break
			}
		}
		if _, err := os.Stat(filepath.Join(conf, "unlock.sock")); err == nil {
			t.Errorf("the holder did not end")
		}
		os.RemoveAll(conf)
	})
	plain, prod := randomToken("api_", 36), randomToken("prod_", 36)
	out, code := b.do(plain, "add", "API_KEY")
	must(t, code == 0, "%s", out)
	out, code = b.do(prod, "add", "PROD")
	must(t, code == 0, "%s", out)
	out, code = b.do("", "edit", "PROD", "--touch-id")
	must(t, code == 0, "%s", out)
	b.prompts()
	return x, plain, prod
}

// uses runs a command with the keys in dir, as whoever env says, and reports
// whether it got them all.
func (x *timedBox) uses(dir string, env []string, keys ...string) (string, bool) {
	x.t.Helper()
	args := []string{"run"}
	for _, k := range keys {
		args = append(args, "-t", k)
	}
	script := ""
	for _, k := range keys {
		script += `[ -n "$` + k + `" ] && `
	}
	out, errb, _ := x.run(dir, "", x.sandbox.env(append(append([]string{}, x.env...), env...)...), twBin, append(args, "--", "sh", "-c", script+"echo GOT")...)
	return out + errb, strings.Contains(out, "GOT")
}

var (
	claude1 = []string{"CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=11111111-aaaa-4aaa-8aaa-111111111111"}
	claude2 = []string{"CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=22222222-bbbb-4bbb-8bbb-222222222222"}
)

func TestTimedFolder(t *testing.T) {
	x, _, _ := newTimedBox(t)
	out, code := x.agent("lock", x.proj, "--every", "1h")
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "an agent chose what asks: %s", out)
	out, code = x.do("", "lock", x.proj, "--every", "1h")
	must(t, code == 0 && strings.Contains(out, "once per 1 hour"), "%s", out)

	// A plain key, here and elsewhere.
	out, got := x.uses(filepath.Join(x.proj, "src"), nil, "API_KEY")
	must(t, got, "refused after yes: %s", out)
	p := x.prompts()
	must(t, len(p) == 1 && strings.Contains(p[0], "shop") && strings.Contains(p[0], "for 1 hour"), "prompts: %q", p)
	_, got = x.uses(x.proj, nil, "API_KEY")
	must(t, got && len(x.prompts()) == 0, "asked again inside the window")
	_, got = x.uses(x.other, nil, "API_KEY")
	must(t, got && len(x.prompts()) == 0, "asked outside the folder")

	// Another asker needs its own yes, and one prompt opens every key.
	out, got = x.uses(x.proj, claude1, "API_KEY", "PROD")
	must(t, got, "%s", out)
	must(t, strings.Contains(out, "are open for claude-code") && strings.Contains(out, "ocluso lock"), "nothing said that they are open: %s", out)
	p = x.prompts()
	must(t, len(p) == 1 && strings.Contains(p[0], "claude"), "the agent's prompts: %q", p)
	out, got = x.uses(x.proj, claude1, "PROD", "API_KEY")
	must(t, got && len(x.prompts()) == 0, "asked the same agent twice: %s", out)
	x.person("cancelled")
	out, got = x.uses(x.proj, claude2, "API_KEY", "PROD")
	must(t, !got, "another conversation got in on the first one's approval: %s", out)
	must(t, len(x.prompts()) == 1, "declined, and asked more than once")
	x.person("yes")

	// Settings: an .ocluso.toml can't turn it off, and the list says what is open.
	out, _ = x.do("", "lock", "--list")
	must(t, strings.Contains(out, "shop") && strings.Contains(out, "every 1h") && strings.Contains(out, "claude-code"), "%s", out)
	js, _, _ := x.run(x.home, "", x.sandbox.env(x.env...), twBin, "lock", "--list", "--json")
	var l struct {
		Folders map[string]string
		Open    []struct{ Who string }
	}
	must(t, json.Unmarshal([]byte(js), &l) == nil && l.Folders[x.proj] == "1h0m0s" && len(l.Open) == 2, "%s", js)

	// Closed by hand, then by the screen.
	out, code = x.agent("lock")
	must(t, code == 0 && strings.Contains(out, "Closed 2"), "%s", out)
	_, got = x.uses(x.proj, nil, "API_KEY")
	must(t, got && len(x.prompts()) == 1, "open after ocluso lock")
	os.WriteFile(filepath.Join(x.mac, "screen"), []byte("locked"), 0o600)
	time.Sleep(500 * time.Millisecond)
	os.Remove(filepath.Join(x.mac, "screen"))
	_, got = x.uses(x.proj, nil, "API_KEY")
	must(t, got && len(x.prompts()) == 1, "open after the screen locked")

	out, code = x.do("", "lock", x.proj, "--off")
	must(t, code == 0, "%s", out)
	x.do("", "lock")
	_, got = x.uses(x.proj, nil, "API_KEY")
	must(t, got && len(x.prompts()) == 0, "asked after --off")
}

func TestTimedKey(t *testing.T) {
	x, _, _ := newTimedBox(t)
	out, code := x.do("", "edit", "API_KEY", "--every", "15m")
	must(t, code != 0 && strings.Contains(out, "doesn't ask for Touch ID"), "%s", out)
	out, code = x.do("", "edit", "PROD", "--every", "15m")
	must(t, code == 0 && strings.Contains(out, "once per 15 minutes"), "%s", out)
	for i, want := range []int{1, 0, 0} {
		out, got := x.uses(x.other, nil, "PROD")
		must(t, got, "%s", out)
		must(t, len(x.prompts()) == want, "use %d", i)
	}
	// Replaced inside the window: the new value, never the old one.
	newer := randomToken("prod_", 36)
	out, code = x.do(newer, "rotate", "PROD", "--stdin")
	must(t, code == 0, "%s", out)
	x.prompts()
	out, _, _ = x.run(x.other, "", x.sandbox.env(x.env...), twBin, "run", "-t", "PROD", "--", "sh", "-c", `[ "$PROD" = "`+newer+`" ] && echo NEW`)
	must(t, strings.Contains(out, "NEW"), "an old value after rotate: %s", out)
	x.prompts()
	out, code = x.do("", "edit", "PROD", "--every", "0")
	must(t, code == 0, "%s", out)
	x.do("", "lock")
	for range 2 {
		_, got := x.uses(x.other, nil, "PROD")
		must(t, got && len(x.prompts()) == 1, "--every 0 must ask at every use")
	}
}

// The SSH agent asks for whoever runs ssh. One person's yes must not open the
// key for an AI agent that uses the same SSH agent.
func TestTimedSSH(t *testing.T) {
	b := newTouchBox(t)
	s, env := sshBox(t)
	env = append(append(env, b.env...), "OCLUSO_TEST_UNLOCK_IDLE=1s")
	b.sandbox = s
	conf := strings.TrimPrefix(env[0], "OCLUSO_HOME=")
	t.Cleanup(func() {
		s.tw("", env, "lock")
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if _, err := os.Stat(filepath.Join(conf, "unlock.sock")); os.IsNotExist(err) {
				break
			}
		}
	})
	h := newSSHHost(t)
	path := filepath.Join(s.home, ".ssh", "id_ed25519")
	h.allow(keygen(t, path, "ed25519", ""))
	out, errb, code := s.tw("", env, "keep", path, "--yes")
	must(t, code == 0, "keep: %s%s", out, errb)
	out, errb, code = s.tw("", env, "lock", s.home, "--every", "1h")
	must(t, code == 0, "lock: %s%s", out, errb)
	b.prompts()
	ssh := func(who ...string) bool {
		t.Helper()
		out, _ := s.ssh(h, append(append([]string{}, env...), who...), path, "-o", "IdentitiesOnly=yes")
		return strings.Contains(out, "welcome")
	}
	must(t, ssh(), "refused after yes")
	must(t, len(b.prompts()) == 1, "the first use must ask once")
	must(t, ssh(), "refused inside the window")
	must(t, len(b.prompts()) == 0, "asked again inside the window")
	b.person("cancelled")
	must(t, !ssh(claude1...), "an AI agent used the key on a person's approval")
	p := b.prompts()
	must(t, len(p) == 1 && strings.Contains(p[0], "claude"), "prompts: %q", p)
}

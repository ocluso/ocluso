package e2e

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type finding struct {
	ID, Title, Status, Detail, Fix string
	Files                          []struct {
		Tool  string
		Paths []string
	}
}

// doctor runs `ocluso doctor` in a shell that has read the startup files, after
// running script there, and returns what is wrong.
func (s *sandbox) doctor(script string, extra ...string) (bad []finding, raw string) {
	s.t.Helper()
	start := time.Now()
	out, code := s.shell(s.home, script+"\n ocluso doctor --json", extra...)
	if d := time.Since(start); d > 5*time.Second {
		s.t.Errorf("doctor took %s", d)
	}
	i := strings.Index(out, "{\n")
	must(s.t, i >= 0, "no JSON: %s", out)
	var r struct {
		OK     bool
		Checks []finding
	}
	err := json.NewDecoder(strings.NewReader(out[i:])).Decode(&r)
	must(s.t, err == nil, "doctor --json: %v\n%s", err, out)
	worst := 0
	for _, c := range r.Checks {
		must(s.t, c.ID != "" && c.Title != "" && c.Detail != "" && (c.Status == "ok") == (c.Fix == ""), "incomplete: %+v", c)
		if c.Status == "fail" {
			worst = 2
		} else if c.Status == "warn" && worst == 0 {
			worst = 1
		}
		if c.Status != "ok" {
			bad = append(bad, c)
		}
	}
	must(s.t, code == worst && r.OK == (worst == 0), "exit %d, worst %d", code, worst)
	return bad, out
}

// doctorAfterUpdate: the files setup wrote differ from what this ocluso wants.
func (s *sandbox) doctorAfterUpdate(t *testing.T) {
	t.Helper()
	conf := filepath.Join(s.home, ".config", "ocluso")
	initsh, manifest := filepath.Join(conf, "shell", "init.sh"), filepath.Join(conf, "setup-manifest.json")
	setupOf := func() finding {
		t.Helper()
		bad, raw := s.doctor("")
		must(t, len(bad) == 1 && bad[0].ID == "setup" && bad[0].Fix == "ocluso setup", "%+v\n%s", bad, raw)
		return bad[0]
	}
	b, err := os.ReadFile(initsh)
	must(t, err == nil, "%v", err)
	os.WriteFile(initsh, append(b, "# old\n"...), 0o600)
	f := setupOf()
	must(t, f.Detail == "ocluso's part is missing or out of date for your shell (~/.config/ocluso/shell/init.sh)", "changed by hand: %s", f.Detail)

	// An older ocluso wrote that file, and recorded it.
	record, _ := os.ReadFile(manifest)
	old := strings.ReplaceAll(string(record), fmt.Sprintf("%x", sha256.Sum256(b)), fmt.Sprintf("%x", sha256.Sum256(append(b[:len(b):len(b)], "# old\n"...))))
	must(t, old != string(record), "init.sh is not in the record: %s", record)
	os.WriteFile(manifest, []byte(old), 0o600)
	f = setupOf()
	must(t, f.Detail == "ocluso was updated, but your shell still uses the older setup (~/.config/ocluso/shell/init.sh)", "updated: %s", f.Detail)
	must(t, len(f.Files) == 1 && f.Files[0].Tool == "Shell" && len(f.Files[0].Paths) == 1, "files: %+v", f.Files)
	s.shell(s.home, "ocluso setup --yes")
	must(t, s.countBad("") == 0, "setup did not fix it")
}

// Every finding is caused on purpose, and the suggested fix is typed as is.
func TestDoctorFixesWork(t *testing.T) {
	s := newSandbox(t)
	old, val := randomToken("gh"+"p_", 36), randomToken("gh"+"p_", 36)
	conf := filepath.Join(s.home, ".config", "ocluso")
	os.WriteFile(filepath.Join(s.home, ".bashrc"), nil, 0o644)

	bad, _ := s.doctor("")
	must(t, len(bad) == 2 && bad[0].Fix == "ocluso start" && bad[1].Fix == "ocluso setup", "new machine: %+v", bad)
	s.tw(old, nil, "add", "GITHUB_TOKEN", "--for", "tofu")
	s.tw(val, nil, "rotate", "GITHUB_TOKEN")
	bad, _ = s.doctor("")
	must(t, len(bad) == 2 && bad[0].ID == "path" && strings.HasPrefix(bad[0].Fix, "ocluso setup"), "before setup: %+v", bad)
	_, e, code := s.tw("", nil, "setup", "--yes")
	must(t, code == 0, "setup: %s", e)
	bad, raw := s.doctor("")
	must(t, len(bad) == 0, "healthy: %+v", bad)
	out, _ := s.shell(s.home, "ocluso doctor")
	must(t, strings.HasPrefix(out, "Everything works."), "text: %s", out)

	gone := filepath.Join(s.root, "gone's \x1b[31m repo")
	// fixed types the fix of the one finding in the shell that showed it.
	fixed := func(name, id, script, stdin, edit string) {
		t.Helper()
		bad, raw := s.doctor(script)
		must(t, len(bad) == 1 && bad[0].ID == id, "%s: %+v\n%s", name, bad, raw)
		fix, _, _ := strings.Cut(bad[0].Fix, "   (")
		fix, _, _ = strings.Cut(fix, ", then open a new terminal")
		fix = strings.ReplaceAll(fix, "ocluso setup", "ocluso setup --yes")
		fix = strings.ReplaceAll(fix, "ocluso cleanup", "ocluso cleanup --yes")
		if edit != "" {
			must(t, strings.Contains(fix, edit), "%s: fix is %q", name, fix)
			_, fix, _ = strings.Cut(fix, edit)
		}
		if stdin != "" {
			fix = "printf %s '" + stdin + "' | " + fix
		}
		bad, raw = s.doctor(script + "\n{ " + fix + "; } >/dev/null")
		must(t, len(bad) == 0, "%s: not fixed by %q: %+v", name, fix, bad)
	}

	fixed("open PATH order", "path", `PATH="`+s.fakebin+`:$PATH"`, "", "")
	fixed("opened before setup", "path", `PATH="$HOME/.local/bin:`+s.fakebin+`:/usr/bin:/bin"`, "", "")
	// A login shell inside another one moves the system's folders to the front;
	// the startup file puts ocluso first again.
	must(t, s.countBadEnv("PATH="+s.home+"/.local/bin:"+s.fakebin+":"+conf+"/shims:/usr/bin:/bin") == 0, "nested login shell")
	fixed("plain value", "variables", "export GITHUB_TOKEN="+val, "", "")
	fixed("old value, other name", "variables", "export SOMETHING="+old, "", "")
	must(t, s.countBad("export GITHUB_TOKEN=short") == 0, "a short value was reported")
	must(t, s.countBad("export OCLUSO_ACTIVE=1 GITHUB_TOKEN="+val) == 0, "reported under ocluso run")

	rc := filepath.Join(s.home, ".bashrc")
	clean, _ := os.ReadFile(rc)
	for _, v := range []string{val, old} {
		os.WriteFile(rc, append([]byte("export GITHUB_TOKEN="+v+"\n"), clean...), 0o644)
		fixed("exported in .bashrc", "variables", "", "", "")
	}
	os.WriteFile(rc, append([]byte("if true; then export GITHUB_TOKEN="+val+"; fi\nexport GITHUB_TOKEN=\"$GITHUB_TOKEN\"\n"), clean...), 0o644)
	bad, _ = s.doctor("")
	must(t, len(bad) == 1 && bad[0].Fix == "unset GITHUB_TOKEN", "unclear line: %+v", bad)
	os.WriteFile(rc, clean, 0o644)

	os.Chmod(filepath.Join(conf, "tokens.json"), 0o644)
	fixed("readable list", "permissions", "", "", "")
	os.Chmod(filepath.Join(conf, "shims", "tofu"), 0o777)
	fixed("writable shim", "permissions", "", "", "")
	os.Chmod(filepath.Join(conf, "shims", "tofu"), 0o600)
	s.fixOne(t, "shims", "ocluso shims sync")
	os.Remove(filepath.Join(conf, "shims", "tofu"))
	s.fixOne(t, "shims", "ocluso shims sync")
	os.WriteFile(filepath.Join(conf, "shims", "tofu"), []byte("#!/bin/sh\n"), 0o755)
	s.fixOne(t, "shims", "ocluso shims sync")

	// The ocluso that setup used was deleted.
	s.run(s.home, "", s.env("OCLUSO_BIN="+filepath.Join(s.root, "gone", "ocluso")), twBin, "setup", "--yes", "--bin", filepath.Join(s.root, "gone", "ocluso"))
	bad, _ = s.doctor("")
	must(t, len(bad) >= 1 && bad[0].Fix == "ocluso setup", "gone binary: %+v", bad)
	s.shell(s.home, "ocluso setup --yes")
	must(t, s.countBad("") == 0, "gone binary not fixed")

	initsh := filepath.Join(conf, "shell", "init.sh")
	b, _ := os.ReadFile(initsh)
	os.WriteFile(initsh, append(b, "# old\n"...), 0o600)
	fixed("setup out of date", "setup", "", "", "")
	s.doctorAfterUpdate(t)

	s.shell(s.home, "cd "+s.krDir+" && rm -rf ocluso/*")
	fixed("no stored value", "values", "", val+"2", "")

	set := func(args ...string) { s.tw("", nil, append([]string{"edit", "GITHUB_TOKEN"}, args...)...) }
	set("--expires", "2020-01-01")
	fixed("expired", "keys", "", val+"3", "")
	set("--expires", "never", "--rotate-every", "5d") // inside the default warning window
	bad, _ = s.doctor("")
	must(t, len(bad) == 1 && bad[0].Status == "warn" && strings.HasPrefix(bad[0].Fix, "ocluso rotate GITHUB_TOKEN"), "due: %+v", bad)
	set("--rotate-every", "never")

	for _, dir := range []string{gone, filepath.Join(s.root, "gone too")} {
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, ".ocluso.toml"), []byte("tokens = [\"GITHUB_TOKEN\"]\n"), 0o644)
		_, e, code = s.run(dir, "", s.env(), twBin, "trust", "--yes")
		must(t, code == 0, "trust: %s", e)
		os.RemoveAll(dir)
	}
	fixed("deleted folders", "approvals", "", "", "")

	os.WriteFile(filepath.Join(s.fakebin, "ocluso"), []byte("#!/bin/sh\necho ocluso 0.1.0\n"), 0o755)
	fixed("two installed", "installs", "", "", "")

	trusted := filepath.Join(conf, "trusted-projects.json")
	os.WriteFile(trusted, []byte("{"), 0o600)
	bad, _ = s.doctor("")
	must(t, len(bad) == 1 && bad[0].ID == "approvals", "damaged approvals: %+v", bad)
	os.Remove(trusted)
	man := filepath.Join(conf, "setup-manifest.json")
	os.WriteFile(man, []byte("{"), 0o600)
	fixed("damaged record", "setup", "", "", "")
	tokens := filepath.Join(conf, "tokens.json")
	b, _ = os.ReadFile(tokens)
	os.WriteFile(tokens, []byte("{"), 0o600)
	bad, _ = s.doctor("")
	must(t, len(bad) == 1 && bad[0].ID == "settings" && bad[0].Status == "fail", "damaged list: %+v", bad)
	os.WriteFile(tokens, b, 0o600)

	// Started by the app: no shell to judge.
	o, e, code := s.tw("", nil, "doctor", "--json")
	must(t, code == 0 && !strings.Contains(o, `"path"`), "from the app: %s%s", o, e)
	must(t, !strings.Contains(raw, "\x1b"), "control characters printed")
	for _, o := range s.outputs {
		must(t, !strings.Contains(o, val) && !strings.Contains(o, old), "a value was printed: %s", o)
	}
}

func (s *sandbox) countBad(script string) int {
	s.t.Helper()
	bad, _ := s.doctor(script)
	return len(bad)
}

func (s *sandbox) countBadEnv(env ...string) int {
	s.t.Helper()
	bad, _ := s.doctor("", env...)
	return len(bad)
}

func (s *sandbox) fixOne(t *testing.T, id, fix string) {
	t.Helper()
	bad, _ := s.doctor("")
	must(t, len(bad) >= 1 && bad[0].ID == id && bad[0].Fix == fix, "%s: %+v", id, bad)
	s.shell(s.home, fix)
	must(t, s.countBad("") == 0, "%s: not fixed", id)
}

// Moving over from tokenward, guided by doctor alone.
func TestDoctorLeftovers(t *testing.T) {
	s := newSandbox(t)
	oldDir := filepath.Join(s.home, ".config", "tokenward")
	legacy := []string{"OCLUSO_HOME=" + oldDir, "OCLUSO_SERVICE=tokenward"}
	s.tw(randomToken("gh"+"p_", 36), legacy, "add", "ONE")
	s.tw(randomToken("gh"+"p_", 36), legacy, "add", "TWO")
	os.WriteFile(filepath.Join(oldDir, "setup-manifest.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(s.home, ".bashrc"), nil, 0o644)
	// What the old program's teardown leaves behind.
	os.WriteFile(filepath.Join(s.fakebin, "tokenward"), []byte("#!/bin/sh\nrm ~/.config/tokenward/setup-manifest.json\n"), 0o755)
	// `security` stands in for deleting the one value that was replaced since.
	os.WriteFile(filepath.Join(s.fakebin, "security"), []byte("#!/bin/sh\n[ \"$*\" = 'delete-generic-password -s tokenward -a TWO' ] && rm "+s.krDir+"/tokenward/*\n"), 0o755)
	s.shell(s.home, "ocluso setup --yes")
	for _, want := range []string{"ocluso migrate --from-tokenward", "tokenward teardown", "ocluso migrate --from-tokenward --remove-old", "security delete-generic-password -s tokenward -a TWO"} {
		var step *finding
		bad, _ := s.doctor("")
		for i := range bad {
			if bad[i].ID == "tokenward" {
				step = &bad[i]
			}
		}
		must(t, step != nil && strings.HasPrefix(step.Fix, want), "want %q: %+v", want, bad)
		fix, _, _ := strings.Cut(step.Fix, "   (")
		fix, _, _ = strings.Cut(fix, ", then open")
		out, code := s.shell(s.home, fix)
		must(t, code == 0, "%s: %s", fix, out)
		if want == "tokenward teardown" {
			s.tw(randomToken("gh"+"p_", 36), nil, "rotate", "TWO")
		}
	}
	must(t, s.countBad("") == 0, "leftovers remain")
}

// doctor must never talk the user into deleting a key that is not proven old.
func TestDoctorKeepsTokenwardKeys(t *testing.T) {
	s := newSandbox(t)
	oldDir := filepath.Join(s.home, ".config", "tokenward")
	legacy := []string{"OCLUSO_HOME=" + oldDir, "OCLUSO_SERVICE=tokenward"}
	os.WriteFile(filepath.Join(s.home, ".bashrc"), nil, 0o644)
	key := func() string { return randomToken("gh"+"p_", 36) }
	s.tw(key(), legacy, "add", "ONE")
	s.shell(s.home, "ocluso setup --yes")
	s.tw("", nil, "migrate", "--from-tokenward")
	leftover := func() (f finding) {
		t.Helper()
		_, raw := s.doctor("")
		must(t, !strings.Contains(raw, "rm -r") && !strings.Contains(raw, "everything in it"), "advises deleting the folder: %s", raw)
		var r struct{ Checks []finding }
		json.Unmarshal([]byte(raw[strings.Index(raw, "{\n"):]), &r)
		for _, c := range r.Checks {
			if c.ID == "tokenward" {
				f = c
			}
		}
		return f
	}
	noDelete := func(name string, f finding) {
		t.Helper()
		must(t, !strings.Contains(f.Fix, "delete-generic") && !strings.Contains(f.Fix, "--remove-old"), "%s: %+v", name, f)
	}
	// Replaced in tokenward after the copy: that one is the current key.
	s.tw(key(), legacy, "rotate", "ONE")
	f := leftover()
	noDelete("newer", f)
	must(t, f.Status == "warn" && strings.Contains(f.Detail, "newer") && strings.HasSuffix(f.Fix, "ocluso rotate ONE"), "newer: %+v", f)
	s.tw(key(), nil, "rotate", "ONE")
	f = leftover()
	must(t, strings.Contains(f.Fix, "-a ONE"), "now it is old: %+v", f)
	// Another key with the same name.
	s.tw("", nil, "rm", "ONE", "--yes")
	s.tw(key(), nil, "add", "ONE")
	f = leftover()
	noDelete("unrelated", f)
	must(t, strings.Contains(f.Detail, "not the same key"), "unrelated: %+v", f)

	tokens := filepath.Join(oldDir, "tokens.json")
	os.WriteFile(tokens, []byte(`{"tokens":[{"name":"WORK","env":["AWS_PROFILE"],"aws_profile":"work","store":"aws-profile"}]}`), 0o600)
	f = leftover()
	must(t, f.Fix == "ocluso migrate --from-tokenward", "AWS profile: %+v", f)
	os.WriteFile(tokens, []byte(`{"tokens":[`), 0o600)
	f = leftover()
	noDelete("damaged", f)
	must(t, f.Status == "warn" && strings.Contains(f.Detail, "can't be read"), "damaged: %+v", f)
}

// Replacing an installed copy must not break what starts it by its path.
func TestDoctorFindsLostPrograms(t *testing.T) {
	s := newSandbox(t)
	os.WriteFile(filepath.Join(s.home, ".bashrc"), nil, 0o644)
	v := randomToken("", 30) + "1a"
	s.tw(v, nil, "add", "MINE")
	local := filepath.Join(s.home, ".local", "bin", "ocluso")
	other := filepath.Join(s.root, "it's old", "ocluso")
	os.MkdirAll(filepath.Dir(other), 0o755)
	b, _ := os.ReadFile(twBin)
	os.WriteFile(other, b, 0o755)
	path := "PATH=" + filepath.Dir(local) + ":" + s.fakebin + ":" + filepath.Dir(other) + ":/usr/bin:/bin"

	// The old copy moved an MCP key and installed a git hook.
	cfg := filepath.Join(s.home, ".cursor", "mcp.json")
	os.MkdirAll(filepath.Dir(cfg), 0o755)
	os.WriteFile(cfg, []byte(`{"mcpServers": {"one": {"command": "true", "env": {"ONE_API_KEY": "`+randomToken("", 30)+`1a"}}}}`), 0o600)
	r := s.newRepo("repo")
	r.env = append(r.env, "OCLUSO_BIN="+other)
	s.run(s.home, "", r.env, other, "setup", "--yes")
	_, e, code := s.run(s.home, "", r.env, other, "mcp-keys", "move", "--yes")
	must(t, code == 0, "move: %s", e)
	_, e, code = s.run(r.dir, "", r.env, other, "commit-check", "--install")
	must(t, code == 0, "install: %s", e)
	b, _ = os.ReadFile(cfg)
	must(t, strings.Contains(string(b), "it's old"), "config: %s", b)

	bad, _ := s.doctor("", path)
	must(t, len(bad) == 1 && bad[0].ID == "installs" && strings.HasPrefix(bad[0].Fix, "ln -sf "), "two copies: %+v", bad)
	fix, _, _ := strings.Cut(bad[0].Fix, "   (")
	s.shell(s.home, fix, path)
	must(t, s.countBadEnv(path) == 0, "two copies: not fixed")
	start := exec.Command(other, "version")
	must(t, start.Run() == nil, "the old path no longer works")

	// Deleted by hand instead: every place is found, and fixed by what it says.
	os.Remove(other)
	bad, _ = s.doctor("", path)
	ids := ""
	for _, f := range bad {
		ids += f.Title + "; "
	}
	must(t, strings.Contains(ids, "MCP servers") && strings.Contains(ids, "Git hook"), "lost programs: %+v", bad)
	// Meanwhile the hook uses the ocluso on PATH.
	r.write("f", v+"\n")
	r.git("add", "-A")
	out, code := r.try("commit", "-m", "x")
	must(t, code != 0 && strings.Contains(out, "f:1  MINE"), "hook without its program: %s", out)
	for range 4 {
		bad, _ = s.doctor("", path)
		for _, f := range bad {
			if f.ID == "starts" {
				s.shell(s.home, strings.ReplaceAll(f.Fix, "ocluso setup", "ocluso setup --yes"), path)
				break
			}
		}
	}
	must(t, s.countBadEnv(path) == 0, "lost programs: not fixed: %+v", bad)

	// A cloned project's settings are not a reason to suggest a command.
	evil := s.newRepo("evil")
	evil.write(".mcp.json", `{"mcpServers":{"x":{"command":"/nowhere/ocluso","args":["mcp-run","--","sh"],"env":{"K":"{{ocluso:MINE}}"}}}}`)
	out, _ = s.shell(evil.dir, "ocluso doctor", path)
	must(t, !strings.Contains(out, "/nowhere"), "repeats a project's path: %s", out)
}

func TestDoctorManagerMissing(t *testing.T) {
	s := newSandbox(t)
	os.WriteFile(filepath.Join(s.home, ".bashrc"), nil, 0o644)
	s.shell(s.home, "ocluso setup --yes")
	s.tw(randomToken("", 30), nil, "add", "MINE")
	tokens := filepath.Join(s.home, ".config", "ocluso", "tokens.json")
	b, _ := os.ReadFile(tokens)
	b = []byte(strings.Replace(string(b), `"tokens": [`, `"tokens": [{"name":"AWAY","env":["AWAY"],"store":"doppler","from":"doppler://p/c/AWAY","created_at":"2026-12-01T00:00:00Z"},`, 1))
	os.WriteFile(tokens, b, 0o600)
	bad, _ := s.doctor("")
	// The entry was written by hand, so ocluso's record of its settings says so too.
	must(t, len(bad) == 2 && bad[1].ID == "record" && strings.Contains(bad[1].Fix, "ocluso changes"), "%+v", bad)
	bad = bad[:1]
	must(t, len(bad) == 1 && bad[0].ID == "sources" && strings.Contains(bad[0].Detail, "AWAY") && strings.Contains(bad[0].Fix, "doppler"), "%+v", bad)
	ran := filepath.Join(s.root, "ran")
	os.WriteFile(filepath.Join(s.fakebin, "doppler"), []byte("#!/bin/sh\ntouch '"+ran+"'\n"), 0o755)
	bad, _ = s.doctor("")
	must(t, len(bad) == 1 && bad[0].ID == "record", "still reported: %+v", bad)
	_, err := os.Stat(ran)
	must(t, err != nil, "doctor ran the manager's tool")
}

package e2e

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
)

// typed runs ocluso in a terminal. say holds questions, each with its answer:
// an answer is typed when its question shows up after the one before.
func (s *sandbox) typed(dir string, say []string, args ...string) (string, int) {
	s.t.Helper()
	cmd := exec.Command(twBin, args...)
	cmd.Dir, cmd.Env = dir, s.env("TERM=dumb")
	tty, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 60, Cols: 200})
	must(s.t, err == nil, "pty: %v", err)
	defer tty.Close()
	stop := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
	defer stop.Stop()
	out, from := "", 0
	for buf := make([]byte, 4096); ; {
		n, err := tty.Read(buf)
		out += string(buf[:n])
		for len(say) > 1 {
			at := strings.Index(out[from:], say[0])
			if at < 0 {
				break
			}
			from += at + len(say[0])
			time.Sleep(50 * time.Millisecond) // until a hidden prompt has turned the echo off
			io.WriteString(tty, say[1]+"\n")
			say = say[2:]
		}
		if err != nil {
			break
		}
	}
	cmd.Wait()
	must(s.t, len(say) == 0, "never asked %q:\n%s", say, out)
	return s.record(strings.ReplaceAll(out, "\r\n", "\n")), cmd.ProcessState.ExitCode()
}

// A developer who types the project's name is told what belongs there, and one
// who doesn't know the names is shown them.
func TestProjectInitFindsKeys(t *testing.T) {
	s := newSandbox(t)
	repo := filepath.Join(s.root, "infra", "cloudflare")
	put := func(name, text string) {
		p := filepath.Join(repo, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(text), 0o644)
	}
	put("prod/providers.tf", "provider \"cloudflare\" {}\n")
	put("scripts/rotate.py", "import os\nt = os.environ[\"SCALR_TOKEN\"]\n")
	file := filepath.Join(repo, ".ocluso.toml")
	init := func(env []string, args ...string) (string, int) {
		out, errb, code := s.run(repo, "", s.env(env...), twBin, append([]string{"project", "init"}, args...)...)
		return out + errb, code
	}
	written := func() string { b, _ := os.ReadFile(file); return string(b) }

	out, code := init(nil, "cloudflare")
	must(t, code != 0 && strings.Contains(out, "no key is called cloudflare") && strings.Contains(out, "ocluso project init") && written() == "", "no keys yet: %s", out)
	s.tw(randomToken("cf_", 37), nil, "add", "CLOUDFLARE_API_TOKEN")
	out, code = init(nil, "cloudflare")
	must(t, code != 0 && strings.Contains(out, "Did you mean CLOUDFLARE_API_TOKEN? ocluso project init CLOUDFLARE_API_TOKEN") && written() == "", "a provider's name: %s", out)

	for _, env := range [][]string{nil, {"CLAUDECODE=1"}} {
		out, code = init(env)
		must(t, code != 0 && strings.Contains(out, "CLOUDFLARE_API_TOKEN, SCALR_TOKEN") && strings.Contains(out, "For example: ocluso project init CLOUDFLARE_API_TOKEN\n") && written() == "", "no names, no terminal: %s", out)
	}

	out, code = s.typed(repo, []string{"(q stops): ", "q"}, "project", "init")
	must(t, code != 0 && strings.Contains(out, "Nothing was written") && written() == "", "stopped: %s", out)
	key := randomToken("sc_", 37)
	out, code = s.typed(repo, []string{"(q stops): ", "cloudflare", "(q stops): ", "1, SCALR_TOKEN", "Return for tofu terraform", "", "SCALR_TOKEN: ", key}, "project", "init")
	t.Log(out)
	must(t, code == 0 && strings.Contains(out, "Did you mean CLOUDFLARE_API_TOKEN?") && strings.Contains(written(), `tokens = ["CLOUDFLARE_API_TOKEN", "SCALR_TOKEN"]`) && strings.Contains(written(), `commands = ["tofu", "terraform"]`), "asked again: %s\n%s", out, written())
	must(t, !strings.Contains(out, key), "the key is on the screen")
	out, _, _ = s.tw("", nil, "list")
	must(t, strings.Contains(out, "SCALR_TOKEN"), "the pasted key is stored: %s", out)
	out, code = s.typed(repo, []string{"(q stops): ", "", "(q stops): ", "tofu"}, "project", "init", "--force")
	must(t, code == 0 && strings.Contains(out, "prod/providers.tf:1") && strings.Contains(written(), `tokens = ["CLOUDFLARE_API_TOKEN", "SCALR_TOKEN"]`) && strings.Contains(written(), `commands = ["tofu"]`), "return takes what ocluso has: %s\n%s", out, written())

	// A key pasted as a name is neither written nor repeated.
	key = randomToken("ghp_", 36)
	out, code = init(nil, "--force", key)
	must(t, code != 0 && !strings.Contains(out, key) && !strings.Contains(written(), key), "a key as the name")
}

// The app is told which approved names have no key.
func TestTrustListNotStored(t *testing.T) {
	s := newSandbox(t)
	s.tw(randomToken("ghp_", 36), nil, "add", "GITHUB_TOKEN")
	repo := filepath.Join(s.root, "svc")
	os.MkdirAll(repo, 0o755)
	os.WriteFile(filepath.Join(repo, ".ocluso.toml"), []byte("tokens = [\"GITHUB_TOKEN\", \"cloudflare\"]\n[env]\nGH_TOKEN = \"GITHUB_TOKEN\"\nX_TOKEN = \"cloudflare\"\n"), 0o644)
	os.WriteFile(filepath.Join(repo, ".env"), []byte("A_KEY=ocluso://GITHUB_TOKEN\nB_KEY=ocluso://NOT_HERE\n"), 0o644)
	_, errb, code := s.run(repo, "", s.env(), twBin, "trust", "--yes")
	must(t, code == 0, "trust: %s", errb)
	list := func() map[string][]string {
		out, errb, code := s.run(repo, "", s.env(), twBin, "trust", "--list", "--json")
		must(t, code == 0, "list: %s", errb)
		var rows []struct {
			Path      string
			NotStored []string `json:"not_stored"`
		}
		must(t, json.Unmarshal([]byte(out), &rows) == nil && len(rows) == 2, "rows: %s", out)
		got := map[string][]string{}
		for _, r := range rows {
			got[filepath.Base(r.Path)] = r.NotStored
		}
		return got
	}
	got := list()
	must(t, strings.Join(got[".ocluso.toml"], " ") == "cloudflare" && strings.Join(got[".env"], " ") == "NOT_HERE", "not stored: %v", got)
	s.tw(randomToken("cf_", 37), nil, "add", "cloudflare")
	got = list()
	must(t, len(got[".ocluso.toml"]) == 0, "stored now: %v", got)
}

// onboardBox is a laptop where nothing is set up, and a repository with a
// project in a folder of its own.
func onboardBox(t *testing.T) (s *sandbox, sub string) {
	s = newSandbox(t)
	os.WriteFile(filepath.Join(s.home, ".bashrc"), nil, 0o644)
	repo := filepath.Join(s.root, "infra")
	sub = filepath.Join(repo, "cloudflare")
	os.MkdirAll(filepath.Join(repo, ".git"), 0o755)
	os.MkdirAll(filepath.Join(repo, "reports"), 0o755)
	os.MkdirAll(filepath.Join(sub, "prod"), 0o755)
	os.WriteFile(filepath.Join(repo, "reports", "push.py"), []byte("import os\nk = os.environ[\"METRICS_API_KEY\"]\n"), 0o644)
	os.WriteFile(filepath.Join(sub, "prod", "providers.tf"), []byte("provider \"cloudflare\" {}\n"), 0o644)
	os.WriteFile(filepath.Join(s.fakebin, "tofu"), []byte("#!/bin/sh\necho \"cf=${CLOUDFLARE_API_TOKEN:+set}\"\n"), 0o755)
	return s, sub
}

// The first person on a project types only `ocluso`, on a laptop without it.
func TestOnboardAuthor(t *testing.T) {
	s, sub := onboardBox(t)
	key := randomToken("cf_", 37)
	out, code := s.typed(sub, []string{"Go ahead?", "y", "Set it up now? [y/N]", "y", "Return for CLOUDFLARE_API_TOKEN", "", "Return for tofu terraform", "", "CLOUDFLARE_API_TOKEN: ", key})
	t.Log(out)
	must(t, code == 0 && !strings.Contains(out, "Add your first key") && !strings.Contains(out, "METRICS") && !strings.Contains(out, key), "author: %s", out)
	out, _ = s.shell(filepath.Join(sub, "prod"), "tofu plan")
	must(t, strings.Contains(out, "cf=set"), "tofu gets the key: %s", out)
	out, _ = s.shell(s.home, "tofu plan")
	must(t, strings.Contains(out, "cf=\n"), "only in the project: %s", out)
	out, code = s.typed(sub, nil)
	must(t, code == 0 && !strings.Contains(out, "set up") && !strings.Contains(out, "METRICS") && strings.Contains(out, "All keys: ocluso list"), "afterwards: %s", out)
}

// "No" is asked for once.
func TestOnboardDeclined(t *testing.T) {
	s, sub := onboardBox(t)
	out, code := s.typed(sub, []string{"Go ahead?", "y", "Set it up now? [y/N]", "n"})
	must(t, code == 0 && strings.Contains(out, "ocluso project init"), "declined: %s", out)
	s.tw(randomToken("ghp_", 36), nil, "add", "GITHUB_TOKEN")
	out, code = s.typed(sub, nil)
	must(t, code == 0 && strings.Contains(out, "isn't set up yet. Set it up for you and your team: ocluso project init") && strings.Contains(out, "CLOUDFLARE_API_TOKEN"), "only a line: %s", out)
	_, err := os.Stat(filepath.Join(sub, ".ocluso.toml"))
	must(t, err != nil, "a file was written")
}

// A teammate types only `ocluso`, in the project's folder or below it.
func TestOnboardTeammate(t *testing.T) {
	s, sub := onboardBox(t)
	os.WriteFile(filepath.Join(sub, ".ocluso.toml"), []byte("tokens = [\"CLOUDFLARE_API_TOKEN\"]\ncommands = [\"tofu\", \"terraform\", \"sh\"]\n"), 0o644)
	prod := filepath.Join(sub, "prod")
	out, code := s.typed(prod, []string{"Go ahead?", "y", "project with these keys? [y/N]", "y", "CLOUDFLARE_API_TOKEN: ", ""})
	t.Log(out)
	must(t, code == 0 && !strings.Contains(out, "Add your first key") && strings.Contains(out, "`tofu` will get the keys") && strings.Contains(out, "Still missing: CLOUDFLARE_API_TOKEN"), "skipped the key: %s", out)
	key := randomToken("cf_", 37)
	out, code = s.typed(prod, []string{"still needs CLOUDFLARE_API_TOKEN", "", "CLOUDFLARE_API_TOKEN: ", ""})
	must(t, code == 0 && !strings.Contains(out, "Do you trust") && strings.Contains(out, "ocluso list"), "not asked to trust again: %s", out)
	out, code = s.typed(prod, []string{"CLOUDFLARE_API_TOKEN: ", key})
	must(t, code == 0 && !strings.Contains(out, key), "pasted later: %s", out)
	out, _ = s.shell(prod, "tofu plan")
	must(t, strings.Contains(out, "cf=set"), "tofu gets the key: %s", out)
	out, _, _ = s.tw("", nil, "shims", "list")
	must(t, !strings.Contains(out, "  sh ") && !strings.Contains(out, "terraform"), "only what is installed, and never a shell: %s", out)
}

// A project approved before ocluso connected its commands is mended.
func TestOnboardMendsCommands(t *testing.T) {
	s, sub := onboardBox(t)
	s.tw(randomToken("cf_", 37), nil, "add", "CLOUDFLARE_API_TOKEN")
	s.tw("", nil, "setup", "--yes")
	os.WriteFile(filepath.Join(sub, ".ocluso.toml"), []byte("tokens = [\"CLOUDFLARE_API_TOKEN\"]\ncommands = [\"tofu\"]\n"), 0o644)
	s.run(sub, "", s.env(), twBin, "trust", "--yes")
	out, _ := s.shell(sub, "tofu plan")
	must(t, strings.Contains(out, "cf=set"), "trust connects them: %s", out)
	s.tw("", nil, "shims", "rm", "tofu")
	out, _, code := s.run(sub, "", s.env(), twBin, "project", "check")
	must(t, code == 1 && strings.Contains(out, "Fix: ocluso shims add tofu"), "check says so: %s", out)
	out, _ = s.typed(sub, []string{"Connect it? [y/N]", "y"})
	must(t, strings.Contains(out, "Ready. Run tofu as usual"), "mended: %s", out)
	out, _ = s.shell(sub, "tofu plan")
	must(t, strings.Contains(out, "cf=set"), "works again: %s", out)
}

// A file that names the project instead of a key, from before that was refused.
func TestOnboardWrongName(t *testing.T) {
	s, sub := onboardBox(t)
	s.tw(randomToken("cf_", 37), nil, "add", "CLOUDFLARE_API_TOKEN")
	s.tw("", nil, "setup", "--yes")
	os.WriteFile(filepath.Join(sub, ".ocluso.toml"), []byte("tokens = [\"cloudflare\"]\n"), 0o644)
	s.run(sub, "", s.env(), twBin, "trust", "--yes")
	out, code := s.typed(sub, nil)
	must(t, code == 0 && strings.Contains(out, "Did you mean CLOUDFLARE_API_TOKEN? Choose again: ocluso project init --force") && !strings.Contains(out, "Paste each key"), "ocluso: %s", out)
	out, _, code = s.run(sub, "", s.env(), twBin, "project", "check")
	must(t, code == 2 && strings.Contains(out, "Did you mean CLOUDFLARE_API_TOKEN?"), "check: %s", out)
	for _, env := range [][]string{nil, {"CLAUDECODE=1"}} {
		_, errb, _ := s.run(sub, "", s.env(env...), twBin, "run", "--", "true")
		must(t, strings.Contains(errb, "Did you mean CLOUDFLARE_API_TOKEN?") && !strings.Contains(errb, "ocluso add cloudflare"), "a command there: %s", errb)
	}
	out, code = s.typed(sub, []string{"Return for CLOUDFLARE_API_TOKEN", "", "Return for tofu terraform", ""}, "project", "init", "--force")
	must(t, code == 0 && strings.Contains(out, "Ready. Run tofu as usual"), "mended: %s", out)
	out, _ = s.shell(sub, "tofu plan")
	must(t, strings.Contains(out, "cf=set"), "works: %s", out)
}

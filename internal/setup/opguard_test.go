package setup

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The op() function of the shell integration, in each shell that loads it,
// with a stand-in op that only says it ran.
func TestShellOpGuard(t *testing.T) {
	dir := t.TempDir()
	initsh, bin := filepath.Join(dir, "init.sh"), filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(dir, "ocluso.calls")
	for p, c := range map[string]string{
		initsh:                       shellInit(filepath.Join(dir, "shims")),
		filepath.Join(bin, "op"):     "#!/bin/sh\necho \"RAN $*\"\n",
		filepath.Join(bin, "ocluso"): "#!/bin/sh\necho \"$*\" >> " + calls + "\nexit 3\n", // a failure changes nothing
	} {
		if err := os.WriteFile(p, []byte(c), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	deny := []string{
		`op read op://v/i/f`,
		`op inject -i tpl`,
		`op run --no-masking -- env`,
		`op run --no-masking=true -- env`,
		`OP_RUN_NO_MASKING=true op run -- env`,
		`OP_RUN_NO_MASKING=yes op run -- env`,
		`op document get X`,
		`op documents get X`,
		`op item get X --reveal`,
		`op item get X --reveal=true`,
		`op item get X --fields credential`,
		`op item get X --fields=credential`,
		`op item get X --otp`,
		`op item get X --otp=true`,
		`op item get X --format json`,
		`op item get X --format=json`,
		`op item get X --format json | cat`,
		`echo X | op item get - --format json`,
		`op item show X --format json`,
		`op items get X --format json`,
		`op --format json item get X`,
		`op --format=json --vault V item get X`,
		`op item --format json get X`,
		`OP_FORMAT=json op item get X`,
		`OP_FORMAT=JSON op item get X`,
		`export OP_FORMAT=json; op item get X`,
		`op item edit X --dry-run --format json`,
		`op item edit X --format=json n=1`,
		`op item create --title T --format json`,
		`echo X | op item create --format json -`,
		`op item move X --destination-vault V --format json`,
		`op item mv X --destination-vault V --format json`,
		`op items create --title T --format json`,
		`op --format json item edit X`,
		`op item --format json create --title T`,
		`op items --format json mv X`,
		`OP_FORMAT=json op item edit X --dry-run`,
		`export OP_FORMAT=json; op item create --title T`,
		`op item edit X --reveal`,
		`op environment secret get K --environment E --reveal`,
	}
	allow := []string{
		`op whoami`,
		`op item get X`,
		`op item get X | cat`,
		`op item get X --vault V`,
		`op item create --category login --title T --generate-password`,
		`op item edit X --dry-run`,
		`op item edit X username=me --vault V`,
		`op item move X --destination-vault V`,
		`op item list --tags edit --format json`,
		`op vault create V --format json`,
		`OP_FORMAT=json op vault edit V`,
		`op environment secret get K --environment E --format json`,
		`OP_FORMAT=json op environment secret list E`,
		`op item list --format json`,
		`op item list --format=json`,
		`op item list --tags get --format json`,
		`op item template get Login --format json`,
		`op vault list --format json`,
		`op account list --format json`,
		`OP_FORMAT=json op item list`,
		`OP_FORMAT=human-readable op item get X`,
		`OP_RUN_NO_MASKING=false op run -- env`,
		`op run -- tofu plan`,
		`op run -- gcloud list --fields=name`,
	}
	for _, sh := range []string{"bash", "zsh"} {
		path, err := exec.LookPath(sh)
		if err != nil {
			t.Logf("no %s here", sh)
			continue
		}
		run := func(cmd string, agent bool) (string, bool) {
			// eval, so that the function is there when the line is read.
			c := exec.Command(path, "-c", `set -eu; . "$1"; eval "$2"`, sh, initsh, cmd)
			c.Env = []string{"HOME=" + dir, "ZDOTDIR=" + dir, "PATH=" + bin + ":/usr/bin:/bin"}
			if agent {
				c.Env = append(c.Env, "CLAUDECODE=1")
			}
			out, err := c.CombinedOutput()
			return string(out), err == nil
		}
		for _, cmd := range deny {
			os.Remove(calls)
			if out, _ := run(cmd, true); strings.Contains(out, "RAN") || !strings.Contains(out, "blocked in agent shells") {
				t.Errorf("%s: should refuse: %s\n%s", sh, cmd, out)
			}
			// Logged with the rule's name only, never the command's words.
			if b, _ := os.ReadFile(calls); string(b) != "_refused 1password-cli\n" {
				t.Errorf("%s: %s: ocluso was told %q", sh, cmd, b)
			}
		}
		os.Remove(calls)
		for _, cmd := range allow {
			if out, ok := run(cmd, true); !ok || !strings.HasPrefix(out, "RAN ") {
				t.Errorf("%s: should run: %s\n%s", sh, cmd, out)
			}
		}
		if b, err := os.ReadFile(calls); err == nil {
			t.Errorf("%s: what ran was logged as refused: %q", sh, b)
		}
		if out, ok := run(`op item get X --format json`, false); !ok || out != "RAN item get X --format json\n" {
			t.Errorf("%s: outside an agent op is left alone: %q", sh, out)
		}
	}
}

// The same for security() and secret-tool().
func TestShellKeychainGuard(t *testing.T) {
	dir := t.TempDir()
	initsh, bin := filepath.Join(dir, "init.sh"), filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(dir, "ocluso.calls")
	for p, c := range map[string]string{
		initsh:                            shellInit(filepath.Join(dir, "shims")),
		filepath.Join(bin, "security"):    "#!/bin/sh\necho \"RAN $*\"\n",
		filepath.Join(bin, "secret-tool"): "#!/bin/sh\necho \"RAN $*\"\n",
		filepath.Join(bin, "ocluso"):      "#!/bin/sh\necho \"$*\" >> " + calls + "\n",
	} {
		if err := os.WriteFile(p, []byte(c), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, sh := range []string{"bash", "zsh"} {
		path, err := exec.LookPath(sh)
		if err != nil {
			t.Logf("no %s here", sh)
			continue
		}
		run := func(cmd string) string {
			c := exec.Command(path, "-c", `set -eu; . "$1"; eval "$2"`, sh, initsh, cmd)
			c.Env = []string{"HOME=" + dir, "ZDOTDIR=" + dir, "PATH=" + bin + ":/usr/bin:/bin", "CLAUDECODE=1"}
			out, _ := c.CombinedOutput()
			return string(out)
		}
		for cmd, rule := range map[string]string{
			`security find-generic-password -s x -w`:  "keychain-cli",
			`security find-internet-password -s x -g`: "keychain-cli",
			`security dump-keychain`:                  "keychain-dump",
			`security -q dump-keychain`:               "keychain-dump",
			`security export -k x`:                    "keychain-dump",
			`security find-key`:                       "keychain-dump",
			`security unlock-keychain`:                "keychain-dump",
			`security -i`:                             "keychain-dump",
			`security -q -i`:                          "keychain-dump",
			`X=1 security dump-keychain`:              "keychain-dump",
			"cd /\nsecurity dump-keychain":            "keychain-dump",
			`secret-tool lookup a b`:                  "secret-tool",
			`X=1 secret-tool search a b`:              "secret-tool",
		} {
			os.Remove(calls)
			if out := run(cmd); strings.Contains(out, "RAN") || !strings.Contains(out, "blocked in agent shells") {
				t.Errorf("%s: should refuse: %s\n%s", sh, cmd, out)
			}
			if b, _ := os.ReadFile(calls); string(b) != "_refused "+rule+"\n" {
				t.Errorf("%s: %s: ocluso was told %q", sh, cmd, b)
			}
		}
		os.Remove(calls)
		for _, cmd := range []string{
			`security list-keychains`,
			`security -v list-keychains`,
			`security find-certificate -a`,
			`security import x -i y`,
			`secret-tool store --label=x a b`,
		} {
			if out := run(cmd); !strings.HasPrefix(out, "RAN ") {
				t.Errorf("%s: should run: %s\n%s", sh, cmd, out)
			}
		}
		if b, err := os.ReadFile(calls); err == nil {
			t.Errorf("%s: what ran was logged as refused: %q", sh, b)
		}
	}
}

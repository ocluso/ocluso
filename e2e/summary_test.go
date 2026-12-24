package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// What a company collects holds numbers and nothing else, whatever the keys,
// files and folders are called.
func TestReportSummaryIsNumbersOnly(t *testing.T) {
	s := newSandbox(t)
	gh, st := randomToken("ghp_", 35)+"1", randomToken("sk_"+"test_", 30)+"2"
	s.put(".bashrc", "export SECRETPROJECT_TOKEN="+gh+"\n")
	s.put("secret-project/.env", "STRIPE_KEY="+st+"\n")
	s.put("Documents/private/.env", "STRIPE_KEY="+randomToken("sk_"+"test_", 30)+"3\n")
	s.tw(randomToken("zz", 34)+"4", nil, "add", "SECRETPROJECT_KEY", "--expires", "2020-01-01", "--no-agents")
	for _, d := range []string{"secret-project", "Documents/private"} {
		s.run(filepath.Join(s.home, d), "", s.env(), twBin, "run", "-t", "SECRETPROJECT_KEY", "--", "true")
	}
	out, errb, code := s.run("/", "", s.env("GITHUB_TOKEN="+gh), twBin, "report", "--summary", "--json")
	var m map[string]any
	must(t, code == 0 && json.Unmarshal([]byte(out), &m) == nil, "%s %s", out, errb)
	// The Stripe test key has no format commit-check knows: only possible.
	must(t, m["plain_text_keys"] == 1.0 && m["possible_keys"] == 1.0 && m["overdue_keys"] == 1.0 && m["stored_keys"] == 1.0 && m["keys_off_limits_to_agents"] == 1.0 && m["folders_skipped"] == 1.0, "counts: %s", out)
	host, _ := os.Hostname()
	for _, w := range []string{gh, st, "SECRET", "secret", "STRIPE", "bashrc", "/", filepath.Base(s.home) + "\"", host} {
		must(t, w == "" || !strings.Contains(out, w), "%q is in the summary: %s", w, out)
	}
	log, _, _ := s.tw("", nil, "log", "--event", "report")
	must(t, strings.Contains(log, "numbers only"), "the user can see it: %s", log)
}

// The script in docs/COMPANIES.md, with stand-ins for the system's commands.
func TestCompanyScript(t *testing.T) {
	doc, err := os.ReadFile("../docs/COMPANIES.md")
	must(t, err == nil, "%v", err)
	_, rest, _ := strings.Cut(string(doc), "```sh\n")
	script, _, ok := strings.Cut(rest, "```")
	must(t, ok, "no script")
	dir := t.TempDir()
	for n, b := range map[string]string{"stat": "echo maya", "id": "echo 501", "launchctl": "shift 2; exec \"$@\"", "dscl": "echo 'NFSHomeDirectory: " + dir + "'",
		"sudo": "while [ \"$1\" != env ]; do shift; done; exec \"$@\""} {
		os.WriteFile(filepath.Join(dir, n), []byte("#!/bin/sh\n"+b+"\n"), 0o755)
	}
	os.MkdirAll(filepath.Join(dir, ".local/bin"), 0o755)
	os.WriteFile(filepath.Join(dir, ".local/bin/ocluso"), []byte("#!/bin/sh\necho \"$HOME $*\"\n"), 0o755)
	run := func() string {
		c := exec.Command("sh", "-c", script)
		c.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "OCLUSO_DIRS=" + dir + "/.local/bin"}
		b, err := c.CombinedOutput()
		must(t, err == nil, "%v %s", err, b)
		return string(b)
	}
	must(t, run() == "<result>"+dir+" report --summary --json</result>\n", "%s", run())
	os.Remove(filepath.Join(dir, ".local/bin/ocluso"))
	must(t, run() == "<result>not installed</result>\n", "%s", run())
}

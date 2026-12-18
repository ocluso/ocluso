package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// One variable, three ways to set it: per variable, this Mac's choice for the
// folder (ocluso use) wins, then the trusted .ocluso.toml, then the key bound
// to the command everywhere (--for).
func TestVariableOrder(t *testing.T) {
	b := newEnvBox(t)
	global, fromFile, chosen := randomToken("glo_", 30), randomToken("fil_", 30), randomToken("cho_", 30)
	_, errb, code := b.tw(global, nil, "add", "GLOBAL_GH", "--env", "GITHUB_TOKEN", "--for", "hashes")
	must(t, code == 0, "add global: %s", errb)
	b.tw(fromFile, nil, "add", "TEAM_GH")
	b.tw(chosen, nil, "add", "MINE_GH")
	b.write(filepath.Join(b.repo, ".ocluso.toml"), "[env]\nGITHUB_TOKEN = \"TEAM_GH\"\n")
	gh := func(via ...string) string {
		t.Helper()
		out, errb, code := b.in(b.repo, nil, via...)
		must(t, code == 0, "%v: %s %s", via, out, errb)
		return out
	}
	for _, via := range [][]string{{"shim-exec", "hashes"}, {"run", "--", "hashes"}} {
		out := gh(via...)
		must(t, strings.Contains(out, "GITHUB_TOKEN="+h8(global)+" "), "untrusted file: the --for key (%v): %s", via, out)
	}
	_, errb, code = b.in(b.repo, nil, "trust", "--yes")
	must(t, code == 0, "trust: %s", errb)
	for _, via := range [][]string{{"shim-exec", "hashes"}, {"run", "--", "hashes"}} {
		out := gh(via...)
		must(t, strings.Contains(out, "GITHUB_TOKEN="+h8(fromFile)+" "), "trusted file beats --for (%v): %s", via, out)
	}
	_, errb, code = b.in(b.repo, nil, "use", "GITHUB_TOKEN=MINE_GH")
	must(t, code == 0, "use: %s", errb)
	for _, via := range [][]string{{"shim-exec", "hashes"}, {"run", "--", "hashes"}} {
		out := gh(via...)
		must(t, strings.Contains(out, "GITHUB_TOKEN="+h8(chosen)+" "), "use beats the file (%v): %s", via, out)
	}
	os.Remove(filepath.Join(b.repo, ".ocluso.toml"))
	out := gh("shim-exec", "hashes")
	must(t, strings.Contains(out, "GITHUB_TOKEN="+h8(chosen)+" "), "use beats --for: %s", out)
	for _, v := range []string{global, fromFile, chosen} {
		b.assertNoLeak(v)
	}
}

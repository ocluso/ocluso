package e2e

import (
	"strings"
	"testing"
)

// Retired commands still work for one release, and say what to use instead.
// What the app and scripts read is unchanged.
func TestRetiredCommands(t *testing.T) {
	s := newSandbox(t)
	for args, instead := range map[string]string{"scan-rc": "ocluso cleanup --dry-run", "dotenv": "ocluso convert --dry-run", "dotenv move --dry-run": "ocluso convert"} {
		_, errb, _ := s.tw("", nil, strings.Fields(args)...)
		must(t, strings.Contains(errb, "is going away in the next release. Use instead: "+instead+"\n"), "%s: %s", args, errb)
	}
	for _, args := range [][]string{{"scan-rc", "--json"}, {"_scan-rc", "--json", "--no-compare"}, {"dotenv", "--json"}, {"_dotenv", "--json"}} {
		out, errb, _ := s.tw("", nil, args...)
		must(t, errb == "" && strings.ContainsAny(strings.TrimSpace(out)[:1], "[{"), "%v: %q %q", args, out, errb)
	}
	out, _, _ := s.tw("", nil, "help", "all")
	for _, c := range []string{"scan-rc", "dotenv ", "guard-ai"} {
		must(t, !strings.Contains(out, c), "%s still in help", c)
	}
}

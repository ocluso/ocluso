package e2e

import (
	"encoding/json"
	"slices"
	"testing"
)

// list --json says which of a key's programs ocluso's rules sort into read,
// write and admin, so the app's grid shows classes only where they exist.
func TestListPacks(t *testing.T) {
	s := newSandbox(t)
	for _, k := range [][2]string{{"GH_KEY", "gh,git,curl"}, {"AI_KEY", "python,node"}, {"BARE_KEY", ""}} {
		_, errb, code := s.tw(randomToken("zz_", 36), nil, "add", k[0], "--stdin", "--for", k[1])
		must(t, code == 0, "add %s: %s", k[0], errb)
	}
	out, _, _ := s.tw("", nil, "list", "--json")
	var l struct {
		Tokens []struct {
			Name  string
			Packs []string
		}
	}
	must(t, json.Unmarshal([]byte(out), &l) == nil, "list: %s", out)
	got := map[string][]string{}
	for _, x := range l.Tokens {
		must(t, x.Packs != nil, "%s: packs missing: %s", x.Name, out)
		got[x.Name] = x.Packs
	}
	must(t, slices.Equal(got["GH_KEY"], []string{"gh", "git"}) && len(got["AI_KEY"]) == 0 && len(got["BARE_KEY"]) == 0, "packs: %v", got)
}

package cli

import (
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
)

func TestSavedNames(t *testing.T) {
	var cmds []savedCmd
	for _, l := range []int{3, 4, 5, 9, 11, 13, 15} {
		cmds = append(cmds, savedCmd{Line: l, Keys: []string{"A"}})
	}
	cmds = append(cmds, savedCmd{Line: 20, Keys: []string{"B"}}, savedCmd{Line: 20, Keys: []string{"B"}})
	if got := strings.Join(savedNames(cmds), "; "); got != "A (lines 3-5, 9, 11, 13, …); B (line 20)" {
		t.Fatal(got)
	}
}

func TestSavedHost(t *testing.T) {
	const pw = "Kx7vmQ2pLw9z"
	find := commitcheck.NewFinder(nil)
	for cmd, want := range map[string]string{
		"psql postgres://app:" + pw + "@db.acme.com:5432/app": "psql db.acme.com",
		"psql postgres://app:" + pw + "@x@db.acme.com/app":    "psql db.acme.com",
		"API_TOKEN=" + pw + " curl https://api.x.io?a=1":      "curl api.x.io",
		"API_TOKEN=" + pw + " curl https://" + pw + ".x/y@h":  "curl ",
		"API_TOKEN=" + pw + " curl https://secret.part:x/y@h": "curl ",
		"API_TOKEN=" + pw + " deploy":                         "deploy ",
	} {
		src := `{"permissions":{"allow":["Bash(` + cmd + `)"]}}`
		got, err := savedKeys(src, find)
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: %v %v", cmd, got, err)
		}
		if s := got[0].Program + " " + got[0].Host; s != want || strings.Contains(s, pw) {
			t.Errorf("%s: got %q, want %q", cmd, s, want)
		}
	}
}

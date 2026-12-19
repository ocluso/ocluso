package cli

import (
	"path/filepath"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
)

// A shell function's refusal in an agent's shell is logged as the hook's is,
// and becomes a "refused" alert. Anything but one known rule name is ignored.
func TestShellRefusalLogged(t *testing.T) {
	a, _, _ := testApp(t)
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	a.Agent, a.AgentName = true, "claude-code"
	for _, in := range [][]string{
		{"_refused", "keychain-cli"},
		{"_refused"},
		{"_refused", "find-generic-password -w ghp_0123456789abcdefghij"},
		{"_refused", "keychain-cli", "-s", "x"},
		{"_refused", "keychain-cli‮"}, // cleaned, then known
	} {
		if code := a.Run(in); code != 0 {
			t.Fatalf("%q: exit %d", in, code)
		}
	}
	var got []audit.Entry
	_ = audit.Each(func(e audit.Entry) { got = append(got, e) })
	if len(got) != 2 {
		t.Fatalf("want 2 entries, got %+v", got)
	}
	e := got[0]
	if e.Event != "denied" || e.Via != "shell" || e.Actor != "claude-code" || e.Command != "security" || e.Result != "guard: keychain-cli (shell function)" {
		t.Errorf("entry: %+v", e)
	}
	s, err := alerts.Load(alertsFile())
	if err != nil || s == nil || len(s.Items) != 1 {
		t.Fatalf("alerts: %+v %v", s, err)
	}
	if it := s.Items[0]; it.Kind != "refused" || it.Who != "claude-code" || it.Why != e.Result || it.Count != 2 || it.Command != "" {
		t.Errorf("alert: %+v", it)
	}
}

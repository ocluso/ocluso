package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// The broker's own policy file can't widen what a key's settings allow.
func TestBrokerMay(t *testing.T) {
	t.Setenv("OCLUSO_HOME", t.TempDir())
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Dir(config.TokensFile()), 0o700))
	must(os.WriteFile(config.TokensFile(), []byte(`{"version":1,"tokens":[
		{"name":"OPEN","env":["OPEN"]},
		{"name":"MINE","env":["MINE"],"agent_denied":true},
		{"name":"CODEX","env":["CODEX"],"agent_denied":true,"agents_allowed":["codex"]},
		{"name":"GH","env":["GH"],"login":"gh"},
		{"name":"SHORT","env":["SHORT"],"short_lived":true}]}`), 0o600))
	a := &App{}
	for _, c := range []struct {
		actor, token string
		apart, ok    bool
	}{
		{"human", "OPEN", false, true}, {"claude-code", "OPEN", false, true},
		{"human", "MINE", false, true}, {"claude-code", "MINE", false, false}, {"unverified", "MINE", false, false},
		{"codex", "CODEX", false, true}, {"claude-code", "CODEX", false, false},
		{"human", "GH", false, false}, {"human", "SHORT", false, false}, {"human", "NONE", false, false},
		{"unverified", "ANY", true, true},
	} {
		if err := a.brokerMay(c.actor, c.token, c.apart, false); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// broker check says what the broker would refuse, and warns about shared
// hosting, without starting anything.
func TestBrokerCheck(t *testing.T) {
	a, out, _ := testApp(t)
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good.json"), filepath.Join(dir, "bad.json")
	os.WriteFile(good, []byte(`{"tokens": {"GH": {"hosts": ["api.github.com", "*.vercel.app"], "methods": ["GET"]}}}`), 0o600)
	os.WriteFile(bad, []byte(`{"tokens": {"GH": {"hosts": ["api.github.com"], "rate": "1/s"}}}`), 0o600)
	if err := a.brokerCheck([]string{good}); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); !strings.Contains(s, `warning: GH: "*.vercel.app"`) || !strings.Contains(s, "would start") {
		t.Errorf("output: %s", s)
	}
	if err := a.brokerCheck([]string{bad}); err == nil || !strings.Contains(err.Error(), "rate") {
		t.Errorf("a field the broker doesn't enforce: %v", err)
	}
	if err := a.brokerCheck([]string{filepath.Join(dir, "none.json")}); err == nil {
		t.Error("a missing file should be an error here")
	}
}

func TestNotMovable(t *testing.T) {
	if err := notMovable(&store.Token{Name: "K"}); err != nil {
		t.Errorf("a key in the login keychain: %v", err)
	}
	err := notMovable(&store.Token{Name: "K", Store: keyring.OnePasswordName})
	if err == nil || !strings.Contains(err.Error(), "1Password") || !strings.Contains(err.Error(), "ocluso migrate --to keychain K") {
		t.Errorf("a key in 1Password should name the way to the keychain: %v", err)
	}
	if err := notMovable(&store.Token{Name: "K", Store: brokerStore}); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("a key with the broker: %v", err)
	}
	if err := notMovable(&store.Token{Name: "K", Login: "app.terraform.io"}); err == nil {
		t.Error("a login was let through")
	}
}

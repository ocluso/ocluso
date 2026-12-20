package cli

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	keyholder "github.com/DeeAjayi/ocluso/internal/holder"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// A gateway socket wired as cmd/ocluso-holder wires its own: broker.Daemon
// with each token's policy looked up per request.
func testHolderGateway(t *testing.T, items map[string]keyholder.Item) string {
	t.Helper()
	vals := keyring.NewMemory()
	for n, it := range items {
		vals.Set(n, it.Value)
	}
	d := broker.New(vals, &broker.Policy{Tokens: map[string]broker.TokenPolicy{}}, os.Getuid())
	d.Lookup = func(n string) (broker.TokenPolicy, bool) {
		it, ok := items[n]
		return it.Policy, ok && it.Kind == keyholder.KindToken
	}
	d.Names = func() []string {
		var out []string
		for n := range items {
			out = append(out, n)
		}
		return out
	}
	d.Check = func(c *net.UnixConn, _ int) error { return nil }
	d.Log(func(audit.Entry) {})
	dir, err := os.MkdirTemp("", "hg")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "gateway.sock")
	done := make(chan error, 1)
	go func() { done <- d.Serve(sock) }()
	for i := 0; ; i++ {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			break
		}
		if i > 500 {
			t.Fatal("the test gateway did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	old := holderSource
	holderSource = func() KeySource { return &socketSource{src: broker.Source{Name: "holder", Socket: sock}} }
	t.Cleanup(func() { holderSource = old; d.Close(); <-done; os.RemoveAll(dir) })
	return sock
}

// A key in the holder reaches gh through the holder's gateway, never as a
// value; a tool that needs the key itself is refused.
func TestHeldKeyThroughTheHolder(t *testing.T) {
	a, _, _ := testApp(t)
	const value = "ghp_heldvalue0123456789abcdefghijkl"
	testHolderGateway(t, map[string]keyholder.Item{"GH": {Kind: keyholder.KindToken, Value: value, Policy: broker.TokenPolicy{Hosts: []string{"api.github.com", "github.com"}, AgentAllowed: true}}})
	f := &store.File{Tokens: []*store.Token{{Name: "GH", Env: []string{"GITHUB_TOKEN"}, CommandEnv: map[string][]string{"gh": {"GH_TOKEN"}}, Provider: "github", Store: holderStore}}}
	tok := f.Get("GH")
	kr := memRouter(nil)

	if s := a.sourceFor(f, tok, kr); s.Name() != "holder" {
		t.Fatalf("source = %s", s.Name())
	}
	r := &resolved{env: map[string]string{}}
	defer r.keys.close()
	done, err := a.throughGateway(f, tok, "gh", nil, kr, r)
	if err != nil || !done {
		t.Fatalf("gh: done=%v err=%v", done, err)
	}
	for k, v := range r.env {
		if strings.Contains(v, value) {
			t.Fatalf("%s carries the key", k)
		}
	}
	if r.env["GH_CONFIG_DIR"] == "" || r.env["GH_TOKEN"] == "" {
		t.Errorf("gh env: %v", r.env)
	}
	r2 := &resolved{env: map[string]string{}}
	defer r2.keys.close()
	if done, err := a.throughGateway(f, tok, "tofu", nil, kr, r2); !done || err == nil || !strings.Contains(err.Error(), "ocluso holder back GH") || strings.Contains(err.Error(), "broker raw") {
		t.Errorf("tofu: done=%v err=%v", done, err)
	}
	if k := a.describeLevel(f, tok, brokerState{}); k.Enforced != store.LevelSealed || k.Level != store.LevelSealed {
		t.Errorf("level: %+v", k)
	}
}

// With no holder running, a held key is refused, never looked for elsewhere.
func TestHeldKeyWithNoHolder(t *testing.T) {
	a, _, _ := testApp(t)
	f := &store.File{Tokens: []*store.Token{{Name: "GH", Env: []string{"GITHUB_TOKEN"}, Provider: "github", Store: holderStore}}}
	if s := a.sourceFor(f, f.Get("GH"), memRouter(map[string]string{"GH": "ghp_shouldnotbeused0123456789abcdef"})); s.Name() != "holder" {
		t.Fatalf("source = %s", s.Name())
	}
	if s := holderSource(); s != nil {
		t.Fatalf("a holder with no socket: %v", s)
	}
}

// Sealed is below Vault: a held key chosen for Vault stays Sealed, says it
// falls back, and a Vault floor is not met by it.
func TestSealedIsNotVault(t *testing.T) {
	if !(rankNever < rankSealed && rankSealed < rankVault) {
		t.Fatal("order: never-handed-out < sealed < vault")
	}
	a, _, _ := testApp(t)
	f := &store.File{Tokens: []*store.Token{{Name: "GH", Provider: "github", Store: holderStore, Level: store.LevelVault}}}
	k := a.describeLevel(f, f.Get("GH"), brokerState{})
	if k.Level != store.LevelVault || k.Enforced != store.LevelSealed || !k.Falls || !strings.Contains(k.Why, "broker") {
		t.Errorf("a held key at Vault: %+v", k)
	}
	f.Settings.Floor = store.LevelVault
	f.Get("GH").Level = ""
	if level, _ := keyLevel(f, f.Get("GH")); level != store.LevelVault {
		t.Errorf("a Vault floor taken as met by Sealed: %s", level)
	}
}

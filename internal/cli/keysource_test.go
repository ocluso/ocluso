package cli

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestGatewayPlan(t *testing.T) {
	gh := &store.Token{Name: "GH", Provider: "github"}
	all := broker.Held{Hosts: []string{"api.github.com", "uploads.github.com", "github.com", "*.ghe.example", "git.example:8443", "gitlab.example"}}
	cases := []struct {
		tok  *store.Token
		cmd  string
		h    broker.Held
		want string
	}{
		{gh, "gh", all, "gh api.github.com, git github.com"},
		{gh, "gh", broker.Held{Hosts: []string{"api.github.com"}}, "gh api.github.com"},
		{gh, "gh", broker.Held{Hosts: []string{"github.com"}}, ""},
		{gh, "git", all, "git github.com, git gitlab.example"},
		{gh, "tofu", all, ""},
		{gh, "curl", all, ""},
		{&store.Token{Name: "AI", Provider: "openai"}, "python", broker.Held{Hosts: []string{"api.openai.com"}}, "http api.openai.com"},
		{&store.Token{Name: "AI", Provider: "openai"}, "python", broker.Held{Hosts: []string{"api.example.com"}}, ""},
		{&store.Token{Name: "AI", Provider: "openai", BaseURL: "https://gw.corp/v1"}, "python", broker.Held{Hosts: []string{"api.openai.com"}}, ""},
	}
	for _, c := range cases {
		var got []string
		for _, g := range gatewayPlan(c.tok, c.cmd, c.h) {
			got = append(got, g.op+" "+g.host)
		}
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%s for %s with %v: %q, want %q", c.tok.Name, c.cmd, c.h.Hosts, strings.Join(got, ", "), c.want)
		}
	}
}

func TestGitInsteadOfAddsToTheEnvironment(t *testing.T) {
	rep := broker.Reply{BaseURL: "http://127.0.0.1:1/x/", Header: "insteadOf https://github.com/"}
	env := gitInsteadOf(rep, 1, func(k string) string { return map[string]string{"GIT_CONFIG_COUNT": "2"}[k] })
	want := map[string]string{"GIT_CONFIG_COUNT": "4", "GIT_CONFIG_KEY_3": "url.http://127.0.0.1:1/x/.insteadOf", "GIT_CONFIG_VALUE_3": "https://github.com/"}
	if len(env) != len(want) {
		t.Fatalf("env %v", env)
	}
	for k, v := range want {
		if env[k] != v {
			t.Errorf("%s = %q, want %q", k, env[k], v)
		}
	}
}

// testBroker serves a broker of the test's own as "the installed broker".
func testBroker(t *testing.T, tokens map[string]broker.TokenPolicy, values map[string]string) string {
	t.Helper()
	mem := keyring.NewMemory()
	for n, v := range values {
		mem.Set(n, v)
	}
	d := broker.New(mem, &broker.Policy{Tokens: tokens}, os.Getuid())
	d.Log(func(audit.Entry) {})
	dir, err := os.MkdirTemp("", "ks")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "b.sock")
	done := make(chan error, 1)
	go func() { done <- d.Serve(sock) }()
	for i := 0; ; i++ {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			break
		}
		if i > 500 {
			t.Fatal("the test broker did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	old := installedBroker
	installedBroker = func() *socketSource { return &socketSource{src: broker.Source{Name: "broker", Socket: sock}} }
	t.Cleanup(func() { installedBroker = old; d.Close(); <-done; os.RemoveAll(dir) })
	return sock
}

func memRouter(values map[string]string) *keyring.Router {
	mem := keyring.NewMemory()
	for n, v := range values {
		mem.Set(n, v)
	}
	return keyring.NewRouter("mem", "mem", map[string]string{}, func(string) (keyring.Backend, error) { return mem, nil })
}

// A key that moved to the broker reaches gh and git only through gateways the
// broker opens; a tool that needs the key itself is refused.
func TestVaultKeyThroughTheBroker(t *testing.T) {
	a, _, _ := testApp(t)
	const value = "ghp_vaultvalue0123456789abcdefghijk"
	sock := testBroker(t, map[string]broker.TokenPolicy{"GH": {Hosts: []string{"api.github.com", "github.com"}, AgentAllowed: true}}, map[string]string{"GH": value})
	f := &store.File{Tokens: []*store.Token{{Name: "GH", Env: []string{"GITHUB_TOKEN"}, CommandEnv: map[string][]string{"gh": {"GH_TOKEN"}}, Provider: "github", Store: brokerStore, Level: store.LevelVault}}}
	tok := f.Get("GH")
	kr := memRouter(nil) // nothing here: the value is the broker's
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
	cfg, err := os.ReadFile(filepath.Join(r.env["GH_CONFIG_DIR"], "config.yml"))
	if err != nil || !strings.Contains(string(cfg), filepath.Dir(sock)) {
		t.Errorf("gh's config: %s %v", cfg, err)
	}
	if st := r.env["GH_TOKEN"]; st == "" || r.env["GITHUB_TOKEN"] != st {
		t.Errorf("stand-in: GH_TOKEN=%q GITHUB_TOKEN=%q", st, r.env["GITHUB_TOKEN"])
	}
	if r.env["GIT_CONFIG_VALUE_0"] != "https://github.com/" || !strings.HasPrefix(r.env["GIT_CONFIG_KEY_0"], "url.http://127.0.0.1:") {
		t.Errorf("git for gh: %v", r.env)
	}
	if len(r.gated) != 1 || r.used()[0] != "GH" {
		t.Errorf("gated %v, used %v", r.gated, r.used())
	}

	// The gh gateway answers, with the stand-in: plain HTTP down its socket.
	socket := strings.TrimSuffix(strings.TrimPrefix(strings.Split(string(cfg), "http_unix_socket: ")[1], `"`), "\"\n")
	c := &http.Client{Transport: &http.Transport{Dial: func(string, string) (net.Conn, error) { return net.Dial("unix", socket) }}}
	req, _ := http.NewRequest("GET", "http://evil.example/user", nil)
	req.Header.Set("Authorization", "token "+r.env["GH_TOKEN"])
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("a host the policy lacks: %d", resp.StatusCode)
	}

	r2 := &resolved{env: map[string]string{}}
	defer r2.keys.close()
	if done, err := a.throughGateway(f, tok, "tofu", nil, kr, r2); !done || err == nil || !strings.Contains(err.Error(), "never hands the key itself out") {
		t.Errorf("tofu: done=%v err=%v", done, err)
	}
	if len(r2.env) != 0 {
		t.Errorf("a refused tool got %v", r2.env)
	}

	r.keys.close()
	if _, err := os.Stat(r.env["GH_CONFIG_DIR"]); !os.IsNotExist(err) {
		t.Errorf("gh's folder outlived the command: %v", err)
	}
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		for i := 0; i < 200; i++ { // the broker notices the caller left a moment later
			if _, err = os.Stat(socket); os.IsNotExist(err) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !os.IsNotExist(err) {
			t.Errorf("gh's socket outlived the command: %v", err)
		}
	}
}

// At Vault with a copy still here: raw-key tools are refused unless allowed,
// and then read here (with Touch ID, as at Ask).
func TestVaultRawIsPerKey(t *testing.T) {
	a, _, _ := testApp(t)
	testBroker(t, map[string]broker.TokenPolicy{"GH": {Hosts: []string{"api.github.com"}, AgentAllowed: true}}, map[string]string{"GH": "ghp_x0123456789abcdefghijklmnopqrstu"})
	f := &store.File{Tokens: []*store.Token{{Name: "GH", Env: []string{"GITHUB_TOKEN"}, Provider: "github", Level: store.LevelVault}}}
	tok := f.Get("GH")
	r := &resolved{env: map[string]string{}}
	defer r.keys.close()
	if done, err := a.throughGateway(f, tok, "tofu", nil, memRouter(nil), r); !done || err == nil || !strings.Contains(err.Error(), "ocluso broker raw GH on") {
		t.Errorf("refused by default: done=%v err=%v", done, err)
	}
	tok.VaultRaw = true
	if done, err := a.throughGateway(f, tok, "tofu", nil, memRouter(nil), r); done || err != nil {
		t.Errorf("allowed: should be read here, done=%v err=%v", done, err)
	}
	if k := a.describeLevel(f, tok, brokerState{}); k.Weaker == "" {
		t.Error("the key page should say it is weaker")
	}
}

// Never handed out, with no stand-in for GitHub: gh gets a gateway in this
// process instead of the key, and a raw-key tool is left to the Ask fallback.
func TestNeverHandedOutGetsAGatewayHere(t *testing.T) {
	a, _, _ := testApp(t)
	old := installedBroker
	installedBroker = func() *socketSource { return nil }
	t.Cleanup(func() { installedBroker = old })
	const value = "ghp_nevervalue0123456789abcdefghijk"
	f := &store.File{Tokens: []*store.Token{{Name: "GH", Env: []string{"GITHUB_TOKEN"}, Provider: "github", Level: store.LevelNever}}}
	tok := f.Get("GH")
	kr := memRouter(map[string]string{"GH": value})
	r := &resolved{env: map[string]string{}}
	defer r.keys.close()
	done, err := a.throughGateway(f, tok, "gh", nil, kr, r)
	if err != nil || !done {
		t.Fatalf("gh: done=%v err=%v", done, err)
	}
	if r.env["GH_TOKEN"] == "" || strings.Contains(strings.Join(mapValues(r.env), " "), value) {
		t.Errorf("env %v", r.env)
	}
	if done, err := a.throughGateway(f, tok, "tofu", nil, kr, &resolved{env: map[string]string{}}); done || err != nil {
		t.Errorf("tofu: done=%v err=%v; want the usual path", done, err)
	}
	f.Tokens[0].Level = ""
	if done, _ := a.throughGateway(f, tok, "gh", nil, kr, &resolved{env: map[string]string{}}); done {
		t.Error("a Standard key got a gateway")
	}
}

func mapValues(m map[string]string) (out []string) {
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestRawRefusedNamesTheSource(t *testing.T) {
	h := rawRefused(&store.Token{Name: "K", Store: holderStore}, "tofu", "holder").Error()
	if !strings.Contains(h, "ocluso holder back K") || strings.Contains(h, "broker raw") {
		t.Errorf("holder: %s", h)
	}
	b := rawRefused(&store.Token{Name: "K", Store: brokerStore}, "tofu", "broker").Error()
	if !strings.Contains(b, "ocluso broker uninstall") || strings.Contains(b, "broker raw") {
		t.Errorf("broker: %s", b)
	}
}

// Sealed goes to the holder, Vault to the broker, and never the other way.
func TestSealedToTheHolderVaultToTheBroker(t *testing.T) {
	a, _, _ := testApp(t)
	pol := map[string]broker.TokenPolicy{"GH": {Hosts: []string{"api.github.com"}, AgentAllowed: true}}
	vals := map[string]string{"GH": "ghp_x0123456789abcdefghijklmnopqrstu"}
	holderSock := testBroker(t, pol, vals) // a source on its own socket, as the holder
	brokerSock := testBroker(t, pol, vals) // and the installed broker
	holder := &socketSource{src: broker.Source{Name: "holder", Socket: holderSock}}
	if holderSock == brokerSock {
		t.Fatal("one socket for both")
	}
	old := holderSource
	holderSource = func() KeySource { return holder }
	t.Cleanup(func() { holderSource = old })
	kr := memRouter(nil)

	sealed := &store.Token{Name: "GH", Provider: "github", Level: levelSealed}
	vault := &store.Token{Name: "GH", Provider: "github", Level: store.LevelVault}
	f := &store.File{Tokens: []*store.Token{sealed}}
	if got := a.sourceFor(f, sealed, kr).Name(); got != "holder" {
		t.Errorf("a Sealed key goes to %s", got)
	}
	f = &store.File{Tokens: []*store.Token{vault}}
	if got := a.sourceFor(f, vault, kr).Name(); got != "broker" {
		t.Errorf("a Vault key goes to %s", got)
	}
	a.broker = nil
	installedBroker = func() *socketSource { return nil }
	if got := a.sourceFor(f, vault, kr).Name(); got == "holder" {
		t.Error("a Vault key went to the holder when no broker is installed")
	}
}

// handover removes the copy here only once the broker holds the key; restore
// brings it back from the uninstall script's stdin.
func TestHandoverAndRestore(t *testing.T) {
	a, out, _ := testApp(t)
	os.MkdirAll(filepath.Dir(config.TokensFile()), 0o700)
	os.WriteFile(config.TokensFile(), []byte(`{"version":1,"tokens":[
		{"name":"MOVE","env":["MOVE"],"provider":"github"},
		{"name":"STAY","env":["STAY"]}]}`), 0o600)
	a.kr = memRouter(map[string]string{"MOVE": "ghp_move0123456789abcdefghijklmnopqr", "STAY": "stay-value-0123456789"})
	testBroker(t, map[string]broker.TokenPolicy{"MOVE": {Hosts: []string{"api.github.com"}}, "STAY": {Hosts: []string{"a.example"}}},
		map[string]string{"MOVE": "ghp_move0123456789abcdefghijklmnopqr"}) // STAY was never copied in

	if err := a.brokerHandover([]string{"STAY"}); err == nil || !strings.Contains(err.Error(), "your copy was kept") {
		t.Errorf("STAY isn't in the broker: %v", err)
	}
	if v, err := a.kr.Get("STAY"); err != nil || v == "" {
		t.Fatalf("STAY's copy here went: %v", err)
	}
	if err := a.brokerHandover([]string{"MOVE"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.kr.Get("MOVE"); err == nil {
		t.Error("the copy here is still there")
	}
	f, _ := a.load()
	if m := f.Get("MOVE"); m.Store != brokerStore || m.Level != store.LevelVault {
		t.Errorf("after handover: store %q level %q", m.Store, m.Level)
	}
	if !strings.Contains(out.String(), "MOVE is with the broker now") {
		t.Errorf("output: %s", out.String())
	}

	// The uninstall script pipes the value in.
	in := filepath.Join(t.TempDir(), "v")
	os.WriteFile(in, []byte("ghp_move0123456789abcdefghijklmnopqr\n"), 0o600)
	a.Stdin, _ = os.Open(in)
	a.kr = memRouter(nil)
	if err := a.brokerRestore([]string{"MOVE"}); err != nil {
		t.Fatal(err)
	}
	if v, err := a.kr.Get("MOVE"); err != nil || v != "ghp_move0123456789abcdefghijklmnopqr" {
		t.Errorf("restored %q, %v", v, err)
	}
	f, _ = a.load()
	if m := f.Get("MOVE"); m.Store != "" {
		t.Errorf("after restore: store %q", m.Store)
	}
}

// Every key the Vault held can come back, whatever ocluso's list says of it,
// and no value replaces another.
func TestRestoreKeysOclusoLostTrackOf(t *testing.T) {
	a, out, _ := testApp(t)
	os.MkdirAll(filepath.Dir(config.TokensFile()), 0o700)
	os.WriteFile(config.TokensFile(), []byte(`{"version":1,"tokens":[
		{"name":"SAME","env":["SAME"]}, {"name":"OTHER","env":["OTHER"]}, {"name":"EMPTY","env":["EMPTY"]},
		{"name":"ELSEWHERE","env":["ELSEWHERE"],"store":"1password","from":"op://v/i/f"}]}`), 0o600)
	kr := memRouter(map[string]string{"SAME": "same-value-0123456789", "OTHER": "newer-value-0123456789"})
	a.kr = kr
	restore := func(name, value string) string {
		t.Helper()
		r, w, _ := os.Pipe()
		io.WriteString(w, value)
		w.Close()
		defer r.Close()
		a.Stdin = r
		out.Reset()
		if err := a.brokerRestore([]string{name}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return out.String()
	}
	has := func(name, want string) *store.Token {
		t.Helper()
		if v, err := kr.Get(name); err != nil || v != want {
			t.Errorf("%s is %q, %v; want %q", name, v, err, want)
		}
		f, _ := a.load()
		if f.Get(name) == nil {
			t.Fatalf("%s is not on the list", name)
		}
		return f.Get(name)
	}
	// Not on the list at all: it comes back under its name, off-limits to agents.
	restore("LOST", "only-copy-0123456789")
	if k := has("LOST", "only-copy-0123456789"); !k.AgentDenied || k.Store != "" || len(k.Env) != 1 || k.Env[0] != "LOST" {
		t.Errorf("LOST: %+v", k)
	}
	// Copied to the Vault and never handed over: nothing to do.
	if s := restore("SAME", "same-value-0123456789"); !strings.Contains(s, "already") {
		t.Error(s)
	}
	has("SAME", "same-value-0123456789")
	// Another value here since then: both stay. A second time changes nothing.
	for range 2 {
		restore("OTHER", "older-value-0123456789")
		has("OTHER", "newer-value-0123456789")
		has("OTHER_FROM_VAULT", "older-value-0123456789")
	}
	if f, _ := a.load(); f.Get("OTHER_FROM_VAULT_2") != nil {
		t.Error("restoring twice made a third copy")
	}
	// On the list with its value gone, and kept in another manager.
	restore("EMPTY", "found-value-0123456789")
	has("EMPTY", "found-value-0123456789")
	restore("ELSEWHERE", "vault-value-0123456789")
	has("ELSEWHERE_FROM_VAULT", "vault-value-0123456789")
	if err := a.brokerRestore([]string{"a b"}); err == nil {
		t.Error("a name no key can have")
	}
}

// The list was lost, and the login keychain still has values ocluso doesn't
// know of: none is overwritten, and one that can't be read stops it.
func TestRestoreAsksTheKeychainNotOnlyTheList(t *testing.T) {
	a, out, _ := testApp(t)
	os.MkdirAll(filepath.Dir(config.TokensFile()), 0o700)
	os.WriteFile(config.TokensFile(), []byte(`{"version":1,"tokens":[]}`), 0o600)
	const newer, older, left = "newer-value-0123456789", "older-value-0123456789", "leftover-value-0123456789"
	mem := &lockable{Memory: keyring.NewMemory()}
	for n, v := range map[string]string{"OTHER": newer, "SAME": older, "TWICE": newer, "TWICE_FROM_VAULT": left} {
		mem.Set(n, v)
	}
	a.kr = keyring.NewRouter("mem", "mem", map[string]string{}, func(string) (keyring.Backend, error) { return mem, nil })
	restore := func(name string) error {
		r, w, _ := os.Pipe()
		io.WriteString(w, older)
		w.Close()
		defer r.Close()
		a.Stdin = r
		out.Reset()
		return a.brokerRestore([]string{name})
	}
	want := func(values map[string]string, list string) {
		t.Helper()
		for n, v := range values {
			if got, err := mem.Memory.Get(n); err != nil || got != v {
				t.Errorf("%s is %q, %v; want %q", n, got, err, v)
			}
		}
		f, err := a.load()
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, k := range f.Tokens {
			names = append(names, k.Name)
			if !k.AgentDenied {
				t.Errorf("%s is open to agents", k.Name)
			}
		}
		slices.Sort(names)
		if got := strings.Join(names, " "); got != list {
			t.Errorf("on the list: %q, want %q", got, list)
		}
	}
	mem.sets = 0
	// Locked or refused: an error, and nothing changes, neither a value nor the list.
	mem.err = errors.New("the keychain is locked")
	if err := restore("OTHER"); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("a keychain that can't be read: %v", err)
	}
	mem.err = nil
	want(map[string]string{"OTHER": newer}, "")
	if mem.sets != 0 {
		t.Errorf("%d writes while it couldn't be read", mem.sets)
	}
	// Another value there: both are kept.
	if err := restore("OTHER"); err != nil {
		t.Fatal(err)
	}
	want(map[string]string{"OTHER": newer, "OTHER_FROM_VAULT": older}, "OTHER_FROM_VAULT")
	// The same value: it goes on the list, and nothing is written.
	before := mem.sets
	if err := restore("SAME"); err != nil || mem.sets != before {
		t.Errorf("SAME: %v, %d writes", err, mem.sets-before)
	}
	want(map[string]string{"SAME": older}, "OTHER_FROM_VAULT SAME")
	// The next name can be an unlisted leftover too.
	if err := restore("TWICE"); err != nil {
		t.Fatal(err)
	}
	want(map[string]string{"TWICE": newer, "TWICE_FROM_VAULT": left, "TWICE_FROM_VAULT_2": older}, "OTHER_FROM_VAULT SAME TWICE_FROM_VAULT_2")
	// A value that appears between looking and writing is not replaced either.
	mem.appears = map[string]string{"RACE": newer}
	if err := restore("RACE"); err != nil {
		t.Fatal(err)
	}
	want(map[string]string{"RACE": newer, "RACE_FROM_VAULT": older}, "OTHER_FROM_VAULT RACE_FROM_VAULT SAME TWICE_FROM_VAULT_2")
	// A write that fails leaves no line behind.
	mem.setErr = errors.New("no")
	if err := restore("NEW"); err == nil {
		t.Error("a failed write passed")
	}
	want(nil, "OTHER_FROM_VAULT RACE_FROM_VAULT SAME TWICE_FROM_VAULT_2")
}

// lockable is a keychain that can refuse, and where a value can appear after
// the first look at it.
type lockable struct {
	*keyring.Memory
	err, setErr error
	appears     map[string]string
	sets        int
}

func (l *lockable) Get(n string) (string, error) {
	if l.err != nil {
		return "", l.err
	}
	v, err := l.Memory.Get(n)
	if x, ok := l.appears[n]; ok {
		l.Memory.Set(n, x)
		delete(l.appears, n)
	}
	return v, err
}

func (l *lockable) Set(n, v string) error {
	if l.setErr != nil {
		return l.setErr
	}
	l.sets++
	return l.Memory.Set(n, v)
}

// --read says which of the keys asked for have no value there.
func TestReadBackSaysWhatIsMissing(t *testing.T) {
	r := keysBack(map[string]string{"LOST": "78", "A": "61"}, []string{"A", "GONE"})
	if len(r.Keys) != 2 || r.Keys[0].Name != "A" || r.Keys[1].Name != "LOST" || strings.Join(r.Missing, " ") != "GONE" {
		t.Errorf("%+v", r)
	}
}

// A key at the broker whose value is gone can be given up with rm.
func TestRemoveAKeyWhoseValueIsGone(t *testing.T) {
	a, _, _ := testApp(t)
	os.MkdirAll(filepath.Dir(config.TokensFile()), 0o700)
	os.WriteFile(config.TokensFile(), []byte(`{"version":1,"tokens":[{"name":"GONE","env":["GONE"],"store":"broker","level":"vault"}]}`), 0o600)
	if err := a.cmdRemove([]string{"GONE", "--yes"}); err != nil {
		t.Fatal(err)
	}
	if f, _ := a.load(); f.Get("GONE") != nil {
		t.Error("GONE is still on the list")
	}
	// While a broker is there, it may hold the value: its line stays.
	os.WriteFile(config.TokensFile(), []byte(`{"version":1,"tokens":[{"name":"HELD","env":["HELD"],"store":"broker","level":"vault"}]}`), 0o600)
	a.kr = nil
	testBroker(t, map[string]broker.TokenPolicy{"HELD": {Hosts: []string{"a.example"}}}, map[string]string{"HELD": "x-0123456789"})
	if err := a.cmdRemove([]string{"HELD", "--yes"}); err == nil {
		t.Error("rm forgot a key the broker holds")
	}
}

// status and doctor say when the installed broker runs another ocluso: an
// update of ocluso doesn't reach the daemon's own copy.
func TestBrokerStatusNamesAStaleBroker(t *testing.T) {
	a, out, _ := testApp(t)
	was := vaultApp
	defer func() { vaultApp = was }()
	vaultApp = func() string { return "" } // whatever app this Mac has
	testBroker(t, map[string]broker.TokenPolicy{
		"GH":    {Hosts: []string{"api.github.com"}, AgentAllowed: true},
		"LATER": {Hosts: []string{"api.example.com"}},
	}, map[string]string{"GH": "ghp_statusvalue0123456789abcdefghij"})
	if err := a.brokerStatus(nil); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{"older than " + Version + ": ocluso broker update", "GH", "held", "ocluso broker migrate LATER"} {
		if !strings.Contains(s, want) {
			t.Errorf("status missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "ghp_") {
		t.Fatal("status printed a value")
	}
	d := &doctor{a: a}
	d.broker()
	if len(d.out) != 1 || d.out[0].Status != "warn" || !strings.Contains(d.out[0].Fix, "ocluso broker update") {
		t.Errorf("doctor: %+v", d.out)
	}
	if staleBroker(Version) != "" {
		t.Error("the same version is called stale")
	}

	installedBroker = func() *socketSource { return nil }
	out.Reset()
	if err := a.brokerStatus(nil); err != nil || !strings.Contains(out.String(), "No broker (the Vault) is installed") {
		t.Errorf("no broker: %v %s", err, out)
	}
	d = &doctor{a: a}
	if d.broker(); len(d.out) != 0 {
		t.Errorf("doctor reports a broker that isn't there: %+v", d.out)
	}
}

// The person's half of the app's install: export writes a SetupRequest with
// the values, for a pipe to `broker setup`; the root halves refuse anyone
// but root.
func TestBrokerExportAndTheRootHalves(t *testing.T) {
	a, out, _ := testApp(t)
	os.MkdirAll(filepath.Dir(config.TokensFile()), 0o700)
	os.WriteFile(config.TokensFile(), []byte(`{"version":1,"tokens":[
		{"name":"GH","env":["GH"],"provider":"github"},
		{"name":"OP","env":["OP"],"store":"1password"},
		{"name":"NOPOL","env":["NOPOL"]}]}`), 0o600)
	a.kr = memRouter(map[string]string{"GH": "ghp_export0123456789abcdefghijklmn", "NOPOL": "x-value"})
	pol := filepath.Join(t.TempDir(), "pol.json")
	os.WriteFile(pol, []byte(`{"GH": {"hosts": ["api.github.com"], "methods": ["GET"]}, "OP": {"hosts": ["a.example"]}}`), 0o600)

	if err := a.brokerExport([]string{"--policy", pol, "GH"}); err != nil {
		t.Fatal(err)
	}
	var req broker.SetupRequest
	if err := json.Unmarshal(out.Bytes(), &req); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if req.V != 1 || req.OwnerUID != os.Getuid() || len(req.Keys) != 1 || req.Keys[0].Name != "GH" ||
		req.Keys[0].ValueHex != hex.EncodeToString([]byte("ghp_export0123456789abcdefghijklmn")) || req.Keys[0].Policy.Methods[0] != "GET" {
		t.Errorf("request: %+v", req)
	}
	if err := req.Validate(); err != nil {
		t.Error(err)
	}
	for args, want := range map[string]string{
		"OP":      "ocluso migrate --to keychain OP",
		"NOPOL":   "names no policy for NOPOL",
		"MISSING": "MISSING",
	} {
		out.Reset()
		if err := a.brokerExport([]string{"--policy", pol, args}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("export %s: %v", args, err)
		}
	}
	if err := a.brokerExport([]string{"GH"}); err == nil {
		t.Error("export without a policy file")
	}
	// The app's way: the policies come on stdin, so there is no file to change in between.
	piped := func(policy string) error {
		r, w, _ := os.Pipe()
		io.WriteString(w, policy)
		w.Close()
		defer r.Close()
		a.Stdin = r
		out.Reset()
		return a.brokerExport([]string{"--policy", "-", "GH"})
	}
	if err := piped(`{"GH": {"hosts": ["api.github.com"]}}`); err != nil || !strings.Contains(out.String(), `"hosts":["api.github.com"]`) {
		t.Errorf("export with the policy on stdin: %v %s", err, out.String())
	}
	if err := piped(`{"GH": {"hosts": ["api.github.com"], "sneaky": 1}}`); err == nil {
		t.Error("export took a policy field it doesn't know")
	}

	if os.Geteuid() != 0 {
		for _, args := range [][]string{{"setup"}, {"teardown", "--remove"}, {"teardown", "--read", "GH"}} {
			var err error
			if args[0] == "setup" {
				err = a.brokerSetup(nil)
			} else {
				err = a.brokerTeardown(args[1:])
			}
			if err == nil || !(strings.Contains(err.Error(), "runs as root") || strings.Contains(err.Error(), "macOS only")) {
				t.Errorf("%v as a person: %v", args, err)
			}
		}
	}
	plist := broker.DefaultPlan("_ocluso", 501, "/x").Plist()
	if m := ownerRe.FindStringSubmatch(plist); m == nil || m[1] != "501" {
		t.Errorf("the owner can't be read back from the LaunchDaemon: %v", m)
	}
}

// broker status --json is what the app reads: stable names, every state it
// shows, never a value.
func TestBrokerStatusJSON(t *testing.T) {
	a, out, _ := testApp(t)
	os.MkdirAll(filepath.Dir(config.TokensFile()), 0o700)
	os.WriteFile(config.TokensFile(), []byte(`{"version":1,"tokens":[
		{"name":"GH","env":["GH"],"store":"broker","level":"vault"},
		{"name":"GONE","env":["GONE"],"store":"broker","level":"vault"},
		{"name":"HERE","env":["HERE"]}]}`), 0o600)
	testBroker(t, map[string]broker.TokenPolicy{
		"GH":    {Hosts: []string{"api.github.com"}, Methods: []string{"GET"}, AgentAllowed: true},
		"LATER": {Hosts: []string{"api.example.com"}, RequirePresence: true},
	}, map[string]string{"GH": "ghp_jsonvalue0123456789abcdefghijk"})

	if err := a.brokerStatus([]string{"--json"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "ghp_") {
		t.Fatal("status printed a value")
	}
	var st map[string]any
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for k, want := range map[string]any{"installed": true, "answering": true, "up_to_date": false, "fix": "ocluso broker update",
		"account": "_ocluso", "socket": broker.SystemSocket, "policy": broker.SystemPolicy, "ocluso_version": Version, "touch_id": false} {
		if st[k] != want {
			t.Errorf("%s = %v, want %v", k, st[k], want)
		}
	}
	keys := map[string]map[string]any{}
	for _, k := range st["keys"].([]any) {
		m := k.(map[string]any)
		keys[m["name"].(string)] = m
	}
	for name, want := range map[string]map[string]any{
		"GH":    {"stored": true, "moved": true, "in_policy": true, "agent_allowed": true, "require_presence": false},
		"LATER": {"stored": false, "moved": false, "in_policy": true, "require_presence": true},
		"GONE":  {"stored": false, "moved": true, "in_policy": false},
	} {
		for k, v := range want {
			if keys[name][k] != v {
				t.Errorf("%s.%s = %v, want %v", name, k, keys[name][k], v)
			}
		}
	}
	if _, ok := keys["HERE"]; ok || len(keys) != 3 {
		t.Errorf("keys: %v", keys)
	}

	installedBroker = func() *socketSource { return nil }
	for app, want := range map[string]string{"": "ocluso broker install (a script to read, then run with sudo)", "/Applications/Ocluso.app": "in Ocluso: Keys › Sealed and Vault › Set Up…"} {
		vaultApp = func() string { return app }
		out.Reset()
		if err := a.brokerStatus([]string{"--json"}); err != nil {
			t.Fatal(err)
		}
		st = map[string]any{}
		json.Unmarshal(out.Bytes(), &st)
		if st["installed"] != false || st["answering"] != false || st["fix"] != want {
			t.Errorf("not installed, app %q: %s", app, out)
		}
		out.Reset()
		if a.brokerStatus(nil); !strings.Contains(out.String(), "To set one up: "+want) {
			t.Errorf("app %q: %s", app, out)
		}
	}
}

package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// e2eVault stands in for Vault's token API: a parent that may make child
// tokens, which revoke themselves.
type e2eVault struct {
	mu       sync.Mutex
	srv      *httptest.Server
	parent   string
	refuse   bool
	children map[string]bool // child -> revoked
	ttls     []string
	seen     int // requests with the parent
}

func newE2EVault(t *testing.T, parent string) *e2eVault {
	v := &e2eVault{parent: parent, children: map[string]bool{}}
	v.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v.mu.Lock()
		defer v.mu.Unlock()
		tok := r.Header.Get("X-Vault-Token")
		if tok == v.parent {
			v.seen++
		}
		switch r.URL.Path {
		case "/v1/auth/token/lookup-self":
			if tok != v.parent {
				w.WriteHeader(403)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"display_name": "token-me", "policies": []string{"default", "dev"}, "type": "service"}})
		case "/v1/auth/token/create":
			if tok != v.parent || v.refuse {
				w.WriteHeader(403)
				json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
				return
			}
			var body struct {
				TTL string `json:"ttl"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			c := randomToken("hvs.", 24)
			v.children[c] = false
			v.ttls = append(v.ttls, body.TTL)
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": c, "lease_duration": 3600}})
		case "/v1/auth/token/revoke-self":
			if _, ok := v.children[tok]; !ok {
				w.WriteHeader(403)
				return
			}
			v.children[tok] = true
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(v.srv.Close)
	return v
}

func (v *e2eVault) state(child string) (made, revoked bool, seen int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	r, ok := v.children[child]
	return ok, r, v.seen
}

func TestShortLivedVault(t *testing.T) {
	x, _, _ := newTimedBox(t)
	x.person("yes")
	parent := randomToken("hvs.", 24)
	vault := newE2EVault(t, parent)
	out, code := x.do(parent, "add", "VAULT_TOKEN", "--for", "vault")
	must(t, code == 0 && strings.Contains(out, "Vault can make a token from this one for each command") && strings.Contains(out, "ocluso edit VAULT_TOKEN --short-lived"), "the offer: %s", out)
	out, _ = x.do("", "report")
	must(t, strings.Contains(out, "Could be short-lived") && strings.Contains(out, "VAULT_TOKEN"), "report: %s", out)

	out, code = x.do("", "edit", "VAULT_TOKEN", "--short-lived")
	must(t, code != 0 && strings.Contains(out, "say where Vault is"), "no address: %s", out)
	out, code = x.agent("edit", "VAULT_TOKEN", "--short-lived", "--api-url", vault.srv.URL)
	must(t, code != 0, "an agent turned it on: %s", out)

	// Where VAULT_ADDR points now is where the token goes, from now on only.
	o, e, code := x.run(x.home, "", x.sandbox.env(append(append([]string{}, x.env...), "VAULT_ADDR="+vault.srv.URL)...), twBin, "edit", "VAULT_TOKEN", "--short-lived")
	out = o + e
	must(t, code == 0 && strings.Contains(out, "revoked when the command ends") && strings.Contains(out, "at "+vault.srv.URL+" only") && strings.Contains(out, "asks for Touch ID from now on"), "edit: %s", out)
	must(t, strings.Contains(out, "without https"), "no word about http: %s", out)
	must(t, x.stored("ocluso-touch-id", "VAULT_TOKEN"), "not behind Touch ID")
	x.prompts()
	made, revoked := 0, 0
	vault.mu.Lock()
	for _, r := range vault.children {
		made++
		if r {
			revoked++
		}
	}
	vault.mu.Unlock()
	must(t, made == 1 && revoked == 1, "the try at turning it on left a token: %d %d", made, revoked)

	// Each command: its own child, revoked when it ends. $VAULT_ADDR elsewhere changes nothing.
	other := newE2EVault(t, parent)
	var kids []string
	for i := 0; i < 2; i++ {
		o := x.withKey("VAULT_TOKEN", "vault", parent, "VAULT_ADDR="+other.srv.URL)
		kid := x.got("vault")
		ok, gone, _ := vault.state(kid)
		must(t, strings.Contains(o, "tok=[REDACTED") && !strings.Contains(o, "MATCH") && ok && gone, "use %d: made %v revoked %v %s", i, ok, gone, o)
		kids = append(kids, kid)
	}
	must(t, kids[0] != kids[1], "two commands got the same token")
	must(t, len(x.prompts()) == 1, "asked more than once in the window")
	_, _, seen := other.state("")
	must(t, seen == 0, "the token went to $VAULT_ADDR")
	vault.mu.Lock()
	must(t, vault.ttls[len(vault.ttls)-1] == "3600s", "ttl: %v", vault.ttls)
	vault.mu.Unlock()

	// Vault refuses: the command gets nothing, not the token itself.
	vault.mu.Lock()
	vault.refuse = true
	vault.mu.Unlock()
	o = x.withKey("VAULT_TOKEN", "vault", "")
	must(t, !strings.Contains(o, "tok=[REDACTED") && strings.Contains(o, "auth/token/create"), "refused: %s", o)
	vault.mu.Lock()
	vault.refuse = false
	vault.mu.Unlock()

	// Another address: not by an agent, and not by editing tokens.json.
	out, code = x.agent("edit", "VAULT_TOKEN", "--api-url", other.srv.URL)
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "an agent moved it: %s", out)
	tf := filepath.Join(x.conf, "tokens.json")
	b, _ := os.ReadFile(tf)
	must(t, strings.Contains(string(b), vault.srv.URL), "no address in tokens.json")
	os.WriteFile(tf, []byte(strings.ReplaceAll(string(b), vault.srv.URL, other.srv.URL)), 0o600)
	o = x.withKey("VAULT_TOKEN", "vault", "")
	_, _, seen = other.state("")
	ok, _, _ := vault.state(x.got("vault"))
	must(t, seen == 0 && ok && strings.Contains(o, "tok=[REDACTED"), "after tokens.json changed: %d %v %s", seen, ok, o)

	out, code = x.do("", "check", "VAULT_TOKEN")
	must(t, strings.Contains(out, "token-me"), "check: %d %s", code, out)
	log, _ := os.ReadFile(filepath.Join(x.conf, "audit.log"))
	must(t, strings.Contains(string(log), `"via":"vault"`) && !strings.Contains(string(log), parent), "log: %s", log)
	for _, k := range kids {
		must(t, !strings.Contains(string(log), k), "a child in the log")
	}
}

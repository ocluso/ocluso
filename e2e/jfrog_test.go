package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// e2eJFrog stands in for a JFrog platform's token API.
type e2eJFrog struct {
	mu      sync.Mutex
	srv     *httptest.Server
	parent  string
	refuse  bool
	made    []string
	asks    []string // expires_in and scope of each
	reached int
}

func fakeJWT(claims map[string]any) string {
	part := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	return part(map[string]string{"alg": "RS256", "typ": "JWT"}) + "." + part(claims) + "." + randomToken("", 43)
}

func newE2EJFrog(t *testing.T, parent string) *e2eJFrog {
	j := &e2eJFrog{parent: parent}
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		j.mu.Lock()
		defer j.mu.Unlock()
		j.reached++
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.URL.Path != "/access/api/v1/tokens" || bearer != j.parent {
			w.WriteHeader(401)
			return
		}
		if r.Method == "GET" {
			json.NewEncoder(w).Encode(map[string]any{"tokens": []any{}})
			return
		}
		r.ParseForm()
		j.asks = append(j.asks, r.PostForm.Get("expires_in")+" "+r.PostForm.Get("scope"))
		if j.refuse {
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"message": "expires_in is higher than the limit"}}})
			return
		}
		c := fakeJWT(map[string]any{"sub": "jfac@01h/users/me", "scp": "applied-permissions/user", "jti": randomToken("", 12)})
		j.made = append(j.made, c)
		json.NewEncoder(w).Encode(map[string]any{"access_token": c, "expires_in": 3600, "scope": "applied-permissions/user", "token_type": "Bearer"})
	}))
	t.Cleanup(j.srv.Close)
	return j
}

func (j *e2eJFrog) get() (made []string, asks []string, reached int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]string{}, j.made...), append([]string{}, j.asks...), j.reached
}

func TestShortLivedJFrog(t *testing.T) {
	x, _, _ := newTimedBox(t)
	x.person("yes")
	parent := fakeJWT(map[string]any{"sub": "jfac@01h/users/me", "scp": "applied-permissions/admin", "exp": 1830000000, "jti": randomToken("", 12)})
	jf := newE2EJFrog(t, parent)
	out, code := x.do(parent, "add", "JFROG_ACCESS_TOKEN", "--for", "jf")
	must(t, code == 0 && strings.Contains(out, "JFrog can make a token from this one that ends after an hour") && strings.Contains(out, "ocluso edit JFROG_ACCESS_TOKEN --short-lived"), "the offer: %s", out)
	js, _ := x.do("", "list", "--json")
	must(t, strings.Contains(js, `"provider": "jfrog"`), "not seen as JFrog's: %s", js)

	out, code = x.do("", "edit", "JFROG_ACCESS_TOKEN", "--short-lived")
	must(t, code != 0 && strings.Contains(out, "say where your JFrog platform is"), "no address: %s", out)
	out, code = x.do("", "edit", "JFROG_ACCESS_TOKEN", "--short-lived", "--api-url", jf.srv.URL)
	must(t, code == 0 && strings.Contains(out, "with its user's permissions") && strings.Contains(out, "an admin's token") && strings.Contains(out, "asks for Touch ID from now on"), "edit: %s", out)
	_, asks, _ := jf.get()
	must(t, len(asks) == 1 && asks[0] == "300 applied-permissions/user", "the try: %v", asks)
	x.prompts()

	o := x.withKey("JFROG_ACCESS_TOKEN", "jf", "")
	made, asks, _ := jf.get()
	must(t, strings.Contains(o, "tok=[REDACTED") && len(made) == 2 && x.got("jf") == made[1] && asks[1] == "3600 applied-permissions/user", "use: %v %s", asks, o)
	o = x.withKey("JFROG_ACCESS_TOKEN", "jf", made[1])
	made, _, _ = jf.get()
	must(t, strings.Contains(o, "MATCH") && len(made) == 2 && len(x.prompts()) == 1, "not the same token inside the window: %d %s", len(made), o)
	o = x.withKey("JFROG_ACCESS_TOKEN", "jf", "", claude1...)
	made, _, _ = jf.get()
	must(t, len(made) == 3 && x.got("jf") == made[2], "an agent's conversation shares the person's token: %s", o)
	x.prompts()

	x.do("", "lock")
	jf.mu.Lock()
	jf.refuse = true
	jf.mu.Unlock()
	o = x.withKey("JFROG_ACCESS_TOKEN", "jf", "")
	must(t, !strings.Contains(o, "tok=[REDACTED") && strings.Contains(o, "higher than the limit"), "refused: %s", o)
	jf.mu.Lock()
	jf.refuse = false
	jf.mu.Unlock()

	other := newE2EJFrog(t, parent)
	tf := filepath.Join(x.conf, "tokens.json")
	b, _ := os.ReadFile(tf)
	os.WriteFile(tf, []byte(strings.ReplaceAll(string(b), jf.srv.URL, other.srv.URL)), 0o600)
	x.do("", "lock")
	o = x.withKey("JFROG_ACCESS_TOKEN", "jf", "")
	_, _, reached := other.get()
	must(t, reached == 0 && strings.Contains(o, "tok=[REDACTED"), "after tokens.json changed: %d %s", reached, o)

	out, _ = x.do("", "check", "JFROG_ACCESS_TOKEN")
	must(t, strings.Contains(out, "me"), "check: %s", out)
	log, _ := os.ReadFile(filepath.Join(x.conf, "audit.log"))
	made, _, _ = jf.get()
	must(t, strings.Contains(string(log), `"via":"jfrog"`), "log: %s", log)
	for _, v := range append(made, parent) {
		must(t, !strings.Contains(string(log), v), "a value in the log")
	}
}

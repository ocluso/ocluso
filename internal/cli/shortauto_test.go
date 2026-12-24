package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// fakeTailscale answers the OAuth token endpoint for one client.
func fakeTailscale(t *testing.T, id, secret string) (*httptest.Server, *int) {
	t.Helper()
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch {
		case r.Method != http.MethodPost || r.URL.Path != "/api/v2/oauth/token":
			w.WriteHeader(404)
		case r.PostForm.Get("client_id") != id || r.PostForm.Get("client_secret") != secret:
			w.WriteHeader(401)
			io.WriteString(w, `{"error":"invalid_client"}`)
		default:
			n++
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tskey-access-" + strings.Repeat("x", 20) + string(rune('a'+n)), "token_type": "Bearer", "expires_in": 3600, "scope": "all"})
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func TestTailscaleToken(t *testing.T) {
	srv, n := fakeTailscale(t, "k123CNTRL", "tskey-client-k123CNTRL-secret")
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	c, err := tailscaleToken(context.Background(), srv.Client(), srv.URL, "k123CNTRL", "tskey-client-k123CNTRL-secret", now)
	if err != nil || !strings.HasPrefix(c.Value, "tskey-access-") || !c.Until.Equal(now.Add(time.Hour)) || *n != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	_, err = tailscaleToken(context.Background(), srv.Client(), srv.URL, "k123CNTRL", "tskey-client-old", now)
	if err == nil || !strings.Contains(err.Error(), "does not accept the OAuth client") || strings.Contains(err.Error(), "tskey-client-old") {
		t.Fatalf("refused: %v", err)
	}
	_, err = tailscaleToken(context.Background(), srv.Client(), "http://127.0.0.1:1", "a", "b", now)
	if err == nil || !strings.Contains(err.Error(), "could not be reached") {
		t.Fatalf("down: %v", err)
	}
}

// fakeCloudflare is a user's tokens at Cloudflare. tokens maps a value to
// its id; policies maps an id to its policies.
type fakeCloudflare struct {
	mu       sync.Mutex
	srv      *httptest.Server
	tokens   map[string]string
	status   map[string]string
	policies map[string]string
	made     []map[string]any
	deleted  []string
	refuse   int // answer POST /user/tokens with this
}

const (
	cfMaker   = `[{"effect":"allow","permission_groups":[{"id":"g-tok","name":"API Tokens Write"}],"resources":{"com.cloudflare.api.user.u1":"*"}}]`
	cfMixed   = `[{"effect":"allow","permission_groups":[{"id":"g-tok","name":"API Tokens Write"},{"id":"g-dns","name":"DNS Write"}],"resources":{"com.cloudflare.api.account.zone.z1":"*"}}]`
	cfWorkers = `[{"effect":"allow","permission_groups":[{"id":"g-w","name":"Workers Scripts Write"}],"resources":{"com.cloudflare.api.account.a1":"*"}},{"effect":"deny","permission_groups":[{"id":"g-z","name":"Zone Read"}],"resources":{"com.cloudflare.api.account.zone.z9":"*"}}]`
)

func newFakeCloudflare(t *testing.T) *fakeCloudflare {
	t.Helper()
	cf := &fakeCloudflare{tokens: map[string]string{}, status: map[string]string{}, policies: map[string]string{}}
	cf.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cf.mu.Lock()
		defer cf.mu.Unlock()
		id := cf.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		if id == "" || cf.status[id] == "expired" && r.URL.Path != "/client/v4/user/tokens/verify" {
			w.WriteHeader(401)
			io.WriteString(w, `{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}],"result":null}`)
			return
		}
		makes := strings.Contains(cf.policies[id], "API Tokens Write")
		path := strings.TrimPrefix(r.URL.Path, "/client/v4")
		switch {
		case r.Method == "GET" && path == "/user/tokens/verify":
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": id, "status": firstNonEmpty(cf.status[id], "active")}})
		case r.Method == "GET" && strings.HasPrefix(path, "/user/tokens/") && makes:
			want := strings.TrimPrefix(path, "/user/tokens/")
			io.WriteString(w, `{"success":true,"result":{"id":"`+want+`","status":"active","policies":`+cf.policies[want]+`}}`)
		case r.Method == "POST" && path == "/user/tokens" && makes && cf.refuse == 0:
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			cf.made = append(cf.made, body)
			nid := "child" + string(rune('0'+len(cf.made)))
			val := "cfut_child" + strings.Repeat("z", 30) + nid
			cf.tokens[val] = nid
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": nid, "value": val, "expires_on": body["expires_on"]}})
		case r.Method == "POST" && path == "/user/tokens" && cf.refuse != 0:
			w.WriteHeader(cf.refuse)
			io.WriteString(w, `{"success":false,"errors":[{"code":9109,"message":"Unauthorized to access requested resource"}],"result":null}`)
		case r.Method == "DELETE" && strings.HasPrefix(path, "/user/tokens/") && makes:
			cf.deleted = append(cf.deleted, strings.TrimPrefix(path, "/user/tokens/"))
			io.WriteString(w, `{"success":true,"result":{"id":"x"}}`)
		default:
			w.WriteHeader(403)
			io.WriteString(w, `{"success":false,"errors":[{"code":9109,"message":"Unauthorized to access requested resource"}],"result":null}`)
		}
	}))
	t.Cleanup(cf.srv.Close)
	return cf
}

func (cf *fakeCloudflare) add(value, id, policies string) {
	cf.mu.Lock()
	defer cf.mu.Unlock()
	cf.tokens[value], cf.policies[id] = id, policies
}

func TestCloudflareParent(t *testing.T) {
	cf := newFakeCloudflare(t)
	cf.add("cfut_maker", "p1", cfMaker)
	cf.add("cfut_mixed", "p2", cfMixed)
	cf.add("cfut_workers", "w1", cfWorkers)
	ctx, h := context.Background(), cf.srv.Client()

	makes, rights, err := cloudflareParent(ctx, h, cf.srv.URL, "cfut_mixed")
	if err != nil || !makes || len(rights) != 1 || len(rights[0].Groups) != 1 || rights[0].Groups[0].Name != "DNS Write" {
		t.Fatalf("mixed: %v %+v %v", makes, rights, err)
	}
	makes, rights, err = cloudflareParent(ctx, h, cf.srv.URL, "cfut_maker")
	if err != nil || !makes || allows(rights) {
		t.Fatalf("only makes tokens: %v %+v %v", makes, rights, err)
	}
	// An ordinary token can't read its own rights: no offer, and no error.
	if makes, _, err = cloudflareParent(ctx, h, cf.srv.URL, "cfut_workers"); makes || err != nil {
		t.Fatalf("ordinary: %v %v", makes, err)
	}
	if _, _, err = cloudflareParent(ctx, h, cf.srv.URL, "cfut_unknown"); err == nil || !strings.Contains(err.Error(), "does not accept") {
		t.Fatalf("unknown: %v", err)
	}
	cf.status["p1"] = "expired"
	if _, _, err = cloudflareParent(ctx, h, cf.srv.URL, "cfut_maker"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired: %v", err)
	}
	cf.status["p1"] = ""

	// The rights of another token, read by the maker; a deny stays.
	rights, err = cloudflareLike(ctx, h, cf.srv.URL, "cfut_maker", "cfut_workers")
	if err != nil || len(rights) != 2 || rights[0].Groups[0].ID != "g-w" || rights[1].Effect != "deny" || rightsText(rights) != "Workers Scripts Write" {
		t.Fatalf("like: %+v %v", rights, err)
	}
	if makesTokens(childRights(mustPolicies(t, cfMixed))) {
		t.Fatal("a key for the hour may make tokens")
	}
}

func mustPolicies(t *testing.T, s string) []cfPolicy {
	var ps []cfPolicy
	if err := json.Unmarshal([]byte(s), &ps); err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestCloudflareMint(t *testing.T) {
	cf := newFakeCloudflare(t)
	cf.add("cfut_maker", "p1", cfMaker)
	rights, _ := json.Marshal(childRights(mustPolicies(t, cfMixed)))
	tok := &store.Token{Name: "CF_MAKER", Provider: "cloudflare", ShortPolicies: rights}
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	c, err := cloudflareMint(context.Background(), cf.srv.Client(), cf.srv.URL, tok, "cfut_maker", now)
	if err != nil || c.ID != "child1" || !strings.HasPrefix(c.Value, "cfut_child") || !c.Until.Equal(now.Add(time.Hour)) {
		t.Fatalf("%+v %v", c, err)
	}
	body := cf.made[0]
	ps, _ := json.Marshal(body["policies"])
	if body["expires_on"] != "2026-12-21T11:00:00Z" || strings.Contains(string(ps), "API Tokens") || !strings.Contains(string(ps), "g-dns") || !strings.Contains(body["name"].(string), "CF_MAKER") {
		t.Fatalf("asked for: %v", body)
	}
	cf.refuse = 403
	if _, err = cloudflareMint(context.Background(), cf.srv.Client(), cf.srv.URL, tok, "cfut_maker", now); err == nil || !strings.Contains(err.Error(), "does not let CF_MAKER create tokens") || !strings.Contains(err.Error(), "Unauthorized") {
		t.Fatalf("refused: %v", err)
	}
	cf.refuse = 0
	cf.status["p1"] = "expired"
	if _, err = cloudflareMint(context.Background(), cf.srv.Client(), cf.srv.URL, tok, "cfut_maker", now); err == nil || !strings.Contains(err.Error(), "any more") {
		t.Fatalf("expired: %v", err)
	}
	if _, err = cloudflareMint(context.Background(), cf.srv.Client(), cf.srv.URL, &store.Token{Name: "X"}, "cfut_maker", now); err == nil || !strings.Contains(err.Error(), "--short-lived") {
		t.Fatalf("no rights known: %v", err)
	}
}

type memCache map[string]shortChild

func (m memCache) get(name, sum string) (shortChild, bool) { c, ok := m[name+sum]; return c, ok }
func (m memCache) put(name, sum string, c shortChild)      { m[name+sum] = c }

// One key for the hour is used until it has less than a quarter of an hour
// left, and never after the key it came from is replaced.
func TestHourKeyReusedUntilNearItsEnd(t *testing.T) {
	a, _, _ := testApp(t)
	log := filepath.Join(t.TempDir(), "audit.log")
	audit.SetPath(log)
	t.Cleanup(func() { audit.SetPath("") })
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	a.Now, a.children = func() time.Time { return now }, memCache{}
	srv, n := fakeTailscale(t, "k1", "tskey-client-k1-s")
	tailscaleAPI = func() string { return srv.URL }
	t.Cleanup(func() { tailscaleAPI = func() string { return "https://api.tailscale.com" } })
	tok := &store.Token{Name: "TAILSCALE_OAUTH_CLIENT_SECRET"}

	first, err := a.hourKey(tok, "tailscale", "k1", "tskey-client-k1-s")
	if err != nil || *n != 1 {
		t.Fatalf("%v %d", err, *n)
	}
	now = now.Add(40 * time.Minute)
	again, _ := a.hourKey(tok, "tailscale", "k1", "tskey-client-k1-s")
	if again != first || *n != 1 {
		t.Fatalf("not reused: %d", *n)
	}
	now = now.Add(6 * time.Minute) // 14 minutes left
	newer, _ := a.hourKey(tok, "tailscale", "k1", "tskey-client-k1-s")
	if newer.Value == first.Value || *n != 2 {
		t.Fatalf("near its end, not made again: %d", *n)
	}
	if _, err = a.hourKey(tok, "tailscale", "k1", "tskey-client-k1-other"); err == nil || *n != 2 {
		t.Fatalf("a replaced secret got the old key: %v", err)
	}
	b, _ := os.ReadFile(log)
	if strings.Count(string(b), `"event":"mint"`) != 2 || !strings.Contains(string(b), `"via":"tailscale"`) || strings.Contains(string(b), first.Value) || strings.Contains(string(b), "tskey-client") ||
		!strings.Contains(string(b), `"event":"failed"`) {
		t.Fatalf("log: %s", b)
	}
}

// The command gets the key for the hour as TAILSCALE_API_KEY, and neither
// half of the client.
func TestShortenTailscale(t *testing.T) {
	a, _, _ := testApp(t)
	a.children = memCache{}
	srv, _ := fakeTailscale(t, "k1", "tskey-client-k1-s")
	tailscaleAPI = func() string { return srv.URL }
	t.Cleanup(func() { tailscaleAPI = func() string { return "https://api.tailscale.com" } })
	f := &store.File{Tokens: []*store.Token{
		{Name: "TAILSCALE_OAUTH_CLIENT_ID", Env: []string{"TAILSCALE_OAUTH_CLIENT_ID"}, ShortLived: true},
		{Name: "TAILSCALE_OAUTH_CLIENT_SECRET", Env: []string{"TAILSCALE_OAUTH_CLIENT_SECRET"}},
	}}
	if k := shortKind(f, f.Tokens[0]); k != "tailscale" || !shortLived(f, f.Tokens[1]) || shortParent(f, f.Tokens[0]).Name != "TAILSCALE_OAUTH_CLIENT_SECRET" {
		t.Fatalf("kind %s", k)
	}
	r := &resolved{env: map[string]string{"TAILSCALE_OAUTH_CLIENT_ID": "k1", "TAILSCALE_OAUTH_CLIENT_SECRET": "tskey-client-k1-s", "OTHER": "x"},
		names: []string{"TAILSCALE_OAUTH_CLIENT_ID", "TAILSCALE_OAUTH_CLIENT_SECRET"}}
	for n, v := range r.env {
		if n != "OTHER" {
			r.secrets = append(r.secrets, redact.Secret{Name: n, Value: v})
		}
	}
	if err := a.shorten(f, r); err != nil {
		t.Fatal(err)
	}
	if len(r.env) != 2 || !strings.HasPrefix(r.env["TAILSCALE_API_KEY"], "tskey-access-") || r.env["OTHER"] != "x" {
		t.Fatalf("env: %v", r.env)
	}
	// Tailscale down: an error, and the caller drops both halves.
	tailscaleAPI = func() string { return "http://127.0.0.1:1" }
	a.children = memCache{}
	both := func() *resolved {
		return &resolved{env: map[string]string{"TAILSCALE_OAUTH_CLIENT_SECRET": "tskey-client-k1-s", "TAILSCALE_OAUTH_CLIENT_ID": "k1"}, names: []string{"TAILSCALE_OAUTH_CLIENT_ID", "TAILSCALE_OAUTH_CLIENT_SECRET"},
			secrets: []redact.Secret{{Name: "TAILSCALE_OAUTH_CLIENT_SECRET", Value: "tskey-client-k1-s"}, {Name: "TAILSCALE_OAUTH_CLIENT_ID", Value: "k1"}}}
	}
	if err := a.shorten(f, both()); err == nil || !strings.Contains(err.Error(), "could not be reached") {
		t.Fatalf("Tailscale down: %v", err)
	}
	// Only the ID: the secret is not read for it (that could ask for Touch ID).
	r = &resolved{env: map[string]string{"TAILSCALE_OAUTH_CLIENT_ID": "k1"}, names: []string{"TAILSCALE_OAUTH_CLIENT_ID"}, secrets: []redact.Secret{{Name: "TAILSCALE_OAUTH_CLIENT_ID", Value: "k1"}}}
	if err := a.shorten(f, r); err == nil || !strings.Contains(err.Error(), "needs TAILSCALE_OAUTH_CLIENT_SECRET") {
		t.Fatalf("only the ID: %v", err)
	}
}

func TestShortenCloudflare(t *testing.T) {
	a, _, _ := testApp(t)
	a.children = memCache{}
	cf := newFakeCloudflare(t)
	cf.add("cfut_maker", "p1", cfMaker)
	cloudflareAPI = func() string { return cf.srv.URL }
	t.Cleanup(func() { cloudflareAPI = func() string { return "https://api.cloudflare.com" } })
	rights, _ := json.Marshal(childRights(mustPolicies(t, cfWorkers)))
	f := &store.File{Tokens: []*store.Token{{Name: "CLOUDFLARE_API_TOKEN", Env: []string{"CLOUDFLARE_API_TOKEN"}, Provider: "cloudflare", ShortLived: true, ShortPolicies: rights}}}
	now := time.Now()
	a.Now = func() time.Time { return now }
	use := func() string {
		t.Helper()
		r := &resolved{env: map[string]string{"CLOUDFLARE_API_TOKEN": "cfut_maker", "CF_API_TOKEN": "cfut_maker"}, names: []string{"CLOUDFLARE_API_TOKEN"}, secrets: []redact.Secret{{Name: "CLOUDFLARE_API_TOKEN", Value: "cfut_maker"}}}
		if err := a.shorten(f, r); err != nil {
			t.Fatal(err)
		}
		if r.env["CLOUDFLARE_API_TOKEN"] != r.env["CF_API_TOKEN"] || r.env["CLOUDFLARE_API_TOKEN"] == "cfut_maker" {
			t.Fatalf("env: %v", r.env)
		}
		return r.env["CLOUDFLARE_API_TOKEN"]
	}
	first := use()
	if use() != first || len(cf.made) != 1 {
		t.Fatalf("made %d", len(cf.made))
	}
	// An hour on: a new one, and the one before is deleted.
	now = now.Add(61 * time.Minute)
	if use() == first || len(cf.made) != 2 || len(cf.deleted) != 1 || cf.deleted[0] != "child1" {
		t.Fatalf("made %d, deleted %v", len(cf.made), cf.deleted)
	}
	l := readMinted()
	if len(l) != 1 || l[0].ID != "child2" || strings.Contains(mustRead(t, mintedFile()), "cfut_") {
		t.Fatalf("minted: %+v", l)
	}
}

func mustRead(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestShortCandidates(t *testing.T) {
	f := &store.File{Tokens: []*store.Token{
		{Name: "TS_API_CLIENT_ID"}, {Name: "TS_API_CLIENT_SECRET"},
		{Name: "TAILSCALE_OAUTH_CLIENT_SECRET"}, // half a client
		{Name: "CF_MAKER", Provider: "cloudflare", MakesKeys: true},
		{Name: "CF_PLAIN", Provider: "cloudflare"},
		{Name: "CF_DONE", Provider: "cloudflare", MakesKeys: true, ShortLived: true},
	}}
	got := shortCandidates(f)
	if len(got) != 2 || got[0].Name != "TS_API_CLIENT_SECRET" || got[1].Name != "CF_MAKER" || got[1].Command != "ocluso edit CF_MAKER --short-lived" {
		t.Fatalf("%+v", got)
	}
	if tsKeyVar("TAILSCALE_OAUTH_CLIENT_SECRET_WORK") != "TAILSCALE_API_KEY_WORK" || tsKeyVar("TS_API_CLIENT_SECRET") != "TAILSCALE_API_KEY" {
		t.Fatal("variable names")
	}
	if err := checkShort(f, &store.Token{Name: "OTHER", ShortLived: true}); err == nil {
		t.Fatal("any key may be short-lived")
	}
	if err := checkShort(f, &store.Token{Name: "CF", Provider: "cloudflare", ShortLived: true}); err == nil {
		t.Fatal("a Cloudflare token without rights for the tokens it makes")
	}
}

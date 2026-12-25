package checks

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/store"
)

var now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func env() Env {
	return Env{HTTP: &http.Client{Timeout: 5 * time.Second}, Now: func() time.Time { return now }}
}

func noLeak(t *testing.T, r Result, value string) {
	t.Helper()
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), value) {
		t.Fatal("check result contains the value")
	}
}

// fake serves a provider API and asserts the auth header.
func fake(t *testing.T, path, header, want string, status int, hdrs map[string]string, body string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get(header) != want {
			w.WriteHeader(401)
			w.Write([]byte(`{"message":"Bad credentials"}`))
			return
		}
		for k, v := range hdrs {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
}

func TestGitHubValidWithExpiry(t *testing.T) {
	v := "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz"
	s := fake(t, "/user", "Authorization", "Bearer "+v, 200, map[string]string{
		"GitHub-Authentication-Token-Expiration": "2026-06-20 08:30:00 UTC",
		"X-OAuth-Scopes":                         "repo, read:org",
	}, `{"login":"octocat"}`)
	defer s.Close()
	r := Run(context.Background(), &store.Token{Name: "GH", Provider: "github", APIURL: s.URL}, v, env())
	if r.Status != "valid" || r.Identity != "octocat" || r.ExpiresAt == nil {
		t.Fatalf("got %+v", r)
	}
	if !r.ExpiresAt.Equal(time.Date(2026, 6, 20, 8, 30, 0, 0, time.UTC)) || len(r.Scopes) != 2 {
		t.Fatalf("expiry/scopes: %+v", r)
	}
	noLeak(t, r, v)
}

func TestGitHubNoExpiryAndInvalid(t *testing.T) {
	v := "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
	s := fake(t, "/user", "Authorization", "Bearer "+v, 200, nil, `{"login":"octocat"}`)
	defer s.Close()
	r := Run(context.Background(), &store.Token{Name: "GH", Provider: "github", APIURL: s.URL}, v, env())
	if r.Status != "valid" || !r.NoExpiry {
		t.Fatalf("got %+v", r)
	}
	bad := Run(context.Background(), &store.Token{Name: "GH", Provider: "github", APIURL: s.URL}, "ghp_wrong0000000000000000000000000000", env())
	if bad.Status != "invalid" {
		t.Fatalf("got %+v", bad)
	}
}

func TestGitLab(t *testing.T) {
	v := "glpat-abcdefghijklmnopqrst"
	s := fake(t, "/api/v4/personal_access_tokens/self", "PRIVATE-TOKEN", v, 200, nil,
		`{"name":"ci","active":true,"revoked":false,"expires_at":"2026-06-10","scopes":["api"],"user_id":42}`)
	defer s.Close()
	r := Run(context.Background(), &store.Token{Name: "GL", Provider: "gitlab", APIURL: s.URL}, v, env())
	if r.Status != "valid" || r.ExpiresAt == nil || r.ExpiresAt.Format("2006-01-02") != "2026-06-10" || r.Scopes[0] != "api" {
		t.Fatalf("got %+v", r)
	}
	noLeak(t, r, v)

	rev := fake(t, "/api/v4/personal_access_tokens/self", "PRIVATE-TOKEN", v, 200, nil,
		`{"name":"ci","active":false,"revoked":true,"expires_at":null}`)
	defer rev.Close()
	if r := Run(context.Background(), &store.Token{Name: "GL", Provider: "gitlab", APIURL: rev.URL}, v, env()); r.Status != "invalid" {
		t.Fatalf("revoked: %+v", r)
	}
}

func TestLLMProviders(t *testing.T) {
	cases := []struct {
		provider, path, header, value, want string
	}{
		{"openai", "/v1/models", "Authorization", "sk-proj-abcdefghijklmnopqrstuvwxyz012345", "Bearer sk-proj-abcdefghijklmnopqrstuvwxyz012345"},
		{"anthropic", "/v1/models", "x-api-key", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz"},
		{"gemini", "/v1beta/models", "x-goog-api-key", "AIzaSyA-abcdefghijklmnopqrstuvwxyz01234", "AIzaSyA-abcdefghijklmnopqrstuvwxyz01234"},
	}
	for _, c := range cases {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.provider == "anthropic" && r.Header.Get("anthropic-version") == "" {
				w.WriteHeader(400)
				return
			}
			if r.URL.Path != c.path || r.Header.Get(c.header) != c.want {
				w.WriteHeader(401)
				return
			}
			w.Write([]byte(`{"data":[]}`))
		}))
		tok := &store.Token{Name: "K", Provider: c.provider, APIURL: s.URL}
		if r := Run(context.Background(), tok, c.value, env()); r.Status != "valid" {
			t.Errorf("%s valid: %+v", c.provider, r)
		}
		if r := Run(context.Background(), tok, c.value+"x", env()); r.Status != "invalid" {
			t.Errorf("%s invalid: %+v", c.provider, r)
		}
		s.Close()
	}
}

func TestServerErrorsAreNotInvalid(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer s.Close()
	if r := Run(context.Background(), &store.Token{Name: "K", Provider: "openai", APIURL: s.URL}, "sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", env()); r.Status != "error" {
		t.Fatalf("got %+v", r)
	}
	s.Close()
	if r := Run(context.Background(), &store.Token{Name: "K", Provider: "openai", APIURL: s.URL}, "sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", env()); r.Status != "error" {
		t.Fatalf("closed server: %+v", r)
	}
}

func jwt(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(claims)) + ".c2lnbmF0dXJl"
}

func TestJWT(t *testing.T) {
	valid := jwt(`{"sub":"svc","iss":"https://auth.example","exp":` + itoa(now.Add(2*time.Hour).Unix()) + `}`)
	if Detect(valid) != "jwt" {
		t.Fatal("detect jwt")
	}
	r := Run(context.Background(), &store.Token{Name: "J", Provider: "jwt"}, valid, env())
	if r.Status != "valid" || r.ExpiresAt == nil || !r.ExpiresAt.Equal(time.Unix(now.Add(2*time.Hour).Unix(), 0).UTC()) {
		t.Fatalf("got %+v", r)
	}
	expired := jwt(`{"exp":` + itoa(now.Add(-time.Minute).Unix()) + `}`)
	if r := Run(context.Background(), &store.Token{Name: "J", Provider: "jwt"}, expired, env()); r.Status != "invalid" {
		t.Fatalf("expired: %+v", r)
	}
	if r := Run(context.Background(), &store.Token{Name: "J", Provider: "jwt"}, jwt(`{"sub":"x"}`), env()); !r.NoExpiry {
		t.Fatalf("no exp: %+v", r)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestCustomCommandCheck(t *testing.T) {
	v := "AKIAEXAMPLESECRET0123456789"
	ok := &store.Token{Name: "AWS_SECRET", Env: []string{"AWS_SECRET_ACCESS_KEY"},
		Check: &store.CustomCheck{Command: `[ -n "$AWS_SECRET_ACCESS_KEY" ] && echo "arn:aws:iam::123:user/me $AWS_SECRET_ACCESS_KEY"`}}
	r := Run(context.Background(), ok, v, env())
	if r.Status != "valid" || !strings.Contains(r.Identity, "arn:aws:iam::123:user/me") {
		t.Fatalf("got %+v", r)
	}
	noLeak(t, r, v) // the check's own output echoed the value: must be masked
	fail := &store.Token{Name: "V", Env: []string{"VAULT_TOKEN"}, Check: &store.CustomCheck{Command: `echo "permission denied for $VAULT_TOKEN" >&2; exit 2`}}
	r = Run(context.Background(), fail, "hvs.abcdefghijklmnop", env())
	if r.Status != "invalid" || !strings.Contains(r.Message, "exited 2") {
		t.Fatalf("got %+v", r)
	}
	noLeak(t, r, "hvs.abcdefghijklmnop")
}

func TestCustomCommandWithOtherTokens(t *testing.T) {
	e := env()
	e.Lookup = func(n string) (string, *store.Token, error) {
		return "AKIAIDEXAMPLE0000", &store.Token{Name: n, Env: []string{"AWS_ACCESS_KEY_ID"}}, nil
	}
	tok := &store.Token{Name: "S", Env: []string{"AWS_SECRET_ACCESS_KEY"},
		Check: &store.CustomCheck{Command: `[ "$AWS_ACCESS_KEY_ID" = AKIAIDEXAMPLE0000 ] && [ -n "$AWS_SECRET_ACCESS_KEY" ]`, With: []string{"AWS_ACCESS_KEY_ID"}}}
	if r := Run(context.Background(), tok, "secretsecretsecret", e); r.Status != "valid" {
		t.Fatalf("got %+v", r)
	}
}

func TestCustomHTTPCheck(t *testing.T) {
	v := "vendor-token-0123456789"
	s := fake(t, "/v1/me", "X-Api-Token", v, 200, nil, `{}`)
	defer s.Close()
	tok := &store.Token{Name: "V", Provider: "custom", Check: &store.CustomCheck{URL: s.URL + "/v1/me", Headers: []string{"X-Api-Token: {{value}}"}}}
	if r := Run(context.Background(), tok, v, env()); r.Status != "valid" {
		t.Fatalf("got %+v", r)
	}
	if r := Run(context.Background(), tok, "nope-nope-nope", env()); r.Status != "invalid" {
		t.Fatalf("got %+v", r)
	}
}

func TestDetect(t *testing.T) {
	for v, want := range map[string]string{
		"ghp_abc": "github", "github_pat_x": "github", "glpat-x": "gitlab", "sk-ant-api03-x": "anthropic",
		"sk-proj-abc": "openai", "AIzaSyA-abcdefghijklmnopqrstuvwxyz01234": "gemini", "random": "",
	} {
		if got := Detect(v); got != want {
			t.Errorf("Detect(%q)=%q want %q", v, got, want)
		}
	}
}

// Installation tokens can't call /user; that must not make them invalid.
func TestGitHubAppToken(t *testing.T) {
	v := "ghs_0123456789abcdefghijklmnopqrstuvwxyz"
	for _, c := range []struct {
		code int
		body string
		want string
	}{{200, `{"total_count":1}`, "valid"}, {403, `{"message":"Resource not accessible by integration"}`, "valid"}, {401, `{"message":"Bad credentials"}`, "invalid"}} {
		s := fake(t, "/installation/repositories", "Authorization", "Bearer "+v, c.code, nil, c.body)
		r := Run(context.Background(), &store.Token{Name: "GH", Provider: "github", APIURL: s.URL}, v, env())
		s.Close()
		if r.Status != c.want {
			t.Errorf("HTTP %d: got %+v", c.code, r)
		}
		noLeak(t, r, v)
	}
}

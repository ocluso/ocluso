package checks

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestProviderTable(t *testing.T) {
	for _, c := range []struct {
		provider, value string
		code            int
		body, status    string
		identity        string
		expires         string
	}{
		{"cloudflare", "x", 200, `{"result":{"id":"i1","status":"active","expires_on":"2027-01-02T00:00:00Z"}}`, "valid", "i1", "2027-01-02"},
		{"cloudflare", "x", 200, `{"result":{"id":"i1","status":"disabled"}}`, "invalid", "", ""},
		{"cloudflare", "cfat_x", 500, ``, "skipped", "", ""},
		{"vercel", "x", 403, `{"error":{"code":"forbidden","invalidToken":true}}`, "invalid", "", ""},
		{"vercel", "x", 200, `{"token":{"name":"ci","expiresAt":1798848000000}}`, "valid", "ci", "2027-01-02"},
		{"slack", "x", 200, `{"ok":true,"user":"bot"}`, "valid", "bot", ""},
		{"slack", "x", 200, `{"ok":false,"error":"token_revoked"}`, "invalid", "", ""},
		{"slack", "x", 200, `{"ok":false,"error":"ratelimited"}`, "error", "", ""},
		{"stripe", "x", 403, `{"error":{"type":"permission_error"}}`, "valid", "", ""},
		{"stripe", "x", 403, `<html>proxy`, "error", "", ""},
		{"stripe", "x", 401, `{}`, "invalid", "", ""},
		{"resend", "x", 401, `{"name":"restricted_api_key"}`, "valid", "", ""},
		{"resend", "x", 400, `{"message":"API key is invalid"}`, "invalid", "", ""},
		{"npm", "x", 404, `{}`, "error", "", ""},
		{"npm", "x", 302, ``, "error", "", ""},
		{"npm", "x", 503, ``, "error", "", ""},
		{"datadog", "x", 403, `{"errors":["Forbidden"]}`, "invalid", "", ""},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(c.code)
			io.WriteString(w, c.body)
		}))
		r := Run(context.Background(), &store.Token{Name: "T", Provider: c.provider, APIURL: s.URL}, c.value, env())
		s.Close()
		got := ""
		if r.ExpiresAt != nil {
			got = r.ExpiresAt.Format("2006-01-02")
		}
		if r.Status != c.status || r.Identity != c.identity || got != c.expires {
			t.Errorf("%s %d %s: got %+v", c.provider, c.code, c.body, r)
		}
	}
}

func TestDetectNewProviders(t *testing.T) {
	for _, c := range [][3]string{
		{"sk-or-v1-0123456789012345678901234567890", "X", "openrouter"}, {"sk-0123456789012345678901234567890123", "X", "openai"},
		{"sk-0123456789012345678901234567890123", "DEEPSEEK_API_KEY", "deepseek"}, {"sk-ant-abc", "X", "anthropic"}, {"npm_abc", "X", "npm"},
		{"AKIAIOSFODNN7EXAMPLE", "X", "aws"}, {"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "AWS_SECRET_ACCESS_KEY", "aws"}, {"ghp_0123456789", "NPM_TOKEN", "github"}, {"glpat-0123456789", "NPM_TOKEN", "gitlab"}, {"0123456789ab", "NPM_TOKEN", "npm"},
		{"re_something_else", "X", ""}, {"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "AWS_SECRET_ACCESS_KEY_PROD", "aws"}, {"whatever1", "X", ""},
	} {
		if got := Detect(c[0], c[1]); got != c[2] {
			t.Errorf("Detect(%s, %s) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

// Compares our AWS signature with the one curl makes for the same request.
func TestAWSSignatureMatchesCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("no curl")
	}
	var got *http.Request
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r }))
	defer s.Close()
	c := AWSCreds{ID: "AKIAIOSFODNN7EXAMPLE", Secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	cmd := exec.Command(curl, "-s", "--aws-sigv4", "aws:amz:us-east-1:sts", "-K", "-", "-d", "Action=GetCallerIdentity&Version=2011-06-15", s.URL+"/")
	cmd.Stdin = strings.NewReader("user = \"" + c.ID + ":" + c.Secret + "\"\n")
	if out, err := cmd.CombinedOutput(); err != nil || got == nil {
		t.Skipf("curl has no --aws-sigv4: %v %s", err, out)
	}
	want := got.Header.Get("Authorization")
	if !strings.Contains(want, "SignedHeaders=host;x-amz-date,") {
		t.Skipf("curl signs other headers: %s", want)
	}
	at, err := time.Parse("20060102T150405Z", got.Header.Get("X-Amz-Date"))
	if err != nil {
		t.Fatal(err)
	}
	AWSIdentity(context.Background(), s.URL, c, Env{HTTP: http.DefaultClient, Now: func() time.Time { return at }})
	if have := got.Header.Get("Authorization"); strings.ReplaceAll(have, " ", "") != strings.ReplaceAll(want, " ", "") {
		t.Errorf("signature differs:\n%s\n%s", have, want)
	}
}

// Sends made-up tokens to the real APIs: OCLUSO_LIVE=1 go test -run Live -v
func TestLiveFakeTokensAreInvalid(t *testing.T) {
	if os.Getenv("OCLUSO_LIVE") == "" {
		t.Skip("set OCLUSO_LIVE=1")
	}
	var b bytes.Buffer
	for _, p := range table {
		if p.Path == "" {
			continue
		}
		v := "0000000000000000000000000000000000000000"
		if len(p.Prefixes) > 0 {
			v = p.Prefixes[0] + v
		}
		r := Run(context.Background(), &store.Token{Name: "T", Provider: p.Name}, v, Env{})
		if r.Status != "invalid" {
			t.Errorf("%s: %+v", p.Name, r)
		}
		b.WriteString(p.Name + " ")
	}
	t.Log("checked:", b.String())
}

// Every check, given an answer with everything in it, reports exactly what
// Capabilities says it does.
func TestCapabilitiesMatchChecks(t *testing.T) {
	const expires = "2027-01-02T00:00:00Z"
	jwtPart := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	for _, p := range table {
		value, hdr, doc := "abcdefghij0123456789", map[string]string{}, map[string]any{}
		set := func(path string, v any) { // a.b.c = v
			m := doc
			keys := strings.Split(path, ".")
			for _, k := range keys[:len(keys)-1] {
				if _, ok := m[k].(map[string]any); !ok {
					m[k] = map[string]any{}
				}
				m = m[k].(map[string]any)
			}
			m[keys[len(keys)-1]] = v
		}
		tok := &store.Token{Name: "T", Provider: p.Name}
		e := env()
		switch p.Name {
		case "github":
			value = "ghp_" + value
			hdr["X-OAuth-Scopes"] = "repo, gist"
			hdr["GitHub-Authentication-Token-Expiration"] = "2027-01-02 00:00:00 UTC"
			set("login", "me")
		case "gitlab":
			doc = map[string]any{"name": "ci", "active": true, "expires_at": "2027-01-02", "scopes": []string{"api"}, "user_id": 7}
		case "aws":
			value = "AKIAIOSFODNN7EXAMPLE"
			set("GetCallerIdentityResponse.GetCallerIdentityResult.Arn", "arn:aws:iam::1:user/me")
			e.Lookup = func(string) (string, *store.Token, error) {
				return "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", &store.Token{Name: "AWS_SECRET_ACCESS_KEY"}, nil
			}
		case "docker": // a token is checked with its username
			tok.Name, value = "DOCKERHUB_TOKEN", "dckr_pat_"+value
			set("access_token", "made")
			e.Lookup = func(n string) (string, *store.Token, error) { return "me", &store.Token{Name: n}, nil }
		case "azure": // a secret with its client ID and tenant
			tok.Name = "AZURE_CLIENT_SECRET"
			set("access_token", "made")
			e.Lookup = func(n string) (string, *store.Token, error) {
				return "00001111-aaaa-2222-bbbb-3333cccc4444", &store.Token{Name: n}, nil
			}
		case "jwt":
			value = jwtPart(map[string]string{"alg": "none"}) + "." + jwtPart(map[string]any{"sub": "me", "iss": "x", "exp": 1798848000}) + ".x"
		case "slack":
			set("ok", true) // these two answer 200 to a bad token too
		case "cloudflare":
			set("result.status", "active")
		case "jfrog":
			value = jwtPart(map[string]string{"alg": "RS256"}) + "." + jwtPart(map[string]any{"sub": "jfac@01h/users/me", "scp": "applied-permissions/user", "exp": 1798848000}) + ".x"
		case "vault":
			value = "hvs." + value
			doc = map[string]any{"data": map[string]any{"display_name": "token-me", "policies": []string{"default", "dev"}, "expire_time": expires, "type": "service"}}
		}
		for _, path := range p.Identity {
			set(path, "me")
		}
		if p.Expiry != "" {
			set(p.Expiry, expires)
		}
		body, _ := json.Marshal(doc)
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for k, v := range hdr {
				w.Header().Set(k, v)
			}
			w.Write(body)
		}))
		tok.APIURL = s.URL
		if p.Name == "custom" {
			tok.Check = &store.CustomCheck{URL: s.URL}
		}
		r := Run(context.Background(), tok, value, e)
		s.Close()
		c := Capabilities(p.Name)
		got := [4]bool{r.Status == "valid", r.Identity != "", len(r.Scopes) > 0, r.ExpiresAt != nil}
		if want := [4]bool{c.Check, c.Identity, c.Scopes, c.Expiry}; got != want {
			t.Errorf("%s: check, identity, scopes, expiry: the check reports %v, Capabilities says %v (%+v)", p.Name, got, want, r)
		}
	}
}

// Exactly the providers Capabilities marks can cancel a key, and each asks
// for it at an address of its own, or names the action (AWS).
func TestCapabilitiesMatchCancel(t *testing.T) {
	for _, p := range table {
		var asked []string
		e := Env{Now: time.Now, HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			b := []byte{}
			if r.Body != nil {
				b, _ = io.ReadAll(r.Body)
			}
			if strings.Trim(r.URL.Path, "/") == "" && !strings.Contains(string(b), "Action=") {
				t.Errorf("%s: %s %s names no action", p.Name, r.Method, r.URL)
			}
			asked = append(asked, r.Method+" "+r.URL.String())
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true,"revoked":true}`))}, nil
		})}}
		value := "abcdefghij0123456789"
		switch p.Name {
		case "github":
			value = "ghp_" + value
		case "aws":
			value = "AKIAIOSFODNN7EXAMPLE"
			e.Lookup = func(string) (string, *store.Token, error) {
				return "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", &store.Token{Name: "AWS_SECRET_ACCESS_KEY"}, nil
			}
		}
		r := Cancel(context.Background(), &store.Token{Name: "K", Provider: p.Name}, value, e)
		if want := Capabilities(p.Name).Cancel; want != (r.Status == "cancelled") || want != (len(asked) == 1) {
			t.Errorf("%s: Capabilities says cancel %v, but Cancel says %+v after asking %q", p.Name, want, r, asked)
		}
	}
}

package checks

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/store"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Each provider gets exactly the request its documentation describes, and no
// answer makes a live key look dead.
func TestCancel(t *testing.T) {
	const key = "abcdefghij0123456789"
	for _, c := range []struct {
		provider, value, want, auth, body string
		code                              int
		answer, status                    string
	}{
		{"github", "ghp_" + key, "POST https://api.github.com/credentials/revoke", "", `{"credentials":["ghp_` + key + `"]}`, 202, "", "cancelled"},
		{"github", "ghp_" + key, "POST https://api.github.com/credentials/revoke", "", `{"credentials":["ghp_` + key + `"]}`, 422, "", "refused"},
		{"gitlab", key, "DELETE https://gitlab.com/api/v4/personal_access_tokens/self", "", "", 204, "", "cancelled"},
		{"gitlab", key, "DELETE https://gitlab.com/api/v4/personal_access_tokens/self", "", "", 401, "", "invalid"},
		{"buildkite", key, "DELETE https://api.buildkite.com/v2/access-token", "Bearer " + key, "", 204, "", "cancelled"},
		{"vercel", key, "DELETE https://api.vercel.com/v3/user/tokens/current", "Bearer " + key, "", 200, "{}", "cancelled"},
		{"vercel", key, "DELETE https://api.vercel.com/v3/user/tokens/current", "Bearer " + key, "", 302, "", "error"},
		{"npm", "npm_" + key, "DELETE https://registry.npmjs.org/-/user/token/npm_" + key, "Bearer npm_" + key, "", 200, "", "cancelled"},
		{"npm", "npm_" + key, "DELETE https://registry.npmjs.org/-/user/token/npm_" + key, "Bearer npm_" + key, "", 403, "", "refused"},
		{"slack", "xoxb-" + key, "POST https://slack.com/api/auth.revoke", "Bearer xoxb-" + key, "", 200, `{"ok":true,"revoked":true}`, "cancelled"},
		{"slack", "xoxb-" + key, "POST https://slack.com/api/auth.revoke", "Bearer xoxb-" + key, "", 200, `{"ok":true,"revoked":false}`, "refused"},
		{"slack", "xoxb-" + key, "POST https://slack.com/api/auth.revoke", "Bearer xoxb-" + key, "", 200, `{"ok":false,"error":"invalid_auth"}`, "invalid"},
	} {
		asked := false
		e := Env{Now: time.Now, HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			asked = true
			b := ""
			if r.Body != nil {
				raw, _ := io.ReadAll(r.Body)
				b = string(raw)
			}
			if got := r.Method + " " + r.URL.String(); got != c.want || r.Header.Get("Authorization") != c.auth || b != c.body {
				t.Errorf("%s: %s, auth %q, body %q", c.provider, got, r.Header.Get("Authorization"), b)
			}
			if c.provider == "gitlab" && r.Header.Get("PRIVATE-TOKEN") != key {
				t.Error("gitlab: no token")
			}
			return &http.Response{StatusCode: c.code, Header: http.Header{"Location": {"https://elsewhere.example"}}, Body: io.NopCloser(strings.NewReader(c.answer))}, nil
		})}}
		r := Cancel(context.Background(), &store.Token{Name: "K", Provider: c.provider}, c.value, e)
		if r.Status != c.status || !asked || strings.Contains(r.Message, key) {
			t.Errorf("%s HTTP %d: %+v, want %s", c.provider, c.code, r, c.status)
		}
	}
}

func TestCancelAWS(t *testing.T) {
	id, secret := "AKIA"+strings.Repeat("A", 16), strings.Repeat("z", 40)
	for _, c := range []struct {
		code           int
		answer, status string
	}{{200, "{}", "cancelled"}, {403, `{"Error":{"Code":"AccessDenied"}}`, "refused"}, {403, `{"Error":{"Code":"InvalidClientTokenId"}}`, "invalid"}, {500, "", "refused"}} {
		e := Env{Now: time.Now, HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			if r.URL.String() != "https://iam.amazonaws.com/" || string(b) != "AccessKeyId="+id+"&Action=UpdateAccessKey&Status=Inactive&Version=2010-05-08" ||
				!strings.Contains(r.Header.Get("Authorization"), "/us-east-1/iam/aws4_request") {
				t.Errorf("%s %s %s", r.URL, b, r.Header.Get("Authorization"))
			}
			return &http.Response{StatusCode: c.code, Body: io.NopCloser(strings.NewReader(c.answer))}, nil
		})}, Lookup: func(n string) (string, *store.Token, error) {
			if n != "AWS_ACCESS_KEY_ID" {
				return "", nil, errors.New("no")
			}
			return id, &store.Token{Name: n}, nil
		}}
		if r := Cancel(context.Background(), &store.Token{Name: "AWS_SECRET_ACCESS_KEY", Provider: "aws"}, secret, e); r.Status != c.status {
			t.Errorf("HTTP %d: %+v, want %s", c.code, r, c.status)
		}
	}
}

func TestCancelsOnlyWhatItCan(t *testing.T) {
	for _, x := range []*store.Token{{Provider: "openai"}, {Provider: "stripe"}, {Provider: "github", APIURL: "https://ghe.example"}, {Provider: "aws", AWSProfile: "p"}, {Provider: "openai", BaseURL: "https://gw.example"}, {}} {
		if Cancels(x) != "" {
			t.Errorf("%+v", x)
		}
	}
	if Cancels(&store.Token{Provider: "gitlab", APIURL: "https://git.example"}) == "" {
		t.Error("a GitLab of your own works too")
	}
}

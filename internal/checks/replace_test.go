package checks

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// answers serves each request from a list, and notes what was asked.
type answers struct {
	t     *testing.T
	asked []string
	reply func(method, path, body string, r *http.Request) (int, string)
}

func (a *answers) env() Env {
	return Env{Now: time.Now, HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		b := ""
		if r.Body != nil {
			raw, _ := io.ReadAll(r.Body)
			b = string(raw)
		}
		a.asked = append(a.asked, r.Method+" "+r.URL.Host+r.URL.RequestURI())
		code, text := a.reply(r.Method, r.URL.Path, b, r)
		return &http.Response{StatusCode: code, Header: http.Header{"Location": {"https://elsewhere.example"}}, Body: io.NopCloser(strings.NewReader(text))}, nil
	})}}
}

// made-up values, built here so that nothing key-shaped stands in the file
func made(prefix string, n int) string {
	return prefix + strings.Repeat("Zq7/", n)[:n]
}

// AWS is asked for a key of the signing user's own, and each refusal says
// what the person can do about it. No message holds a secret.
func TestAWSNewKey(t *testing.T) {
	old := AWSCreds{ID: made("AKIA", 16), Secret: made("", 40)}
	newID, newSecret := made("AKIA", 16)[:19]+"N", made("x", 39)
	for _, c := range []struct {
		code       int
		answer     string
		want, says string
	}{
		{200, `{"CreateAccessKeyResponse":{"CreateAccessKeyResult":{"AccessKey":{"AccessKeyId":"` + newID + `","Status":"Active","SecretAccessKey":"` + newSecret + `"}}}}`, newID, ""},
		{200, `{}`, "", "sent no key"},
		{409, `{"Error":{"Code":"LimitExceeded","Message":"Cannot exceed quota for AccessKeysPerUser: 2"}}`, "", "as many as AWS allows"},
		{403, `{"Error":{"Code":"AccessDenied","Message":"not authorized"}}`, "", "iam:CreateAccessKey"},
		{403, `{"Error":{"Code":"InvalidClientTokenId"}}`, "", "no longer accepts the old key"},
		{500, `{"Error":{"Code":"ServiceFailure"}}`, "", "HTTP 500 ServiceFailure"},
	} {
		a := &answers{t: t, reply: func(method, path, body string, r *http.Request) (int, string) {
			q, _ := url.ParseQuery(body)
			if r.URL.Host != "iam.amazonaws.com" || q.Get("Action") != "CreateAccessKey" || q.Get("UserName") != "" || !strings.Contains(r.Header.Get("Authorization"), "Credential="+old.ID+"/") {
				t.Errorf("asked %s %s %q", method, r.URL, body)
			}
			return c.code, c.answer
		}}
		n, err := AWSNewKey(context.Background(), old, a.env())
		if n.ID != c.want || (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) {
			t.Errorf("HTTP %d: %v, %v; want %q %q", c.code, n.ID != "", err, c.want, c.says)
		}
		if err != nil && (strings.Contains(err.Error(), old.Secret) || strings.Contains(err.Error(), old.ID)) {
			t.Errorf("HTTP %d: the message holds the key: %v", c.code, err)
		}
	}
	if _, err := AWSNewKey(context.Background(), AWSCreds{ID: made("ASIA", 16), Secret: old.Secret, Session: "s"}, Env{}); err == nil {
		t.Error("a temporary key was used to make a key")
	}
	// The old key is switched off by the new one, never deleted by that call.
	a := &answers{t: t, reply: func(method, path, body string, r *http.Request) (int, string) {
		q, _ := url.ParseQuery(body)
		if q.Get("Action") != "UpdateAccessKey" || q.Get("Status") != "Inactive" || q.Get("AccessKeyId") != old.ID || !strings.Contains(r.Header.Get("Authorization"), "Credential="+newID+"/") {
			t.Errorf("asked %q, signed %q", body, r.Header.Get("Authorization"))
		}
		return 200, `{}`
	}}
	if err := AWSKeyOff(context.Background(), AWSCreds{ID: newID, Secret: newSecret}, old.ID, a.env()); err != nil {
		t.Error(err)
	}
	a.reply = func(string, string, string, *http.Request) (int, string) {
		return 403, `{"Error":{"Code":"AccessDenied"}}`
	}
	if err := AWSKeyOff(context.Background(), AWSCreds{ID: newID, Secret: newSecret}, old.ID, a.env()); err == nil || !strings.Contains(err.Error(), "iam:UpdateAccessKey") {
		t.Errorf("no permission: %v", err)
	}
}

// OpenAI lists only the start and end of a key. One match is the key; none,
// or two that look the same, is an error and never a guess.
func TestOpenAIFind(t *testing.T) {
	admin, value := made("sk-admin-", 40), "sk-proj-"+made("", 40)+"WXYZ"
	other := "sk-proj-" + made("b", 40) + "ABCD"
	red := func(v string) string { return v[:11] + "..." + v[len(v)-4:] }
	tok := &store.Token{Name: "OPENAI_API_KEY", Provider: "openai"}
	for _, c := range []struct {
		name  string
		app   []string // redacted values in the second project
		want  string
		says  string
		admin int
	}{
		{"found", []string{red(other), red(value)}, "key_1", "", 200},
		{"stars", []string{"sk-proj-Zq7********WXYZ"}, "key_0", "", 200},
		{"absent", []string{red(other)}, "", "no project of this organization lists the old key", 200},
		{"twice", []string{red(value), red(value)}, "", "2 keys of this organization start and end like the old one", 200},
		{"too little shown", []string{"sk...Z"}, "", "no project", 200},
		{"wrong admin key", nil, "", "does not accept the admin key", 401},
		{"admin key without the right", nil, "", "may not list the projects", 403},
	} {
		a := &answers{t: t, reply: func(method, path, body string, r *http.Request) (int, string) {
			if r.Header.Get("Authorization") != "Bearer "+admin || r.URL.Host != "api.openai.com" || method != "GET" {
				t.Errorf("%s: asked %s %s", c.name, method, r.URL)
			}
			if c.admin != 200 {
				return c.admin, `{"error":{"message":"no"}}`
			}
			switch {
			case path == "/v1/organization/projects" && r.URL.Query().Get("after") == "":
				return 200, `{"data":[{"id":"proj_a"}],"has_more":true,"last_id":"proj_a"}`
			case path == "/v1/organization/projects":
				return 200, `{"data":[{"id":"proj_b"}],"has_more":false,"last_id":"proj_b"}`
			case path == "/v1/organization/projects/proj_a/api_keys":
				return 200, `{"data":[{"id":"key_a","redacted_value":"` + red(other) + `"}],"has_more":false}`
			case path == "/v1/organization/projects/proj_b/api_keys":
				var rows []string
				for i, v := range c.app {
					rows = append(rows, `{"id":"key_`+string(rune('0'+i))+`","redacted_value":"`+v+`","owner":{"type":"user"}}`)
				}
				return 200, `{"data":[` + strings.Join(rows, ",") + `],"has_more":false}`
			}
			return 404, `{}`
		}}
		k, err := OpenAIFind(context.Background(), tok, admin, value, a.env())
		if k.ID != c.want || (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %+v, %v", c.name, k, err)
		}
		if c.want != "" && (k.Project != "proj_b" || k.Owner != "user") {
			t.Errorf("%s: %+v", c.name, k)
		}
		if err != nil && (strings.Contains(err.Error(), admin) || strings.Contains(err.Error(), value)) {
			t.Errorf("%s: the message holds a key: %v", c.name, err)
		}
	}
}

func TestOpenAINewAndDelete(t *testing.T) {
	admin := made("sk-admin-", 40)
	fresh := made("sk-svcacct-", 40)
	tok := &store.Token{Name: "K", Provider: "openai"}
	a := &answers{t: t, reply: func(method, path, body string, r *http.Request) (int, string) {
		if r.Header.Get("Authorization") != "Bearer "+admin {
			t.Errorf("asked without the admin key")
		}
		switch method + " " + path {
		case "POST /v1/organization/projects/proj_b/service_accounts":
			if body != `{"name":"ocluso K"}` {
				t.Errorf("body %q", body)
			}
			return 200, `{"object":"organization.project.service_account","id":"svc_acct_1","role":"member","api_key":{"value":"` + fresh + `","id":"key_n"}}`
		case "DELETE /v1/organization/projects/proj_b/api_keys/key_1":
			return 200, `{"object":"organization.project.api_key.deleted","id":"key_1","deleted":true}`
		}
		return 404, `{}`
	}}
	v, err := OpenAINewKey(context.Background(), tok, admin, "proj_b", "ocluso K", a.env())
	if v != fresh || err != nil {
		t.Errorf("new key: %v %v", v == fresh, err)
	}
	if err := OpenAIDeleteKey(context.Background(), tok, admin, OpenAIKey{Project: "proj_b", ID: "key_1"}, a.env()); err != nil {
		t.Error(err)
	}
	if err := OpenAIDeleteKey(context.Background(), tok, admin, OpenAIKey{Project: "proj_b", ID: "key_2"}, a.env()); err == nil || strings.Contains(err.Error(), admin) {
		t.Errorf("a key that is not there: %v", err)
	}
	a.reply = func(string, string, string, *http.Request) (int, string) { return 200, `{"id":"svc_acct_1"}` }
	if _, err := OpenAINewKey(context.Background(), tok, admin, "proj_b", "n", a.env()); err == nil {
		t.Error("an answer without a key counted as a key")
	}
	// A redirect is never followed with the admin key.
	a.reply = func(string, string, string, *http.Request) (int, string) { return 302, `` }
	if _, err := OpenAINewKey(context.Background(), tok, admin, "proj_b", "n", a.env()); err == nil || len(a.asked) != 5 {
		t.Errorf("redirect: %v, asked %v", err, a.asked)
	}
}

func TestRedactedIs(t *testing.T) {
	v := "sk-proj-" + made("", 30) + "wxyz"
	for red, want := range map[string]bool{
		v[:8] + "..." + v[len(v)-4:]:  true,
		v[:12] + "***" + v[len(v)-3:]: true,
		v[:8] + "…" + v[len(v)-4:]:    true,
		v[:8] + "..." + "abcd":        false,
		"sk-other..." + v[len(v)-4:]:  false,
		v:                             false, // nothing hidden: not a redacted value
		"sk...z":                      false,
		"..." + v[len(v)-4:]:          false,
		v[:8]:                         false,
		"":                            false,
	} {
		if got := redactedIs(red, v); got != want {
			t.Errorf("%q: %v", red, got)
		}
	}
}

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

// e2eOAuth stands in for GitHub (a GitHub App's device flow) or GitLab (an
// OAuth application's), with each one's API for whose a token is. A refresh
// token works once, as at both.
type e2eOAuth struct {
	mu        sync.Mutex
	srv       *httptest.Server
	kind      string
	client    string
	as        string // who signs in
	pat       string // the token the user had
	patScopes []string
	life      int // seconds an access token lasts
	pending   int // polls before the person has signed in
	deny      bool
	noRefresh bool // GitLab gives no refresh token with the device grant
	secret    bool // the application is confidential: it wants a client secret
	installs  int
	scopeSeen string
	refresh   string          // the one refresh token that works
	access    map[string]bool // access tokens that work
	issued    []string
	last      string
	refreshes int
	reused    int
}

func newE2EOAuth(t *testing.T, kind, pat string) *e2eOAuth {
	o := &e2eOAuth{kind: kind, client: "Iv23test" + randomToken("", 8), as: "me", pat: pat, life: 8 * 3600, installs: 1, access: map[string]bool{}}
	o.srv = httptest.NewServer(http.HandlerFunc(o.serve))
	t.Cleanup(o.srv.Close)
	return o
}

func (o *e2eOAuth) issue(w http.ResponseWriter) {
	pa, pr := "ghu_", "ghr_"
	if o.kind == "gitlab" {
		pa, pr = "glo-", "glr-"
	}
	a, r := randomToken(pa, 36), randomToken(pr, 36)
	o.access[a], o.refresh, o.last = true, r, a
	o.issued = append(o.issued, a, r)
	m := map[string]any{"access_token": a, "refresh_token": r, "expires_in": o.life, "token_type": "bearer"}
	if o.noRefresh {
		delete(m, "refresh_token")
	}
	if o.kind == "github" {
		m["refresh_token_expires_in"] = 15897600
		m["scope"] = ""
	}
	json.NewEncoder(w).Encode(m)
}

func (o *e2eOAuth) fail(w http.ResponseWriter, e string) {
	if o.kind == "gitlab" {
		w.WriteHeader(400)
	}
	json.NewEncoder(w).Encode(map[string]string{"error": e})
}

func (o *e2eOAuth) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	r.ParseForm()
	device, token, user := "/login/device/code", "/login/oauth/access_token", "/user"
	if o.kind == "gitlab" {
		device, token, user = "/oauth/authorize_device", "/oauth/token", "/api/v4/user"
	}
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case r.Method == "POST" && r.URL.Path == device:
		if r.PostForm.Get("client_id") != o.client || r.PostForm.Get("client_secret") != "" || o.secret {
			o.fail(w, "invalid_client")
			return
		}
		o.scopeSeen = r.PostForm.Get("scope")
		json.NewEncoder(w).Encode(map[string]any{"device_code": "dev-" + randomToken("", 20), "user_code": "ABCD-1234", "verification_uri": o.srv.URL + "/login/device", "expires_in": 900, "interval": 0})
	case r.Method == "POST" && r.URL.Path == token:
		if r.PostForm.Get("client_id") != o.client || r.PostForm.Get("client_secret") != "" {
			o.fail(w, "invalid_client")
			return
		}
		switch r.PostForm.Get("grant_type") {
		case "urn:ietf:params:oauth:grant-type:device_code":
			if o.deny {
				o.fail(w, "access_denied")
			} else if o.pending > 0 {
				o.pending--
				o.fail(w, "authorization_pending")
			} else {
				o.issue(w)
			}
		case "refresh_token":
			if r.PostForm.Get("refresh_token") != o.refresh || o.refresh == "" {
				o.reused++
				if o.kind == "github" {
					o.fail(w, "bad_refresh_token")
				} else {
					o.fail(w, "invalid_grant")
				}
				return
			}
			o.refreshes++
			o.access = map[string]bool{} // the old access token stops working too
			o.issue(w)
		default:
			o.fail(w, "unsupported_grant_type")
		}
	case r.URL.Path == user:
		if !o.access[bearer] && bearer != o.pat {
			w.WriteHeader(401)
			return
		}
		who := o.as
		if bearer == o.pat {
			who = "me"
			if o.kind == "github" {
				w.Header().Set("X-OAuth-Scopes", "repo, workflow")
			}
		}
		if o.kind == "github" {
			json.NewEncoder(w).Encode(map[string]string{"login": who})
		} else {
			json.NewEncoder(w).Encode(map[string]string{"username": who})
		}
	case r.URL.Path == "/user/installations" && o.access[bearer]:
		json.NewEncoder(w).Encode(map[string]int{"total_count": o.installs})
	case r.URL.Path == "/api/v4/personal_access_tokens/self" && r.Header.Get("PRIVATE-TOKEN") == o.pat:
		json.NewEncoder(w).Encode(map[string]any{"name": "laptop", "active": true, "scopes": o.patScopes, "user_id": 7})
	default:
		w.WriteHeader(404)
	}
}

func (o *e2eOAuth) get() (last string, refreshes, reused int, issued []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.last, o.refreshes, o.reused, append([]string{}, o.issued...)
}

func (o *e2eOAuth) set(f func(o *e2eOAuth)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	f(o)
}

// withKey runs tool through ocluso with key, and the variable WANT; the fake
// tool says whether it got WANT, and leaves what it got for got.
func (x *timedBox) withKey(key, tool, want string, env ...string) string {
	x.t.Helper()
	p := filepath.Join(x.fakebin, tool)
	os.WriteFile(p, []byte("#!/bin/sh\necho \"tok=$"+key+"\"\nprintf %s \"$"+key+"\" > \"$DUMP\"\n[ -n \"$WANT\" ] && [ \"$"+key+"\" = \"$WANT\" ] && echo MATCH\nexit 0\n"), 0o755)
	out, errb, _ := x.run(x.other, "", x.sandbox.env(append(append(append([]string{}, x.env...), env...), "WANT="+want, "DUMP="+filepath.Join(x.conf, "dump-"+tool))...), twBin, "run", "-t", key, "--", tool, "pr", "list")
	return out + errb
}

func (x *timedBox) got(tool string) string {
	b, _ := os.ReadFile(filepath.Join(x.conf, "dump-"+tool))
	return string(b)
}

func TestSignInGitHub(t *testing.T) {
	x, _, _ := newTimedBox(t)
	x.person("yes")
	pat := randomToken("ghp_", 36)
	gh := newE2EOAuth(t, "github", pat)
	gh.life = 600 // less than ocluso keeps one for: each use refreshes
	out, code := x.typed(pat, "add", "GITHUB_TOKEN", "--for", "gh", "--api-url", gh.srv.URL)
	must(t, code == 0 && !strings.Contains(out, "8 hours") && x.askToPush("GITHUB_TOKEN"), "add, without an app: %s", out)
	out, code = x.do("", "edit", "GITHUB_TOKEN", "--short-lived")
	must(t, code != 0 && strings.Contains(out, "sign-in-app"), "no app, yet turned on: %s", out)

	// Naming the app: not for agents, and only an https address (or this machine).
	out, code = x.agent("sign-in-app", "github", gh.client, "--host", gh.srv.URL)
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "an agent named the app: %s", out)
	out, code = x.do("", "sign-in-app", "github", gh.client, "--host", "http://github.example")
	must(t, code != 0, "http: %s", out)
	out, code = x.do("", "sign-in-app", "github", gh.client, "--name", "ocluso-test", "--host", gh.srv.URL)
	must(t, code == 0 && strings.Contains(out, "ocluso-test"), "%s", out)
	out, _ = x.do("", "sign-in-app")
	must(t, strings.Contains(out, "GitHub, yours: ocluso-test"), "the list: %s", out)
	out, _ = x.do("", "report")
	must(t, strings.Contains(out, "Could be short-lived") && strings.Contains(out, "GITHUB_TOKEN"), "report: %s", out)
	js, _ := x.do("", "report", "--json")
	must(t, strings.Contains(js, `{"name":"GITHUB_TOKEN","provider":"github","command":"ocluso edit GITHUB_TOKEN --short-lived"}`), "report --json: %s", js)

	// Only a person signs in, and only as the token's own account.
	out, code = x.agent("edit", "GITHUB_TOKEN", "--short-lived")
	must(t, code != 0 && x.gives("GITHUB_TOKEN", pat), "an agent signed in: %s", out)
	gh.set(func(o *e2eOAuth) { o.as, o.pending = "someone", 2 })
	out, code = x.do("", "edit", "GITHUB_TOKEN", "--short-lived")
	must(t, code != 0 && strings.Contains(out, "you signed in as someone, but GITHUB_TOKEN is me's") && strings.Contains(out, "nothing was changed"), "another account: %s", out)
	must(t, x.gives("GITHUB_TOKEN", pat), "the token went after a refused sign-in")
	gh.set(func(o *e2eOAuth) { o.deny = true })
	out, code = x.do("", "edit", "GITHUB_TOKEN", "--short-lived")
	must(t, code != 0 && strings.Contains(out, "turned down") && x.gives("GITHUB_TOKEN", pat), "denied: %s", out)

	gh.set(func(o *e2eOAuth) { o.as, o.deny, o.pending, o.installs = "me", false, 3, 0 })
	out, code = x.do("", "edit", "GITHUB_TOKEN", "--short-lived")
	must(t, code == 0, "sign-in: %s", out)
	must(t, strings.Contains(out, "open "+gh.srv.URL+"/login/device and type the code ABCD-1234") && strings.Contains(out, "through ocluso-test"), "where to sign in: %s", out)
	must(t, strings.Contains(out, "Signed in to GitHub as me") && strings.Contains(out, "still works at GitHub until you delete it"), "after: %s", out)
	must(t, strings.Contains(out, gh.srv.URL+"/apps/ocluso-test/installations/new"), "not installed, and not said: %s", out)
	must(t, strings.Contains(out, "ends after 8 hours") && strings.Contains(out, "GitHub rules still decide"), "what guards it: %s", out)
	must(t, x.askToPush("GITHUB_TOKEN") && !x.stored("ocluso-touch-id", "GITHUB_TOKEN"), "it lost GitHub's rules, or asks every hour")
	must(t, gh.scopeSeen == "offline_access", "scope: %q", gh.scopeSeen)
	js, _ = x.do("", "list", "--json")
	must(t, strings.Contains(js, `"sign_in": "github"`) && strings.Contains(js, `"expires_at": "2027-`), "list: %s", js)
	must(t, !x.gives("GITHUB_TOKEN", pat), "commands still get the old token")

	// The sealed sign-in holds no token in the open.
	sealed, err := os.ReadFile(filepath.Join(x.conf, "signin", "GITHUB_TOKEN.json"))
	must(t, err == nil, "no sign-in kept: %v", err)
	_, _, _, issued := gh.get()
	for _, v := range append(issued, pat) {
		must(t, !strings.Contains(string(sealed), v), "a token in the sign-in file")
	}

	// Each use: a fresh key (this one lasts 10 minutes), from the newest refresh token.
	_, n0, _, _ := gh.get()
	for i := 0; i < 2; i++ {
		before, _, _, _ := gh.get()
		o := x.withKey("GITHUB_TOKEN", "gh", before)
		last, n, reused, _ := gh.get()
		must(t, strings.Contains(o, "tok=[REDACTED") && !strings.Contains(o, "MATCH") && n == n0+2*i+1 && reused == 0, "use %d: %d %d %s", i, n, reused, o)
		must(t, x.got("gh") == last, "use %d is not GitHub's newest key", i)
		o = x.withKey("GITHUB_TOKEN", "gh", "")
	}
	// Side by side, one at a time: no refresh token is used twice.
	var wg sync.WaitGroup
	outs := make([]string, 5)
	for i := range outs {
		wg.Add(1)
		go func(i int) { defer wg.Done(); outs[i] = x.withKey("GITHUB_TOKEN", "gh", "", claude1...) }(i)
	}
	wg.Wait()
	_, _, reused, _ := gh.get()
	for _, o := range outs {
		must(t, strings.Contains(o, "tok=[REDACTED"), "side by side: %s", o)
	}
	must(t, reused == 0, "a refresh token was used twice: %d", reused)

	out, code = x.do("", "check", "GITHUB_TOKEN")
	must(t, code == 0 && strings.Contains(out, "signed in") && strings.Contains(out, "me"), "check: %s", out)

	// GitHub took the sign-in back: the command gets nothing, and is told what to do.
	gh.set(func(o *e2eOAuth) { o.refresh = "" })
	o := x.withKey("GITHUB_TOKEN", "gh", "")
	must(t, !strings.Contains(o, "tok=[REDACTED") && strings.Contains(o, "no longer accepts the sign-in") && strings.Contains(o, "ocluso edit GITHUB_TOKEN --short-lived"), "after GitHub took it back: %s", o)

	// Signing in again; keys that last 8 hours are used again.
	gh.set(func(o *e2eOAuth) { o.life, o.installs = 8*3600, 1 })
	out, code = x.do("", "edit", "GITHUB_TOKEN", "--short-lived")
	must(t, code == 0 && strings.Contains(out, "as me") && !strings.Contains(out, "installations/new"), "again: %s", out)
	last, n, _, _ := gh.get()
	for i := 0; i < 2; i++ {
		o = x.withKey("GITHUB_TOKEN", "gh", last)
		must(t, strings.Contains(o, "MATCH"), "not the same key: %s", o)
	}
	_, n2, _, _ := gh.get()
	must(t, n2 == n, "refreshed a key with hours left")

	out, code = x.do("", "edit", "GITHUB_TOKEN", "--no-short-lived")
	must(t, code != 0 && strings.Contains(out, "can't go back"), "%s", out)
	out, code = x.do("", "rotate", "GITHUB_TOKEN")
	must(t, code != 0 && strings.Contains(out, "sign in again"), "%s", out)

	log, _ := os.ReadFile(filepath.Join(x.conf, "audit.log"))
	must(t, strings.Contains(string(log), `"event":"mint"`) && strings.Contains(string(log), `"via":"github"`) && strings.Contains(string(log), "signed in to GitHub as me"), "log: %s", log)
	_, _, _, issued = gh.get()
	for _, v := range append(issued, pat) {
		must(t, !strings.Contains(string(log), v), "a value in the log")
	}

	out, code = x.do("", "rm", "GITHUB_TOKEN", "--yes")
	must(t, code == 0 && strings.Contains(out, gh.srv.URL+"/settings/apps/authorizations"), "rm: %s", out)
	_, err = os.Stat(filepath.Join(x.conf, "signin", "GITHUB_TOKEN.json"))
	must(t, os.IsNotExist(err), "the sign-in stayed: %v", err)
}

func TestSignInGitLab(t *testing.T) {
	x, _, _ := newTimedBox(t)
	x.person("yes")
	pat := randomToken("glpat-", 20)
	gl := newE2EOAuth(t, "gitlab", pat)
	gl.patScopes = []string{"read_api", "read_repository", "self_rotate"}
	out, code := x.do("", "sign-in-app", "gitlab", gl.client, "--host", gl.srv.URL)
	must(t, code == 0, "%s", out)
	out, code = x.do(pat, "add", "GITLAB_TOKEN", "--for", "glab", "--api-url", gl.srv.URL)
	must(t, code == 0 && strings.Contains(out, "GitLab can give commands keys that end after 2 hours") && strings.Contains(out, "ocluso edit GITLAB_TOKEN --short-lived"), "the offer: %s", out)
	must(t, len(x.prompts()) == 0, "add asked")

	// What isn't known about a real GitLab says so, and changes nothing.
	gl.set(func(o *e2eOAuth) { o.secret = true })
	out, code = x.do("", "edit", "GITLAB_TOKEN", "--short-lived")
	must(t, code != 0 && strings.Contains(out, "untick Confidential") && x.gives("GITLAB_TOKEN", pat), "a confidential application: %s", out)
	gl.set(func(o *e2eOAuth) { o.secret, o.noRefresh = false, true })
	out, code = x.do("", "edit", "GITLAB_TOKEN", "--short-lived")
	must(t, code != 0 && strings.Contains(out, "GitLab gave no refresh token") && strings.Contains(out, "nothing was changed") && x.gives("GITLAB_TOKEN", pat), "no refresh token: %s", out)
	x.prompts()

	gl.set(func(o *e2eOAuth) { o.pending, o.life, o.noRefresh = 1, 60, false }) // keys for a minute: each use refreshes
	out, code = x.do("", "edit", "GITLAB_TOKEN", "--short-lived")
	must(t, code == 0 && strings.Contains(out, "Signed in to GitLab as me") && strings.Contains(out, "ends after 2 hours"), "sign-in: %d %s", code, out)
	must(t, gl.scopeSeen == "read_api read_repository", "the sign-in's rights are not the token's: %q", gl.scopeSeen)
	must(t, strings.Contains(out, "asks for Touch ID from now on") && x.stored("ocluso-touch-id", "GITLAB_TOKEN"), "not behind Touch ID: %s", out)
	x.prompts()

	o := x.withKey("GITLAB_TOKEN", "glab", "")
	_, n, _, _ := gl.get()
	must(t, strings.Contains(o, "tok=[REDACTED") && n == 1 && len(x.prompts()) == 1, "use: %d %s", n, o)

	// Where refreshes go is what the sign-in says, not tokens.json.
	other := newE2EOAuth(t, "gitlab", "")
	tf := filepath.Join(x.conf, "tokens.json")
	b, _ := os.ReadFile(tf)
	must(t, strings.Contains(string(b), gl.srv.URL), "no address in tokens.json")
	os.WriteFile(tf, []byte(strings.ReplaceAll(string(b), gl.srv.URL, other.srv.URL)), 0o600)
	last, _, _, _ := gl.get()
	o = x.withKey("GITLAB_TOKEN", "glab", "")
	_, n, reused, _ := gl.get()
	_, n2, reused2, _ := other.get()
	must(t, n == 2 && reused == 0 && n2 == 0 && reused2 == 0 && strings.Contains(o, "tok=[REDACTED"), "after tokens.json changed: %d %d %s", n, n2, o)
	_ = last

	out, code = x.do("", "check", "GITLAB_TOKEN")
	must(t, strings.Contains(out, "signed in"), "check: %d %s", code, out)
	log, _ := os.ReadFile(filepath.Join(x.conf, "audit.log"))
	_, _, _, issued := gl.get()
	for _, v := range append(issued, pat) {
		must(t, !strings.Contains(string(log), v), "a value in the log")
	}
}

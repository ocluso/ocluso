package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestSignInSeal(t *testing.T) {
	t.Setenv("OCLUSO_HOME", t.TempDir())
	key := newSignInKey()
	s := signInState{Kind: "github", Web: "https://github.com", Refresh: "ghr_secret", Access: "ghu_secret"}
	if err := writeSignIn("GH", key, s); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(signInPath("GH"))
	if strings.Contains(string(b), "ghr_secret") || strings.Contains(string(b), "ghu_secret") || strings.Contains(string(b), "github.com") {
		t.Fatalf("in the open: %s", b)
	}
	if got, err := readSignIn("GH", key); err != nil || got.Refresh != "ghr_secret" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := readSignIn("GH", newSignInKey()); err == nil {
		t.Fatal("opened with another key")
	}
	os.WriteFile(signInPath("OTHER"), b, 0o600) // one key's file for another's
	if _, err := readSignIn("OTHER", key); err == nil {
		t.Fatal("a file opened under another name")
	}
	if _, err := readSignIn("NONE", key); !errors.Is(err, errNoSignIn) {
		t.Fatalf("%v", err)
	}
}

func TestSignInWeb(t *testing.T) {
	for _, c := range []struct{ kind, url, web, api string }{
		{"github", "", "https://github.com", "https://api.github.com"},
		{"github", "https://api.github.com/", "https://github.com", "https://api.github.com"},
		{"github", "https://ghe.example/api/v3", "https://ghe.example", "https://ghe.example/api/v3"},
		{"gitlab", "", "https://gitlab.com", "https://gitlab.com"},
		{"gitlab", "https://git.example/api/v4", "https://git.example", "https://git.example"},
		{"gitlab", "https://git.example", "https://git.example", "https://git.example"},
	} {
		web, api := signInWeb(c.kind, &store.Token{APIURL: c.url})
		if web != c.web || api != c.api {
			t.Errorf("%s %q: %s %s", c.kind, c.url, web, api)
		}
	}
	for host, ok := range map[string]bool{"gitlab.example.com": true, "https://ghe.example/": true, "http://ghe.example": false, "http://127.0.0.1:8080": true, "https://u:p@x.example": false, "https://x.example/?a=1": false} {
		if _, err := signInHost("gitlab", host); (err == nil) != ok {
			t.Errorf("%s: %v", host, err)
		}
	}
}

func TestSignInKind(t *testing.T) {
	f := &store.File{}
	gh := &store.Token{Name: "GITHUB_TOKEN", Provider: "github"}
	if signInKind(f, gh) != "" {
		t.Fatal("offered without an app")
	}
	f.Settings.SignInApps = map[string]store.SignInApp{"https://github.com": {Kind: "github", ClientID: "Iv1.x"}, "https://git.example": {Kind: "gitlab", ClientID: "abc"}}
	for _, c := range []struct {
		t    *store.Token
		want string
	}{
		{gh, "github"},
		{&store.Token{Provider: "github", Login: loginGH}, "github"},
		{&store.Token{Provider: "github", Login: loginNPM}, ""},
		{&store.Token{Provider: "github", StandIn: true}, ""},
		{&store.Token{Provider: "github", From: "op://x"}, ""},
		{&store.Token{Provider: "github", APIURL: "https://ghe.example/api/v3"}, ""}, // no app there
		{&store.Token{Provider: "gitlab"}, ""},
		{&store.Token{Provider: "gitlab", APIURL: "https://git.example/api/v4"}, "gitlab"},
		{&store.Token{Provider: "openai", SignIn: "github"}, "github"},
	} {
		if got := signInKind(f, c.t); got != c.want {
			t.Errorf("%+v: %q", c.t, got)
		}
	}
	if shortKind(f, gh) != "github" || checkShort(f, &store.Token{Provider: "github", ShortLived: true}) == nil {
		t.Fatal("short-lived without a sign-in")
	}
}

// signInServer answers a device flow: pending once, slow_down once, then the
// tokens; and refreshes, once per refresh token.
func signInServer(t *testing.T, kind string) (*httptest.Server, *[]string) {
	var seen []string
	polls, live := 0, "r1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		seen = append(seen, r.URL.Path+" "+r.PostForm.Get("grant_type"))
		if r.PostForm.Get("client_secret") != "" {
			t.Errorf("a client secret was sent")
		}
		bad := func(e string) {
			if kind == "gitlab" {
				w.WriteHeader(400)
			}
			json.NewEncoder(w).Encode(map[string]any{"error": e, "interval": 0})
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/code") || strings.HasSuffix(r.URL.Path, "/authorize_device"):
			json.NewEncoder(w).Encode(map[string]any{"device_code": "d", "user_code": "U-1", "verification_uri": "https://x/device", "expires_in": 5, "interval": 0})
		case r.PostForm.Get("grant_type") == "refresh_token":
			if r.PostForm.Get("refresh_token") != live {
				if kind == "github" {
					bad("bad_refresh_token")
				} else {
					bad("invalid_grant")
				}
				return
			}
			live = live + "x"
			json.NewEncoder(w).Encode(map[string]any{"access_token": "a-" + live, "refresh_token": live, "expires_in": 7200})
		default:
			polls++
			switch polls {
			case 1:
				bad("authorization_pending")
			case 2:
				bad("slow_down")
			default:
				m := map[string]any{"access_token": "a1", "refresh_token": "r1", "expires_in": 28800}
				if kind == "github" {
					m["refresh_token_expires_in"] = 15897600
				}
				json.NewEncoder(w).Encode(m)
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func TestDeviceSignInAndRefresh(t *testing.T) {
	defer func(p, d time.Duration) { signInPoll, slowDown = p, d }(signInPoll, slowDown)
	signInPoll, slowDown = time.Millisecond, 10*time.Millisecond
	for _, kind := range []string{"github", "gitlab"} {
		srv, seen := signInServer(t, kind)
		a := &App{Now: time.Now, HTTP: srv.Client()}
		s := signInState{Kind: kind, Web: srv.URL, ClientID: "c", Scope: "api"}
		said := ""
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := a.deviceSignIn(ctx, &s, func(uri, code string, d time.Duration) { said = uri + " " + code })
		cancel()
		if err != nil || s.Access != "a1" || s.Refresh != "r1" || said != "https://x/device U-1" {
			t.Fatalf("%s: %v %+v %q", kind, err, s, said)
		}
		if kind == "github" && s.RefreshUntil.IsZero() || kind == "gitlab" && !s.RefreshUntil.IsZero() {
			t.Fatalf("%s: refresh until %v", kind, s.RefreshUntil)
		}
		old := s
		if err := a.refreshSignIn(context.Background(), &s); err != nil || s.Refresh != "r1x" || s.Access != "a-r1x" {
			t.Fatalf("%s refresh: %v %+v", kind, err, s)
		}
		if err := a.refreshSignIn(context.Background(), &old); !errors.Is(err, errSignInEnded) {
			t.Fatalf("%s: a used refresh token: %v", kind, err)
		}
		if len(*seen) < 5 {
			t.Fatalf("%v", *seen)
		}
	}
}

func TestSignInFill(t *testing.T) {
	gl := signInState{Kind: "gitlab"}
	if err := gl.fill(tokenAnswer{Access: "x", ExpiresIn: 7200}, time.Now()); err == nil || !strings.Contains(err.Error(), "GitLab gave no refresh token") {
		t.Fatalf("GitLab without a refresh token: %v", err)
	}
	if p := deviceProblem("gitlab", "invalid_client"); !strings.Contains(p, "untick Confidential") {
		t.Fatalf("GitLab wanting a secret: %s", p)
	}
	var s signInState
	if err := s.fill(tokenAnswer{Access: "ghu_x", ExpiresIn: 0}, time.Now()); err == nil || !strings.Contains(err.Error(), "don't end") {
		t.Fatalf("a key that doesn't end: %v", err)
	}
	if err := s.fill(tokenAnswer{Access: "ghu_x", Refresh: "ghr_x", ExpiresIn: 28800}, time.Now()); err != nil || s.Until.IsZero() {
		t.Fatal(err)
	}
}

func TestSignInKeyRefreshes(t *testing.T) {
	t.Setenv("OCLUSO_HOME", t.TempDir())
	srv, _ := signInServer(t, "gitlab")
	now := time.Now()
	a := &App{Now: func() time.Time { return now }, HTTP: srv.Client(), Stdout: &strings.Builder{}, Stderr: &strings.Builder{}}
	key := newSignInKey()
	tok := &store.Token{Name: "GL", SignIn: "gitlab"}
	writeSignIn("GL", key, signInState{Kind: "gitlab", Web: srv.URL, API: srv.URL, ClientID: "c", Refresh: "r1", Access: "a1", Until: now.Add(time.Hour)})
	if v, _, err := a.signInKey(tok, key); err != nil || v != "a1" {
		t.Fatalf("with an hour left: %q %v", v, err)
	}
	now = now.Add(50 * time.Minute)
	if v, _, err := a.signInKey(tok, key); err != nil || v != "a-r1x" {
		t.Fatalf("with 10 minutes left: %q %v", v, err)
	}
	if s, _ := readSignIn("GL", key); s.Refresh != "r1x" {
		t.Fatalf("the new refresh token wasn't kept: %+v", s)
	}
	if _, _, err := a.signInKey(tok, "glpat-old"); err == nil || !strings.Contains(err.Error(), "Sign in again") {
		t.Fatalf("a token for a value: %v", err)
	}
}

// A save that fails after a refresh is tried again, and the key still goes out.
func TestSignInKeepsRefresh(t *testing.T) {
	t.Setenv("OCLUSO_HOME", t.TempDir())
	defer func(f func(string, string, signInState) error) { writeSignInFn = f }(writeSignInFn)
	srv, _ := signInServer(t, "gitlab")
	now := time.Now()
	errs := &strings.Builder{}
	a := &App{Now: func() time.Time { return now }, HTTP: srv.Client(), Stdout: &strings.Builder{}, Stderr: errs}
	key := newSignInKey()
	tok := &store.Token{Name: "GL", SignIn: "gitlab"}
	writeSignIn("GL", key, signInState{Kind: "gitlab", Web: srv.URL, API: srv.URL, ClientID: "c", Refresh: "r1", Access: "a1", Until: now.Add(time.Minute)})
	fails := 2
	writeSignInFn = func(n, k string, s signInState) error {
		if fails > 0 {
			fails--
			return errors.New("disk full")
		}
		return writeSignIn(n, k, s)
	}
	if v, _, err := a.signInKey(tok, key); err != nil || v != "a-r1x" {
		t.Fatalf("%q %v", v, err)
	}
	if s, _ := readSignIn("GL", key); s.Refresh != "r1x" || errs.Len() != 0 {
		t.Fatalf("not kept after two failures: %+v %s", s, errs)
	}
	now = now.Add(3 * time.Hour)
	writeSignInFn = func(string, string, signInState) error { return errors.New("disk full") }
	if v, _, err := a.signInKey(tok, key); err != nil || v != "a-r1xx" || !strings.Contains(errs.String(), "could not be saved") {
		t.Fatalf("a save that never works: %q %v %s", v, err, errs)
	}
}

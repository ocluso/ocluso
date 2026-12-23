package cli

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Keys from a sign-in, for GitHub and GitLab. The person signs in once in the
// browser (the OAuth device flow, which needs no client secret), and ocluso
// keeps what the sign-in gave: a refresh token. Commands get the access token
// made from it, which ends by itself:
//
//	GitHub  through a GitHub App: user access tokens (ghu_) end after 8
//	        hours, the refresh token (ghr_) after 6 months, and each refresh
//	        gives a new one of both.
//	        https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app
//	GitLab  through an OAuth application: access tokens end after 2 hours,
//	        and each refresh gives a new refresh token. GitLab 17.3 or later.
//	        https://docs.gitlab.com/api/oauth2/
//
// A refresh token works once. If two windows each held a copy, the first to
// use it would leave the other with a dead one, so it is not the key's value.
// The value is a random key that opens the sign-in, which ocluso keeps in a
// file of its own, sealed with that key: the refresh token, the access token
// made last, and the address and app they are for. Every terminal and agent
// uses the same file, one at a time, and the value is behind whatever guards
// the key (Touch ID, GitHub's rules), so a program that can't get the key
// can't have ocluso make one either.

// Addresses in test builds only, and where people sign in by default.
var (
	githubWeb  = func() string { return "https://github.com" }
	gitlabWeb  = func() string { return "https://gitlab.com" }
	signInPoll = time.Second     // the least time between two asks while a person signs in
	slowDown   = 5 * time.Second // what slow_down adds to it (RFC 8628)
)

// signInBuiltIn are ocluso's own apps, by the address people sign in at. A
// client ID is no secret. Empty until the apps are registered: until then
// `ocluso sign-in-app` names one.
var signInBuiltIn = map[string]store.SignInApp{}

var signInLabel = map[string]string{"github": "GitHub", "gitlab": "GitLab"}

// signInLife is how long the keys commands get last, in words.
var signInLife = map[string]string{"github": "8 hours", "gitlab": "2 hours"}

const signInPrefix = "ocluso-signin-"

// signInWeb is where people sign in for t, and where its API is.
func signInWeb(kind string, t *store.Token) (web, api string) {
	u := strings.TrimRight(t.APIURL, "/")
	switch kind {
	case "github":
		switch {
		case u == "" || u == strings.TrimRight(checks.DefaultAPI("github"), "/"):
			return githubWeb(), githubAPI()
		case strings.HasSuffix(u, "/api/v3"): // GitHub Enterprise Server
			return strings.TrimSuffix(u, "/api/v3"), u
		}
		return u, u
	case "gitlab":
		if u == "" || u == strings.TrimRight(checks.DefaultAPI("gitlab"), "/") {
			return gitlabWeb(), gitlabWeb()
		}
		return strings.TrimSuffix(u, "/api/v4"), strings.TrimSuffix(u, "/api/v4")
	}
	return "", ""
}

// signInApp is the app a sign-in for t goes through, if there is one.
func signInApp(f *store.File, kind string, t *store.Token) (store.SignInApp, bool) {
	web, _ := signInWeb(kind, t)
	if f != nil {
		if a, ok := f.Settings.SignInApps[web]; ok && a.Kind == kind && a.ClientID != "" {
			return a, true
		}
	}
	a, ok := signInBuiltIn[web]
	return a, ok && a.Kind == kind && a.ClientID != ""
}

// signInKind is "github" or "gitlab" if commands could get keys from a
// sign-in in place of t, which is a token of that provider today.
func signInKind(f *store.File, t *store.Token) string {
	if t == nil {
		return ""
	}
	if t.SignIn != "" {
		return t.SignIn
	}
	if t.AWSProfile != "" || t.From != "" || t.KeyFile != nil || t.StandIn || t.Kube != nil {
		return ""
	}
	kind := ""
	switch {
	case t.Provider == "github" && (t.Login == "" || t.Login == loginGH):
		kind = "github"
	case t.Provider == "gitlab" && t.Login == "":
		kind = "gitlab"
	}
	if _, ok := signInApp(f, kind, t); kind == "" || !ok {
		return ""
	}
	return kind
}

// signInState is what a sign-in gave. It is kept sealed (signInPath).
type signInState struct {
	Kind         string    `json:"kind"`
	Web          string    `json:"web"` // where it was made: refreshes go there, whatever tokens.json says now
	API          string    `json:"api"`
	ClientID     string    `json:"client_id"`
	Who          string    `json:"who,omitempty"` // the account
	Scope        string    `json:"scope,omitempty"`
	Refresh      string    `json:"refresh"`
	RefreshUntil time.Time `json:"refresh_until,omitzero"`
	Access       string    `json:"access,omitempty"`
	Until        time.Time `json:"until,omitzero"`
}

func signInPath(name string) string {
	return filepath.Join(config.Dir(), "signin", filepath.Base(name)+".json")
}

func newSignInKey() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return signInPrefix + hex.EncodeToString(b)
}

// signInSeal is the sealed file for name: AES-GCM, with a key made from the
// key's value, and the key's name bound in so that one file can't stand in
// for another.
type signInSeal struct {
	V     int    `json:"v"`
	Nonce string `json:"nonce"`
	Box   string `json:"box"`
}

func signInAEAD(key string) (cipher.AEAD, error) {
	h := sha256.Sum256([]byte("ocluso sign-in\x00" + key))
	b, err := aes.NewCipher(h[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func writeSignIn(name, key string, s signInState) error {
	g, err := signInAEAD(key)
	if err != nil {
		return err
	}
	plain, _ := json.Marshal(s)
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	b, _ := json.Marshal(signInSeal{1, base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(g.Seal(nil, nonce, plain, []byte(name)))})
	p := signInPath(name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

var errNoSignIn = errors.New("ocluso has no sign-in for it")

func readSignIn(name, key string) (signInState, error) {
	var s signInState
	b, err := os.ReadFile(signInPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return s, errNoSignIn
	}
	if err != nil {
		return s, err
	}
	var sealed signInSeal
	if json.Unmarshal(b, &sealed) != nil || sealed.V != 1 {
		return s, errors.New("its sign-in can't be read")
	}
	nonce, err1 := base64.StdEncoding.DecodeString(sealed.Nonce)
	box, err2 := base64.StdEncoding.DecodeString(sealed.Box)
	g, err3 := signInAEAD(key)
	if err1 != nil || err2 != nil || err3 != nil || len(nonce) != g.NonceSize() {
		return s, errors.New("its sign-in can't be read")
	}
	plain, err := g.Open(nil, nonce, box, []byte(name))
	if err != nil {
		return s, errors.New("its sign-in doesn't open with its value: it was changed, or belongs to another key")
	}
	return s, json.Unmarshal(plain, &s)
}

// lockSignIn keeps other ocluso commands from using name's sign-in until the
// returned func is called: a refresh token works only once.
func lockSignIn(name string) (func(), error) {
	p := signInPath(name) + ".lock"
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for end := time.Now().Add(90 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
			return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
		}
		if time.Now().After(end) {
			f.Close()
			return nil, errors.New("another ocluso command has been using its sign-in for 90 seconds")
		}
	}
}

// writeSignInFn is writeSignIn; tests make it fail.
var writeSignInFn = writeSignIn

// keepSignIn saves s, trying again a few times: a refresh token that is lost
// can't be had again without a new sign-in.
func keepSignIn(name, key string, s signInState) (err error) {
	for _, wait := range []time.Duration{0, 100 * time.Millisecond, 500 * time.Millisecond, 2 * time.Second} {
		time.Sleep(wait)
		if err = writeSignInFn(name, key, s); err == nil {
			return nil
		}
	}
	return err
}

func removeSignIn(name string) {
	os.Remove(signInPath(name))
	os.Remove(signInPath(name) + ".lock")
}

// --- talking to GitHub and GitLab ----------------------------------------------

type deviceStart struct {
	DeviceCode string `json:"device_code"`
	UserCode   string `json:"user_code"`
	URI        string `json:"verification_uri"`
	ExpiresIn  int    `json:"expires_in"`
	Interval   int    `json:"interval"`
	Error      string `json:"error"`
}

type tokenAnswer struct {
	Access    string `json:"access_token"`
	Refresh   string `json:"refresh_token"`
	ExpiresIn int    `json:"expires_in"`
	RefreshIn int    `json:"refresh_token_expires_in"` // GitHub's
	Scope     string `json:"scope"`
	Error     string `json:"error"`
	Desc      string `json:"error_description"`
	Interval  int    `json:"interval"`
}

func signInURLs(kind, web string) (device, token string) {
	if kind == "github" {
		return web + "/login/device/code", web + "/login/oauth/access_token"
	}
	return web + "/oauth/authorize_device", web + "/oauth/token"
}

// postForm sends v to u and reads JSON back into out. GitHub answers errors of
// the device flow with 200 and an error field, GitLab with 400 and the same.
func postForm(ctx context.Context, h *http.Client, u string, v url.Values, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(v.Encode()))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	code, body, err := send(h, req)
	if err != nil {
		return 0, errors.New("could not reach " + hostOf(u))
	}
	if json.Unmarshal(body, out) != nil {
		return code, fmt.Errorf("%s answered %d without JSON", hostOf(u), code)
	}
	return code, nil
}

func hostOf(u string) string {
	if p, err := url.Parse(u); err == nil && p.Host != "" {
		return p.Host
	}
	return "the server"
}

// fill puts a's tokens into s.
func (s *signInState) fill(a tokenAnswer, now time.Time) error {
	if a.Access == "" {
		return errors.New("no access token in the answer")
	}
	switch {
	case s.Kind == "gitlab" && a.Refresh == "":
		return errors.New("GitLab gave no refresh token with the sign-in, so ocluso could make no key after this one ends. ocluso can't use this sign-in. Please tell the ocluso project which GitLab version this is")
	case a.Refresh == "" || a.ExpiresIn <= 0:
		return errors.New("the app gives keys that don't end. In the app's settings, turn on that user tokens expire, then sign in again")
	}
	s.Access, s.Refresh = a.Access, a.Refresh
	s.Until = now.Add(time.Duration(a.ExpiresIn) * time.Second)
	s.RefreshUntil = time.Time{}
	if a.RefreshIn > 0 {
		s.RefreshUntil = now.Add(time.Duration(a.RefreshIn) * time.Second)
	}
	return nil
}

// deviceSignIn has the person sign in at the provider and returns what that
// gave. say tells them where, and the code to type.
func (a *App) deviceSignIn(ctx context.Context, s *signInState, say func(uri, code string, d time.Duration)) error {
	device, tokenURL := signInURLs(s.Kind, s.Web)
	v := url.Values{"client_id": {s.ClientID}}
	if s.Kind == "github" {
		v.Set("scope", "offline_access") // a refresh token, even from an app whose tokens don't end
	} else {
		v.Set("scope", s.Scope)
	}
	var d deviceStart
	h := a.shortHTTP()
	code, err := postForm(ctx, h, device, v, &d)
	if err != nil {
		return err
	}
	if d.DeviceCode == "" || d.UserCode == "" {
		return fmt.Errorf("%s did not start the sign-in (%d)%s", hostOf(device), code, deviceProblem(s.Kind, d.Error))
	}
	wait := time.Duration(d.ExpiresIn) * time.Second
	if wait <= 0 || wait > 15*time.Minute {
		wait = 15 * time.Minute
	}
	say(d.URI, d.UserCode, wait)
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	every := max(time.Duration(d.Interval)*time.Second, signInPoll)
	for {
		select {
		case <-ctx.Done():
			return errors.New("nobody signed in in time")
		case <-time.After(every):
		}
		var t tokenAnswer
		if _, err := postForm(ctx, h, tokenURL, url.Values{"client_id": {s.ClientID}, "device_code": {d.DeviceCode}, "grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}}, &t); err != nil {
			if ctx.Err() != nil {
				return errors.New("nobody signed in in time")
			}
			return err
		}
		switch t.Error {
		case "":
			return s.fill(t, a.Now())
		case "authorization_pending":
		case "slow_down":
			every = max(time.Duration(t.Interval)*time.Second, every+slowDown, signInPoll)
		case "expired_token":
			return errors.New("nobody signed in in time")
		case "access_denied":
			return errors.New("the sign-in was turned down")
		default:
			return fmt.Errorf("%s refused the sign-in%s", hostOf(tokenURL), deviceProblem(s.Kind, t.Error))
		}
	}
}

func deviceProblem(kind, e string) string {
	switch e {
	case "":
		return ""
	case "device_flow_disabled":
		return ": the app doesn't allow it. In the app's settings, turn on Enable Device Flow"
	case "incorrect_client_credentials", "invalid_client", "unauthorized_client":
		if kind == "gitlab" {
			return " (" + e + "): GitLab wants a client secret for this application, or doesn't know its ID. ocluso keeps no secret: in the application's settings on GitLab, untick Confidential, and check the ID with: ocluso sign-in-app"
		}
		return ": it doesn't know the app's client ID. See: ocluso sign-in-app"
	case "invalid_scope":
		return ": the application may not have these rights. Tick them in its settings on " + signInLabel[kind]
	}
	return " (" + e + ")"
}

// refresh trades s's refresh token for new tokens.
func (a *App) refreshSignIn(ctx context.Context, s *signInState) error {
	_, tokenURL := signInURLs(s.Kind, s.Web)
	var t tokenAnswer
	code, err := postForm(ctx, a.shortHTTP(), tokenURL, url.Values{"client_id": {s.ClientID}, "grant_type": {"refresh_token"}, "refresh_token": {s.Refresh}}, &t)
	if err != nil {
		return err
	}
	if t.Error != "" || code >= 400 {
		switch t.Error {
		case "bad_refresh_token", "invalid_grant":
			return errSignInEnded
		}
		if t.Error == "" {
			t.Error = "no error given"
		}
		return fmt.Errorf("%s refused to refresh the sign-in (%d)%s", hostOf(tokenURL), code, deviceProblem(s.Kind, t.Error))
	}
	return s.fill(t, a.Now())
}

var errSignInEnded = errors.New("the sign-in ended")

// whoIs is the account a token is for, from the provider's API.
func (a *App) whoIs(ctx context.Context, kind, api, token string) (string, int, error) {
	path := "/user"
	if kind == "gitlab" {
		path = "/api/v4/user"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+path, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	code, body, err := send(a.shortHTTP(), req)
	if err != nil {
		return "", 0, errors.New("could not reach " + hostOf(api))
	}
	var u struct {
		Login    string `json:"login"`
		Username string `json:"username"`
	}
	if code != 200 || json.Unmarshal(body, &u) != nil {
		return "", code, fmt.Errorf("%s answered %d", hostOf(api), code)
	}
	return firstNonEmpty(u.Login, u.Username), code, nil
}

// githubInstalls counts the installations of the app that the user's token
// reaches: none, and it reaches no repository.
func (a *App) githubInstalls(ctx context.Context, api, token string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+"/user/installations", nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	code, body, err := send(a.shortHTTP(), req)
	if err != nil || code != 200 {
		return 0, fmt.Errorf("installations: %d", code)
	}
	var r struct {
		Total int `json:"total_count"`
	}
	return r.Total, json.Unmarshal(body, &r)
}

// gitlabOAuthScopes are the rights an OAuth application may ask GitLab for
// that a personal access token can have too.
var gitlabOAuthScopes = []string{"api", "read_api", "read_user", "read_repository", "write_repository", "read_registry", "write_registry", "ai_features", "k8s_proxy"}

// gitlabScopes are the rights of the personal access token value, as far as a
// sign-in can have them. "api" if GitLab doesn't say.
func (a *App) gitlabScopes(ctx context.Context, api, value string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+"/api/v4/personal_access_tokens/self", nil)
	if err != nil {
		return "api"
	}
	req.Header.Set("PRIVATE-TOKEN", value)
	code, body, err := send(a.shortHTTP(), req)
	var r struct {
		Scopes []string `json:"scopes"`
	}
	if err != nil || code != 200 || json.Unmarshal(body, &r) != nil || len(r.Scopes) == 0 {
		return "api"
	}
	var out []string
	for _, s := range r.Scopes {
		if slices.Contains(gitlabOAuthScopes, s) {
			out = append(out, s)
		}
	}
	return strings.Join(out, " ")
}

// --- turning it on ------------------------------------------------------------

// preparedSignIn is a sign-in made before an edit, kept until the edit is done.
type preparedSignIn struct {
	name, kind, key, old string
	state                signInState
}

// prepareSignIn has the person sign in, before an edit turns on --short-lived
// for name, a GitHub or GitLab token. The old value stays until finishSignIn.
func (a *App) prepareSignIn(f *store.File, t *store.Token, kind string) (*preparedSignIn, error) {
	if err := a.refuseAgent("signing in for short-lived keys"); err != nil {
		return nil, err
	}
	app, ok := signInApp(f, kind, t)
	if !ok {
		web, _ := signInWeb(kind, t)
		return nil, fmt.Errorf("nothing was changed: ocluso knows no app to sign in to %s through. See: ocluso sign-in-app", hostOf(web))
	}
	web, api := signInWeb(kind, t)
	s := signInState{Kind: kind, Web: web, API: api, ClientID: app.ClientID}
	kr, err := a.keyring()
	if err != nil {
		return nil, err
	}
	old, err := kr.Fetch(t.Name)
	if err != nil {
		return nil, fmt.Errorf("nothing was changed: cannot read %s: %w", t.Name, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Minute)
	defer cancel()
	want := ""
	if t.SignIn != "" { // signing in again
		if was, err := readSignIn(t.Name, old); err == nil {
			want = was.Who
			s.Scope = was.Scope
		}
	} else {
		quick, done := context.WithTimeout(ctx, 20*time.Second)
		want, _, _ = a.whoIs(quick, kind, api, old)
		if kind == "gitlab" {
			s.Scope = a.gitlabScopes(quick, api, old)
		}
		done()
	}
	if kind == "gitlab" && s.Scope == "" {
		return nil, fmt.Errorf("nothing was changed: %s has no rights that a GitLab sign-in can have", t.Name)
	}
	where := firstNonEmpty(app.Name, "the app "+app.ClientID)
	err = a.deviceSignIn(ctx, &s, func(uri, code string, d time.Duration) {
		a.printf("Sign in to %s as %s, through %s:\n", signInLabel[kind], firstNonEmpty(want, "the account of "+t.Name), where)
		a.printf("  open %s and type the code %s\n", uri, code)
		a.printf("  ocluso waits %s for it. Nothing is changed until then.\n", unlockSpokenMinutes(d))
	})
	if err != nil {
		return nil, fmt.Errorf("nothing was changed: %v", err)
	}
	who, _, err := a.whoIs(ctx, kind, api, s.Access)
	if err != nil {
		return nil, fmt.Errorf("nothing was changed: the new key doesn't work: %v", err)
	}
	if want != "" && !strings.EqualFold(who, want) {
		return nil, fmt.Errorf("nothing was changed: you signed in as %s, but %s is %s's", who, t.Name, want)
	}
	s.Who = who
	if kind == "github" {
		if n, err := a.githubInstalls(ctx, api, s.Access); err == nil && n == 0 {
			install := web + "/settings/installations"
			if app.Name != "" {
				install = web + "/apps/" + app.Name + "/installations/new"
			}
			a.printf("  The app isn't installed for any of your repositories yet, so the keys reach none. Install it on your account and on each organization whose repositories commands use (an organization's owner approves it): %s\n", install)
		}
	}
	return &preparedSignIn{name: t.Name, kind: kind, key: newSignInKey(), old: old, state: s}, nil
}

func unlockSpokenMinutes(d time.Duration) string {
	m := int(d.Round(time.Minute) / time.Minute)
	if m <= 1 {
		return "a minute"
	}
	return fmt.Sprintf("%d minutes", m)
}

// store keeps the sign-in and makes its key the value of p.name. undo puts
// the old value back, for when the edit fails after all.
func (a *App) storeSignIn(p *preparedSignIn) (undo func(), err error) {
	kr, err := a.keyring()
	if err != nil {
		return nil, err
	}
	if err := writeSignIn(p.name, p.key, p.state); err != nil {
		return nil, fmt.Errorf("nothing was changed: %w", err)
	}
	if err := kr.Set(p.name, p.key); err != nil {
		removeSignIn(p.name)
		return nil, fmt.Errorf("nothing was changed: %w", err)
	}
	return func() { _ = kr.Set(p.name, p.old); removeSignIn(p.name) }, nil
}

// --- using it -----------------------------------------------------------------

// signInKey is a key that ends by itself, from the sign-in that key opens:
// the one made last while it has long enough left, else a new one.
func (a *App) signInKey(t *store.Token, key string) (string, time.Time, error) {
	if !strings.HasPrefix(key, signInPrefix) {
		return "", time.Time{}, fmt.Errorf("its value is not a sign-in. Sign in again: ocluso edit %s --short-lived", t.Name)
	}
	unlock, err := lockSignIn(t.Name)
	if err != nil {
		return "", time.Time{}, err
	}
	defer unlock()
	s, err := readSignIn(t.Name, key)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%v. Sign in again: ocluso edit %s --short-lived", err, t.Name)
	}
	if s.Access != "" && s.Until.Sub(a.Now()) > shortRefresh {
		return s.Access, s.Until, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err = a.refreshSignIn(ctx, &s)
	if err == nil {
		// The old refresh token works no more: the new one is all there is,
		// so it is saved, again if it has to be, before the key is handed out.
		if werr := keepSignIn(t.Name, key, s); werr != nil {
			a.audit(audit.Entry{Event: "failed", Via: s.Kind, Tokens: []string{t.Name}, Command: a.asked(), Result: "the new refresh token was not saved: " + why(werr)})
			a.eprintf("ocluso: %s's sign-in to %s could not be saved after a refresh (%v). This key works until %s; after that: ocluso edit %s --short-lived\n",
				t.Name, signInLabel[s.Kind], werr, s.Until.Local().Format("15:04"), t.Name)
		}
	}
	if err != nil {
		a.audit(audit.Entry{Event: "failed", Via: s.Kind, Tokens: []string{t.Name}, Command: a.asked(), Result: "no temporary key: " + why(err)})
		if errors.Is(err, errSignInEnded) {
			return "", time.Time{}, fmt.Errorf("%s no longer accepts the sign-in (it ended, was taken back, or another program used it). Sign in again: ocluso edit %s --short-lived", signInLabel[s.Kind], t.Name)
		}
		return "", time.Time{}, err
	}
	a.audit(audit.Entry{Event: "mint", Via: s.Kind, Tokens: []string{t.Name}, Command: a.asked(), Result: "temporary key, until " + s.Until.Local().Format("15:04")},
		redact.Secret{Name: t.Name, Value: s.Access}, redact.Secret{Name: t.Name, Value: s.Refresh})
	if !s.RefreshUntil.IsZero() && (t.ExpiresAt == nil || s.RefreshUntil.Sub(*t.ExpiresAt) > 24*time.Hour) {
		until := s.RefreshUntil.UTC()
		_ = a.update(func(f *store.File) error {
			if x := f.Get(t.Name); x != nil && x.SignIn != "" {
				x.ExpiresAt = &until
			}
			return nil
		})
	}
	return s.Access, s.Until, nil
}

// shortenSignIn is shorten for keys from a sign-in: the command gets the key
// made from it in place of t's value, never the value itself.
func (a *App) shortenSignIn(f *store.File, r *resolved, t *store.Token, values map[string]string, done map[string]bool) error {
	if done[t.Name] {
		return nil
	}
	done[t.Name] = true
	v := values[t.Name]
	if v == "" {
		return fmt.Errorf("%s is a sign-in, so the command needs %s", t.Name, t.Name)
	}
	key, _, err := a.signInKey(t, v)
	if err != nil {
		return err
	}
	given := false
	for k, x := range r.env {
		if x == v {
			r.env[k], given = key, true
		}
	}
	if !given {
		return fmt.Errorf("%s is a sign-in, so the command needs %s", t.Name, t.Name)
	}
	a.handed(t.Name, key)
	r.secrets = append(r.secrets, redact.Secret{Name: t.Name, Value: key})
	return nil
}

// checkSignIn checks a key from a sign-in: that the sign-in still gives keys,
// and whose they are.
func (a *App) checkSignIn(t *store.Token, value string) checks.Result {
	key, until, err := a.signInKey(t, value)
	if err != nil {
		return checks.Result{Status: "invalid", Message: err.Error()}
	}
	s, err := readSignIn(t.Name, value)
	if err != nil {
		return checks.Result{Status: "error", Message: err.Error()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	who, code, err := a.whoIs(ctx, s.Kind, s.API, key)
	if code == 401 {
		return checks.Result{Status: "invalid", Message: signInLabel[s.Kind] + " refuses the key the sign-in gave"}
	}
	if err != nil {
		return checks.Result{Status: "error", Message: err.Error()}
	}
	r := checks.Result{Status: "valid", Identity: who, Message: fmt.Sprintf("signed in; commands get keys that end after %s (this one at %s)", signInLife[s.Kind], until.Local().Format("15:04"))}
	if !s.RefreshUntil.IsZero() {
		e := s.RefreshUntil
		r.ExpiresAt = &e
	}
	return r
}

// guardSignIn says what guards the sign-in behind t, and puts it behind Touch
// ID, asked once an hour, if nothing does: else any program running as the
// user could have ocluso make keys from it. A GitHub key that ocluso's GitHub
// rules guard keeps them: reads go through, pushes and changes ask.
func (a *App) guardSignIn(t *store.Token, p *args) error {
	a.printf("  Commands get a key from the sign-in that ends after %s, never %s's value itself, which only opens the sign-in.\n", signInLife[t.SignIn], t.Name)
	switch {
	case isTouch(t) || p.has("no-touch-id") || p.has("touch-id"):
		return nil
	case t.AskToPush && !t.ReadOnly:
		a.printf("  ocluso's GitHub rules still decide when it asks for Touch ID: %s.\n", means("ask-to-push", 0))
		return nil
	case guarded(t):
		return nil
	}
	if err := touchHere(); err != nil {
		a.printf("  This computer can't ask for Touch ID, so a program running as you can still have ocluso make keys from %s.\n", t.Name)
		return nil
	}
	a.printf("  To make them ocluso needs %s, so it asks for Touch ID from now on: once an hour in each terminal or AI agent conversation.\n", t.Name)
	if err := a.cmdEdit([]string{t.Name, "--touch-id", "--every", "1h"}); err != nil {
		return fmt.Errorf("commands get keys from the sign-in, but %s doesn't ask for Touch ID: %w. To try again: ocluso edit %s --touch-id --every 1h", t.Name, err, t.Name)
	}
	return nil
}

// mustGet is name's token as tokens.json has it now, or nil.
func mustGet(a *App, name string) *store.Token {
	if f, err := a.load(); err == nil {
		return f.Get(name)
	}
	return nil
}

// --- ocluso sign-in-app ---------------------------------------------------------

func (a *App) cmdSignInApp(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}, {"host", "", kString}, {"name", "", kString}, {"remove", "", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) == 0 {
		return a.signInAppShow(p.has("json"))
	}
	kind := strings.ToLower(p.pos[0])
	if kind != "github" && kind != "gitlab" || len(p.pos) > 2 || p.has("remove") == (len(p.pos) == 2) {
		return usagef("usage: ocluso sign-in-app github CLIENT_ID [--name APP] [--host URL], ocluso sign-in-app gitlab APPLICATION_ID [--host URL], or with --remove in place of the ID")
	}
	if p.has("name") && kind != "github" {
		return usagef("--name is a GitHub App's name in its address, github.com/apps/NAME")
	}
	web, err := signInHost(kind, p.str("host"))
	if err != nil {
		return err
	}
	if err := a.loosen("choosing the app that sign-ins go through"); err != nil {
		return err
	}
	app := store.SignInApp{Kind: kind}
	if !p.has("remove") {
		app.ClientID, app.Name = strings.TrimSpace(p.pos[1]), strings.TrimSpace(p.str("name"))
		if app.ClientID == "" || strings.ContainsAny(app.ClientID, " \t/") || strings.ContainsAny(app.Name, " \t/") {
			return usagef("that is not a client ID")
		}
	}
	if err := a.update(func(f *store.File) error {
		if p.has("remove") {
			delete(f.Settings.SignInApps, web)
			return nil
		}
		if f.Settings.SignInApps == nil {
			f.Settings.SignInApps = map[string]store.SignInApp{}
		}
		f.Settings.SignInApps[web] = app
		return nil
	}); err != nil {
		return err
	}
	if p.has("remove") {
		a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "no sign-in app of your own for " + web})
		a.printf("Sign-ins to %s go through ocluso's own app again, if it has one there. Keys signed in before keep their app.\n", hostOf(web))
		return nil
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "sign-ins to " + web + " go through " + signInLabel[kind] + " app " + app.ClientID})
	a.printf("Sign-ins to %s go through the app %s from now on. Keys signed in before keep theirs.\n", hostOf(web), firstNonEmpty(app.Name, app.ClientID))
	a.printf("  To have one: ocluso edit NAME --short-lived\n")
	return nil
}

// signInHost is the address people sign in at, from --host.
func signInHost(kind, host string) (string, error) {
	if host == "" {
		if kind == "github" {
			return githubWeb(), nil
		}
		return gitlabWeb(), nil
	}
	if !strings.Contains(host, "://") {
		host = "https://" + host
	}
	u, err := url.Parse(host)
	local := u != nil && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")
	if err != nil || u.Host == "" || u.Scheme != "https" && !(u.Scheme == "http" && local) || u.User != nil || u.RawQuery != "" {
		return "", usagef("--host is an https:// address, like https://gitlab.example.com")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"), nil
}

func (a *App) signInAppShow(asJSON bool) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	type row struct {
		Web      string `json:"web"`
		Kind     string `json:"kind"`
		ClientID string `json:"client_id"`
		Name     string `json:"name,omitempty"`
		Yours    bool   `json:"yours"`
	}
	rows := []row{}
	seen := map[string]bool{}
	for web, x := range f.Settings.SignInApps {
		rows = append(rows, row{web, x.Kind, x.ClientID, x.Name, true})
		seen[web] = true
	}
	for web, x := range signInBuiltIn {
		if !seen[web] && x.ClientID != "" {
			rows = append(rows, row{web, x.Kind, x.ClientID, x.Name, false})
		}
	}
	slices.SortFunc(rows, func(x, y row) int { return strings.Compare(x.Web, y.Web) })
	if asJSON {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"apps": rows})
	}
	if len(rows) == 0 {
		a.printf("No app to sign in through yet, so GitHub and GitLab tokens can't be swapped for keys that end by themselves.\n")
		a.printf("  Name one: ocluso sign-in-app github CLIENT_ID --name APP, or ocluso sign-in-app gitlab APPLICATION_ID [--host URL]\n")
		return nil
	}
	for _, r := range rows {
		whose := "ocluso's"
		if r.Yours {
			whose = "yours"
		}
		a.printf("%-28s %s, %s: %s\n", hostOf(r.Web), signInLabel[r.Kind], whose, firstNonEmpty(r.Name, r.ClientID))
	}
	return nil
}

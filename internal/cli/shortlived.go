package cli

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/runner"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Short-lived keys. A command gets one that is made for it and ends by itself
// within the hour; the key it is made from stays in ocluso. These kinds: an
// AWS access key with --short-lived, Tailscale's and Cloudflare's with it
// (shortauto.go), and the sources gcloud:// and github-app://.

const awsSession = time.Hour

// fresh reports whether every read of t makes a new key.
func fresh(t *store.Token) bool {
	s := sources.ByID(t.Store)
	return t.From != "" && s != nil && s.Fresh
}

// checkShort refuses --short-lived where it could not work.
func checkShort(f *store.File, t *store.Token) error {
	if !t.ShortLived {
		return nil
	}
	switch shortKind(f, t) {
	case "aws", "tailscale":
		return nil
	case "cloudflare":
		if len(t.ShortPolicies) > 0 {
			return nil
		}
	case "github", "gitlab":
		if t.SignIn != "" {
			return nil
		}
	case "vault", "jfrog":
		if strings.TrimRight(t.APIURL, "/") != "" {
			return nil
		}
	case "kube":
		if t.Kube.SA != "" {
			return nil
		}
	}
	return fmt.Errorf("--short-lived is for AWS access keys, Tailscale OAuth clients, Cloudflare tokens that may create tokens, Vault and JFrog tokens, Kubernetes service accounts' tokens, and GitHub and GitLab tokens once ocluso knows an app to sign in through (ocluso sign-in-app). For Google, and GitHub Apps of your own, see the last lines of: ocluso sources")
}

// awsOther returns the other half of an AWS key, or nil.
func awsOther(f *store.File, t *store.Token) *store.Token {
	if t == nil || t.Provider != "aws" || t.AWSProfile != "" {
		return nil
	}
	const id, secret = "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"
	if t.Check != nil && len(t.Check.With) > 0 {
		return f.Get(t.Check.With[0])
	}
	for _, n := range append([]string{t.Name}, t.Env...) {
		for _, p := range [][2]string{{id, secret}, {secret, id}} {
			if tail, ok := strings.CutPrefix(n, p[0]); ok {
				if o := f.Get(p[1] + tail); o != nil {
					return o
				}
				return f.ByEnv(p[1] + tail)
			}
		}
	}
	return nil
}

// shortLived reports whether commands may only get temporary keys made from t.
// One marked half is enough.
func shortLived(f *store.File, t *store.Token) bool {
	if t == nil {
		return false
	}
	if o := shortPartner(f, t); o != nil && o.ShortLived {
		return true
	}
	return t.ShortLived
}

// shortAWS finds the access key that t is one half of. known has values that
// were read already: asking again could mean another Touch ID prompt.
func (a *App) shortAWS(f *store.File, t *store.Token, value string, known map[string]string) (c checks.AWSCreds, err error) {
	kr, err := a.keyring()
	if err != nil {
		return c, err
	}
	c, _, problem := checks.AWSPair(t, value, checks.Env{Lookup: func(n string) (string, *store.Token, error) {
		o := f.Get(n)
		if o == nil {
			o = f.ByEnv(n)
		}
		if o == nil {
			return "", nil, noToken(f, n)
		}
		if why := a.barred(o); why != "" {
			return "", nil, fmt.Errorf("%s is %s", o.Name, why)
		}
		if v := known[o.Name]; v != "" {
			return v, o, nil
		}
		v, err := kr.Fetch(o.Name)
		return v, o, err
	}})
	if problem != nil {
		err = errors.New(problem.Message)
	}
	return c, err
}

// awsAPI is another address in test builds only.
var awsAPI = func() string { return "" }

// awsTemporary makes a temporary key from c, which is t's.
func (a *App) awsTemporary(t *store.Token, c checks.AWSCreds, d time.Duration) (checks.AWSCreds, time.Time, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	x := *t
	x.APIURL = firstNonEmpty(t.APIURL, awsAPI())
	tmp, until, err := checks.AWSSession(ctx, &x, c, d, checks.Env{HTTP: a.HTTP, Now: a.Now})
	if err == nil {
		a.handed(t.Name, tmp.ID) // the one that AWS will see
	}
	return tmp, until, err
}

// shorten replaces AWS keys in r that are only for making temporary ones.
func (a *App) shorten(f *store.File, r *resolved) error {
	values := map[string]string{}
	for _, s := range r.secrets {
		values[s.Name] = s.Value
	}
	done, made := map[string]bool{}, map[string]bool{}
	for _, n := range r.names {
		t := f.Get(n)
		if !shortLived(f, t) || done[values[n]] {
			continue
		}
		if shortKind(f, t) == "kube" {
			continue // only kube-login gives it out (kubelogin.go)
		}
		if shortKind(f, t) == "vault" {
			if err := a.shortenVault(f, r, t, values, made); err != nil {
				return fmt.Errorf("no short-lived key for %s: %w", n, err)
			}
			continue
		}
		if k := shortKind(f, t); k == "github" || k == "gitlab" {
			if err := a.shortenSignIn(f, r, t, values, made); err != nil {
				return fmt.Errorf("no short-lived key for %s: %w", n, err)
			}
			continue
		}
		if k := shortKind(f, t); k == "tailscale" || k == "cloudflare" || k == "jfrog" {
			if err := a.shortenOther(f, r, t, values, made); err != nil {
				return fmt.Errorf("no key for the hour for %s: %w", n, err)
			}
			continue
		}
		c, err := a.shortAWS(f, t, values[n], values)
		if err == nil && c.Session != "" {
			err = errors.New("it is a temporary key already")
		}
		var tmp checks.AWSCreds
		if err == nil {
			tmp, _, err = a.awsTemporary(t, c, awsSession)
		}
		if err != nil {
			return fmt.Errorf("no temporary key for %s: %w", n, err)
		}
		done[c.ID], done[c.Secret] = true, true
		if o := awsOther(f, t); o != nil {
			a.handed(o.Name, tmp.ID)
		}
		// Both halves go to the command, or neither is of any use.
		hasID, hasSecret := false, false
		for k, v := range r.env {
			switch v {
			case c.ID:
				r.env[k], hasID = tmp.ID, true
			case c.Secret:
				r.env[k], hasSecret = tmp.Secret, true
				tail, ok := strings.CutPrefix(k, "AWS_SECRET_ACCESS_KEY")
				if !ok {
					tail = ""
				}
				r.env["AWS_SESSION_TOKEN"+tail] = tmp.Session
			}
		}
		if !hasID || !hasSecret {
			return fmt.Errorf("%s is short-lived, so the command needs both halves of the AWS key", n)
		}
		r.secrets = append(r.secrets, redact.Secret{Name: n, Value: tmp.Secret}, redact.Secret{Name: n, Value: tmp.Session})
	}
	return nil
}

// drop takes tokens out of r again, with everything that came from them.
func (r *resolved) drop(gone func(name string) bool) {
	bad := map[string]bool{}
	var keep []redact.Secret
	for _, s := range r.secrets {
		if gone(s.Name) {
			bad[s.Value] = true
		} else {
			keep = append(keep, s)
		}
	}
	for k, v := range r.env {
		if bad[v] || strings.HasPrefix(k, "AWS_SESSION_TOKEN") && v == runner.Unset {
			delete(r.env, k)
		}
	}
	var names []string
	for _, n := range r.names {
		if !gone(n) {
			names = append(names, n)
		}
	}
	r.secrets, r.names = keep, names
}

// mint makes the key behind a github-app:// reference: an installation token,
// which GitHub ends after an hour.
func (a *App) mint(ref string) (string, error) {
	g, err := sources.ParseGitHubApp(ref)
	if err != nil {
		return "", err
	}
	f, err := a.load()
	if err != nil {
		return "", err
	}
	k := f.Get(g.Key)
	if k == nil || k.KeyFile == nil || k.SSH() {
		return "", fmt.Errorf("%s is not a key file in ocluso. Download the app's private key from GitHub, then: ocluso keep FILE.pem", g.Key)
	}
	kr, err := a.keyring()
	if err != nil {
		return "", err
	}
	v, err := kr.Fetch(k.Name)
	if err != nil {
		return "", fmt.Errorf("cannot read %s: %w", k.Name, err)
	}
	box, err := readKept(v, k.Name, k.KeyFile.Box)
	if err != nil {
		return "", err
	}
	jwt, err := appJWT(g.App, box.File, a.Now())
	if err != nil {
		return "", fmt.Errorf("%s: %w", k.Name, err)
	}
	places := []string{"/orgs/" + url.PathEscape(g.Owner) + "/installation", "/users/" + url.PathEscape(g.Owner) + "/installation"}
	body := map[string]any{}
	if g.Repo != "" {
		places = []string{"/repos/" + url.PathEscape(g.Owner) + "/" + url.PathEscape(g.Repo) + "/installation"}
		body["repositories"] = []string{g.Repo}
	}
	id := int64(0)
	for _, p := range places {
		var in struct {
			ID int64 `json:"id"`
		}
		code, err := a.github(http.MethodGet, p, jwt, nil, &in)
		if err != nil {
			return "", err
		}
		if code == 401 {
			return "", fmt.Errorf("GitHub does not accept the app's key. Is %s the app's ID, and %s its current key?", g.App, g.Key)
		}
		if code == 200 && in.ID != 0 {
			id = in.ID
			break
		}
	}
	if id == 0 {
		return "", fmt.Errorf("the GitHub App is not installed for %s", strings.TrimSuffix(g.Owner+"/"+g.Repo, "/"))
	}
	var out struct {
		Token string `json:"token"`
	}
	code, err := a.github(http.MethodPost, fmt.Sprintf("/app/installations/%d/access_tokens", id), jwt, body, &out)
	if err != nil {
		return "", err
	}
	if code != 201 || validateValue(out.Token) != nil {
		return "", fmt.Errorf("GitHub made no token (HTTP %d)", code)
	}
	return out.Token, nil
}

// githubAPI is another address in test builds only.
var githubAPI = func() string { return checks.DefaultAPI("github") }

func (a *App) github(method, path, jwt string, body, out any) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		r = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, githubAPI()+path, r)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("User-Agent", "ocluso")
	client := *a.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return 0, errors.New("GitHub could not be reached")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = json.Unmarshal(raw, out)
	return resp.StatusCode, nil
}

// appJWT proves to GitHub that we hold the app's key.
func appJWT(app string, file []byte, now time.Time) (string, error) {
	block, _ := pem.Decode(file)
	if block == nil {
		return "", errors.New("not a private key in PEM form")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		any, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		ok := false
		if key, ok = any.(*rsa.PrivateKey); err != nil || !ok {
			return "", errors.New("not an RSA private key, which GitHub Apps use")
		}
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	// A minute back, in case this clock is ahead of GitHub's.
	text := enc(map[string]string{"alg": "RS256", "typ": "JWT"}) + "." + enc(map[string]any{"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix(), "iss": app})
	sum := sha256.Sum256([]byte(text))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", errors.New("the key can't sign")
	}
	return text + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

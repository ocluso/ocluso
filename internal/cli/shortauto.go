package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/unlock"
)

// Keys for the hour from Tailscale and Cloudflare. As with AWS (shortlived.go),
// the key that makes them stays in ocluso, behind Touch ID once an hour, and
// commands get one that ends by itself:
//
//	Tailscale   an OAuth client (its ID and secret) gives an API access token,
//	            which Tailscale ends after an hour.
//	            https://tailscale.com/kb/1215/oauth-clients
//	Cloudflare  a user token that may create tokens makes one with the rights
//	            ocluso read when this was turned on, ending after an hour. It
//	            is deleted at the first use after that.
//	            https://developers.cloudflare.com/fundamentals/api/how-to/create-via-api/
//
// A key made for the hour is kept in the key holder, in the open approval of
// the key it is made from (timed.go), and used again until it has less than
// shortRefresh left. It ends with that approval: when the screen locks, too.
// Without an open approval every command gets a new one.

const shortRefresh = 15 * time.Minute

// Other addresses in test builds only.
var (
	tailscaleAPI  = func() string { return "https://api.tailscale.com" }
	cloudflareAPI = func() string { return checks.DefaultAPI("cloudflare") }
)

// tsPairs are the names of a Tailscale OAuth client's halves, as the Terraform
// provider and Tailscale's own tools read them.
var tsPairs = [][2]string{
	{"TAILSCALE_OAUTH_CLIENT_ID", "TAILSCALE_OAUTH_CLIENT_SECRET"},
	{"TS_API_CLIENT_ID", "TS_API_CLIENT_SECRET"},
	{"TS_OAUTH_CLIENT_ID", "TS_OAUTH_CLIENT_SECRET"},
}

// tsHalves returns the OAuth client ID and secret that t is one of, or nils.
func tsHalves(f *store.File, t *store.Token) (id, secret *store.Token) {
	if f == nil || t == nil || t.AWSProfile != "" || t.From != "" || t.KeyFile != nil {
		return nil, nil
	}
	for _, n := range append([]string{t.Name}, t.Env...) {
		for _, p := range tsPairs {
			for i := range 2 {
				tail, ok := strings.CutPrefix(n, p[i])
				if !ok {
					continue
				}
				o := f.Get(p[1-i] + tail)
				if o == nil {
					o = f.ByEnv(p[1-i] + tail)
				}
				if o == nil || o.Name == t.Name || o.From != "" || o.AWSProfile != "" {
					return nil, nil
				}
				if i == 0 {
					return t, o
				}
				return o, t
			}
		}
	}
	return nil, nil
}

// tsName reports whether t is called like a half of a Tailscale OAuth client.
func tsName(t *store.Token) bool {
	for _, n := range append([]string{t.Name}, t.Env...) {
		for _, p := range tsPairs {
			if strings.HasPrefix(n, p[0]) || strings.HasPrefix(n, p[1]) {
				return true
			}
		}
	}
	return false
}

// tsOther returns the other half of a Tailscale OAuth client, or nil.
func tsOther(f *store.File, t *store.Token) *store.Token {
	id, secret := tsHalves(f, t)
	switch {
	case id == nil:
		return nil
	case id.Name == t.Name:
		return secret
	}
	return id
}

// shortPartner is the other half of a key that is two: AWS's or Tailscale's.
func shortPartner(f *store.File, t *store.Token) *store.Token {
	if o := awsOther(f, t); o != nil {
		return o
	}
	return tsOther(f, t)
}

// shortKind says how commands can get a key that ends by itself made from t:
// "aws", "tailscale", "cloudflare", "github" or "gitlab" (shortsignin.go), or
// "" if they can't.
func shortKind(f *store.File, t *store.Token) string {
	if k := signInKind(f, t); k != "" {
		return k
	}
	if t != nil && t.Kube != nil {
		if t.Kube.Cert == "" { // a token; whether a service account's is seen when it is read
			return "kube"
		}
		return ""
	}
	switch {
	case t == nil || t.AWSProfile != "" || t.From != "" || t.KeyFile != nil || t.Login != "":
		return ""
	case t.Provider == "aws":
		return "aws"
	case t.Provider == "cloudflare":
		return "cloudflare"
	case t.Provider == "vault":
		return "vault"
	case t.Provider == "jfrog":
		return "jfrog"
	case tsOther(f, t) != nil:
		return "tailscale"
	}
	return ""
}

// shortParent is the half of t whose value makes the keys: what is behind
// Touch ID.
func shortParent(f *store.File, t *store.Token) *store.Token {
	if _, s := tsHalves(f, t); s != nil {
		return s
	}
	return t
}

var shortLabel = map[string]string{"aws": "AWS", "tailscale": "Tailscale", "cloudflare": "Cloudflare", "github": "GitHub", "gitlab": "GitLab", "vault": "Vault", "jfrog": "JFrog", "kube": "Kubernetes"}

// shortChild is a key made for the hour.
type shortChild struct {
	Value string    `json:"value"`
	ID    string    `json:"id,omitempty"` // Cloudflare's, to delete it
	Until time.Time `json:"until"`
}

// childCache keeps keys made for the hour. sum stands for the key they were
// made from: after a rotation they are not used again.
type childCache interface {
	get(name, sum string) (shortChild, bool)
	put(name, sum string, c shortChild)
}

type noCache struct{}

func (noCache) get(string, string) (shortChild, bool) { return shortChild{}, false }
func (noCache) put(string, string, shortChild)        {}

// heldChildren are in the key holder, in the window of the key they are made
// from, so they end with it and only its asker gets them.
type heldChildren struct{ sock, scope string }

// childPrefix starts the holder's names for them, which no key can have.
const childPrefix = "\x00hour:"

func (h heldChildren) get(name, sum string) (shortChild, bool) {
	var c shortChild
	_, held, err := unlock.Get(h.sock, h.scope)
	k, ok := held[childPrefix+name]
	if err != nil || !ok || k.Sum != sum || json.Unmarshal([]byte(k.Value), &c) != nil {
		return shortChild{}, false
	}
	return c, true
}

func (h heldChildren) put(name, sum string, c shortChild) {
	b, _ := json.Marshal(c)
	_ = unlock.Add(h.sock, h.scope, map[string]unlock.Key{childPrefix + name: {Value: string(b), Sum: sum}})
}

// childrenFor is where keys made from t are kept: in its open approval, if it
// has one that lasts.
func (a *App) childrenFor(t *store.Token) childCache {
	if a.children != nil {
		return a.children
	}
	if a.noWindows || a.timed == nil {
		return noCache{}
	}
	ts, err := readTimed()
	if err != nil {
		return noCache{}
	}
	scope, _, _ := timedScope(ts, t, a.workDir(), false)
	if scope == "" {
		return noCache{}
	}
	return heldChildren{unlockSocket(), a.holderScope(scope)}
}

// shortValue is the value of t, read already if it is in values.
func (a *App) shortValue(f *store.File, t *store.Token, values map[string]string) (string, error) {
	if v := values[t.Name]; v != "" {
		return v, nil
	}
	if why := a.barred(t); why != "" {
		return "", fmt.Errorf("%s is %s", t.Name, why)
	}
	kr, err := a.keyring()
	if err != nil {
		return "", err
	}
	return kr.Fetch(t.Name)
}

// shortenOther is shorten for Tailscale's and Cloudflare's keys: the command
// gets a key made for the hour in place of t, never t itself.
func (a *App) shortenOther(f *store.File, r *resolved, t *store.Token, values map[string]string, done map[string]bool) error {
	kind := shortKind(f, t)
	if kind != "tailscale" && kind != "cloudflare" && kind != "jfrog" {
		return fmt.Errorf("%s is short-lived, and ocluso can't make keys from it", t.Name)
	}
	parent := shortParent(f, t)
	if done[parent.Name] {
		return nil
	}
	done[parent.Name] = true
	v := values[parent.Name]
	if v == "" { // reading it here would ask for Touch ID once more
		return fmt.Errorf("%s only makes keys for the hour, so the command needs %s", t.Name, parent.Name)
	}
	var err error
	id := ""
	if kind == "tailscale" {
		half, _ := tsHalves(f, t)
		if id, err = a.shortValue(f, half, values); err != nil {
			return err
		}
	}
	c, err := a.hourKey(parent, kind, id, v)
	if err != nil {
		return err
	}
	given := false
	for k, x := range r.env {
		switch {
		case x == v && (kind == "cloudflare" || kind == "jfrog"):
			r.env[k], given = c.Value, true
		case x == v:
			// The Terraform provider refuses an API key next to an OAuth
			// client, and the client is of no use without its secret.
			delete(r.env, k)
			r.env[tsKeyVar(k)], given = c.Value, true
		case x == id && id != "":
			delete(r.env, k)
		}
	}
	if !given {
		return fmt.Errorf("%s only makes keys for the hour, so the command needs %s", t.Name, parent.Name)
	}
	a.handed(parent.Name, c.Value)
	r.secrets = append(r.secrets, redact.Secret{Name: parent.Name, Value: c.Value})
	return nil
}

// tsKeyVar is the variable for the key made from the secret in k:
// TAILSCALE_API_KEY, which the Terraform provider and others read.
func tsKeyVar(k string) string {
	for _, p := range tsPairs {
		if tail, ok := strings.CutPrefix(k, p[1]); ok {
			return "TAILSCALE_API_KEY" + tail
		}
	}
	return "TAILSCALE_API_KEY"
}

// hourKey is a key for the hour made from t, whose value is secret: the one
// made before, while it has long enough left.
func (a *App) hourKey(t *store.Token, kind, id, secret string) (shortChild, error) {
	h := sha256.Sum256([]byte(t.Name + "\x00" + id + "\x00" + secret))
	sum := hex.EncodeToString(h[:16])
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if kind == "cloudflare" {
		a.sweepCloudflare(ctx, t, secret)
	}
	cache := a.childrenFor(t)
	if c, ok := cache.get(t.Name, sum); ok && c.Until.Sub(a.Now()) > shortRefresh {
		return c, nil
	}
	var c shortChild
	var err error
	switch kind {
	case "tailscale":
		c, err = tailscaleToken(ctx, a.shortHTTP(), firstNonEmpty(t.APIURL, tailscaleAPI()), id, secret, a.Now())
	case "cloudflare":
		c, err = cloudflareMint(ctx, a.shortHTTP(), firstNonEmpty(t.APIURL, cloudflareAPI()), t, secret, a.Now())
		if err == nil {
			noteMinted(t.Name, c)
		}
	case "jfrog":
		if base := strings.TrimRight(t.APIURL, "/"); base == "" {
			err = fmt.Errorf("ocluso doesn't know %s's JFrog address: ocluso edit %s --api-url https://ACME.jfrog.io", t.Name, t.Name)
		} else {
			c, err = jfrogMint(ctx, a.shortHTTP(), base, secret, jfrogLife, a.Now())
		}
	}
	if err != nil {
		a.audit(audit.Entry{Event: "failed", Via: kind, Tokens: []string{t.Name}, Command: a.asked(), Result: "no temporary key: " + why(err)})
		return shortChild{}, err
	}
	cache.put(t.Name, sum, c)
	a.audit(audit.Entry{Event: "mint", Via: kind, Tokens: []string{t.Name}, Command: a.asked(), Result: "temporary key, until " + c.Until.Local().Format("15:04")},
		redact.Secret{Name: t.Name, Value: c.Value})
	return c, nil
}

// shortHTTP follows no redirect: a key goes to the address it is for.
func (a *App) shortHTTP() *http.Client {
	c := &http.Client{Timeout: 30 * time.Second}
	if a.HTTP != nil {
		c = new(http.Client)
		*c = *a.HTTP
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func send(h *http.Client, req *http.Request) (int, []byte, error) {
	req.Header.Set("User-Agent", "ocluso")
	resp, err := h.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

// tailscaleToken trades an OAuth client for an API access token. It has every
// scope of the client; Tailscale ends it after an hour.
func tailscaleToken(ctx context.Context, h *http.Client, base, id, secret string, now time.Time) (shortChild, error) {
	form := url.Values{"client_id": {id}, "client_secret": {secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/api/v2/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return shortChild{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	code, raw, err := send(h, req)
	if err != nil {
		return shortChild{}, errors.New("Tailscale could not be reached")
	}
	var out struct {
		Token   string `json:"access_token"`
		Expires int    `json:"expires_in"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(raw, &out)
	switch {
	case code == 401 || code == 403 || out.Error == "invalid_client":
		return shortChild{}, fmt.Errorf("Tailscale does not accept the OAuth client (HTTP %d). Was it deleted, or its secret replaced?", code)
	case code != 200 || validateValue(out.Token) != nil:
		return shortChild{}, fmt.Errorf("Tailscale made no key (HTTP %d)", code)
	}
	life := time.Duration(out.Expires) * time.Second
	if life <= 0 || life > time.Hour {
		life = time.Hour
	}
	return shortChild{Value: out.Token, Until: now.Add(life)}, nil
}

// --- Cloudflare -------------------------------------------------------------

// cfPolicy is one of a token's policies, as Cloudflare writes them.
type cfPolicy struct {
	Effect    string          `json:"effect"`
	Groups    []cfGroup       `json:"permission_groups"`
	Resources json.RawMessage `json:"resources"`
}

type cfGroup struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

type cfAnswer struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

// says is Cloudflare's own reason, cut and made safe to print.
func (c cfAnswer) says() string {
	if len(c.Errors) == 0 {
		return ""
	}
	return ": " + shortenText(printable(c.Errors[0].Message), 100)
}

func cfCall(ctx context.Context, h *http.Client, method, base, path, token string, body any) (int, cfAnswer, error) {
	var in io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, cfAnswer{}, err
		}
		in = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+"/client/v4"+path, in)
	if err != nil {
		return 0, cfAnswer{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	code, raw, err := send(h, req)
	if err != nil {
		return 0, cfAnswer{}, errors.New("Cloudflare could not be reached")
	}
	var out cfAnswer
	_ = json.Unmarshal(raw, &out)
	return code, out, nil
}

// cfRights reads the policies of the token with this id, asking with token,
// which may read tokens.
func cfRights(ctx context.Context, h *http.Client, base, token, id string) ([]cfPolicy, error) {
	code, out, err := cfCall(ctx, h, http.MethodGet, base, "/user/tokens/"+url.PathEscape(id), token, nil)
	if err != nil {
		return nil, err
	}
	var r struct {
		Policies []cfPolicy `json:"policies"`
	}
	if code != 200 || json.Unmarshal(out.Result, &r) != nil {
		return nil, fmt.Errorf("Cloudflare did not show the token's rights (HTTP %d%s)", code, out.says())
	}
	return r.Policies, nil
}

// cfSelf is the id of token, which Cloudflare says is active.
func cfSelf(ctx context.Context, h *http.Client, base, token string) (string, error) {
	code, out, err := cfCall(ctx, h, http.MethodGet, base, "/user/tokens/verify", token, nil)
	if err != nil {
		return "", err
	}
	var r struct{ ID, Status string }
	_ = json.Unmarshal(out.Result, &r)
	switch {
	case code == 401 || code == 400 || code == 403:
		return "", fmt.Errorf("Cloudflare does not accept it (HTTP %d%s). Is it expired or deleted?", code, out.says())
	case code != 200 || r.ID == "":
		return "", fmt.Errorf("Cloudflare did not say which token it is (HTTP %d)", code)
	case r.Status != "active":
		return "", fmt.Errorf("Cloudflare reports it as %s", shortenText(printable(r.Status), 30))
	}
	return r.ID, nil
}

// makesTokens reports whether policies allow creating user tokens: the
// template "Create additional tokens" gives "API Tokens Write".
func makesTokens(ps []cfPolicy) bool {
	for _, p := range ps {
		for _, g := range p.Groups {
			n := strings.ToLower(g.Name)
			if p.Effect == "allow" && strings.Contains(n, "api tokens") && (strings.Contains(n, "write") || strings.Contains(n, "edit")) && !strings.Contains(n, "account") {
				return true
			}
		}
	}
	return false
}

// childRights are ps without the right to read or make tokens: a key for the
// hour that could make more would last as long as anyone likes.
func childRights(ps []cfPolicy) (out []cfPolicy) {
	for _, p := range ps {
		q := cfPolicy{Effect: p.Effect, Resources: p.Resources}
		for _, g := range p.Groups {
			if !strings.Contains(strings.ToLower(g.Name), "api tokens") {
				q.Groups = append(q.Groups, cfGroup{ID: g.ID, Name: g.Name})
			}
		}
		if len(q.Groups) > 0 && (q.Effect == "allow" || q.Effect == "deny") {
			out = append(out, q)
		}
	}
	return out
}

func allows(ps []cfPolicy) bool {
	for _, p := range ps {
		if p.Effect == "allow" {
			return true
		}
	}
	return false
}

// rightsText names what ps allow, for people.
func rightsText(ps []cfPolicy) string {
	var names []string
	for _, p := range ps {
		for _, g := range p.Groups {
			if p.Effect == "allow" && !contains(names, g.Name) {
				names = append(names, printable(firstNonEmpty(g.Name, g.ID)))
			}
		}
	}
	return shortenText(strings.Join(names, ", "), 120)
}

// cloudflareParent asks Cloudflare, changing nothing, whether token may create
// tokens, and which of its rights the tokens it makes would have.
func cloudflareParent(ctx context.Context, h *http.Client, base, token string) (makes bool, rights []cfPolicy, err error) {
	id, err := cfSelf(ctx, h, base, token)
	if err != nil {
		return false, nil, err
	}
	ps, err := cfRights(ctx, h, base, token, id)
	if err != nil { // it may not even read tokens
		return false, nil, nil
	}
	return makesTokens(ps), childRights(ps), nil
}

// cloudflareLike is the rights of another token, other, read by parent.
func cloudflareLike(ctx context.Context, h *http.Client, base, parent, other string) ([]cfPolicy, error) {
	id, err := cfSelf(ctx, h, base, other)
	if err != nil {
		return nil, err
	}
	ps, err := cfRights(ctx, h, base, parent, id)
	if err != nil {
		return nil, err
	}
	return childRights(ps), nil
}

// cloudflareMint has Cloudflare make a token with t's ShortPolicies that ends
// after an hour. It isn't tied to this Mac's address: that would take
// another request to learn it, and break the key when the network changes.
func cloudflareMint(ctx context.Context, h *http.Client, base string, t *store.Token, token string, now time.Time) (shortChild, error) {
	var ps []cfPolicy
	if json.Unmarshal(t.ShortPolicies, &ps) != nil || !allows(ps) {
		return shortChild{}, fmt.Errorf("ocluso doesn't know what tokens made from %s may do. Turn it on again: ocluso edit %s --short-lived", t.Name, t.Name)
	}
	until := now.Add(time.Hour).UTC().Truncate(time.Second)
	body := map[string]any{"name": shortenText("ocluso: "+t.Name+" for an hour", 110), "policies": ps, "expires_on": until.Format(time.RFC3339)}
	code, out, err := cfCall(ctx, h, http.MethodPost, base, "/user/tokens", token, body)
	if err != nil {
		return shortChild{}, err
	}
	var r struct {
		ID, Value string
		Expires   string `json:"expires_on"`
	}
	_ = json.Unmarshal(out.Result, &r)
	switch {
	case code == 401:
		return shortChild{}, fmt.Errorf("Cloudflare does not accept %s any more (HTTP 401%s). Is it expired or deleted? ocluso check %s", t.Name, out.says(), t.Name)
	case code == 403:
		return shortChild{}, fmt.Errorf("Cloudflare does not let %s create tokens (HTTP 403%s)", t.Name, out.says())
	case code != 200 || r.ID == "" || validateValue(r.Value) != nil:
		return shortChild{}, fmt.Errorf("Cloudflare made no token (HTTP %d%s)", code, out.says())
	}
	if e, err := time.Parse(time.RFC3339, r.Expires); err == nil && e.Before(until) {
		until = e
	}
	return shortChild{Value: r.Value, ID: r.ID, Until: until}, nil
}

func cloudflareDelete(ctx context.Context, h *http.Client, base, token, id string) error {
	code, out, err := cfCall(ctx, h, http.MethodDelete, base, "/user/tokens/"+url.PathEscape(id), token, nil)
	if err == nil && code != 200 && code != 404 {
		err = fmt.Errorf("HTTP %d%s", code, out.says())
	}
	return err
}

// The tokens Cloudflare made for ocluso, by id, never by value: each is
// deleted at the first use of the key it came from after its hour. One that
// is missed (two commands at once) ends anyway.

func mintedFile() string { return filepath.Join(config.Dir(), "minted.json") }

type mintedKey struct {
	Key   string    `json:"key"`
	ID    string    `json:"id"`
	Until time.Time `json:"until"`
}

func readMinted() (out []mintedKey) {
	b, _ := os.ReadFile(mintedFile())
	_ = json.Unmarshal(b, &out)
	return out
}

func writeMinted(l []mintedKey) {
	if config.EnsureDir() != nil {
		return
	}
	b, _ := json.MarshalIndent(l, "", "  ")
	tmp := mintedFile() + ".tmp"
	if os.WriteFile(tmp, append(b, '\n'), 0o600) == nil {
		_ = os.Rename(tmp, mintedFile())
	}
}

func noteMinted(name string, c shortChild) {
	writeMinted(append(readMinted(), mintedKey{name, c.ID, c.Until}))
}

// sweepCloudflare deletes the tokens made from t whose hour is up.
func (a *App) sweepCloudflare(ctx context.Context, t *store.Token, token string) {
	l := readMinted()
	var keep []mintedKey
	tried := 0
	for _, m := range l {
		if m.Key == t.Name && !a.Now().Before(m.Until) && tried < 20 {
			tried++
			if cloudflareDelete(ctx, a.shortHTTP(), firstNonEmpty(t.APIURL, cloudflareAPI()), token, m.ID) == nil {
				continue
			}
		}
		keep = append(keep, m)
	}
	if len(keep) != len(l) {
		writeMinted(keep)
	}
}

// --- turning it on ------------------------------------------------------------

// prepareShort checks, before an edit turns on --short-lived, that commands
// can get keys from name, and returns the rights of Cloudflare's: those of
// the token itself without making tokens, or of the token like names.
func (a *App) prepareShort(name, like string) (json.RawMessage, error) {
	f, err := a.load()
	if err != nil {
		return nil, err
	}
	t := f.Get(name)
	if t == nil {
		return nil, noToken(f, name)
	}
	kind := shortKind(f, t)
	if like != "" && kind != "cloudflare" {
		return nil, usagef("--like is for Cloudflare tokens that make tokens for the hour")
	}
	if kind != "cloudflare" {
		return nil, nil
	}
	kr, err := a.keyring()
	if err != nil {
		return nil, err
	}
	v, err := kr.Fetch(name)
	if err != nil {
		return nil, fmt.Errorf("nothing was changed: cannot read %s: %w", name, err)
	}
	if strings.HasPrefix(v, "cfat_") {
		return nil, errors.New("nothing was changed: ocluso makes tokens from user tokens only, not from account tokens")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	base := firstNonEmpty(t.APIURL, cloudflareAPI())
	makes, rights, err := cloudflareParent(ctx, a.shortHTTP(), base, v)
	if err != nil {
		return nil, fmt.Errorf("nothing was changed: %v", err)
	}
	if !makes {
		return nil, fmt.Errorf("nothing was changed: Cloudflare says %s may not create tokens. Make one from the template \"Create additional tokens\", add it to ocluso, and turn this on for that one", name)
	}
	from := name
	if like != "" {
		o := f.Get(like)
		if o == nil {
			return nil, noToken(f, like)
		}
		ov, err := kr.Fetch(o.Name)
		if err != nil {
			return nil, fmt.Errorf("nothing was changed: cannot read %s: %w", o.Name, err)
		}
		if rights, err = cloudflareLike(ctx, a.shortHTTP(), base, v, ov); err != nil {
			return nil, fmt.Errorf("nothing was changed: %s: %v", o.Name, err)
		}
		from = o.Name
	}
	if !allows(rights) {
		if like != "" {
			return nil, fmt.Errorf("nothing was changed: %s may do nothing but read or make tokens, and tokens for the hour don't get that", like)
		}
		return nil, fmt.Errorf("nothing was changed: %s may only make tokens, so ocluso can't tell what the tokens it makes should be allowed to do. Name a Cloudflare key in ocluso that has those rights: ocluso edit %s --short-lived --like %s", name, name, otherCloudflare(f, name))
	}
	if from == name {
		a.printf("Tokens made from %s get its rights except making tokens: %s.\n", name, rightsText(rights))
	} else {
		a.printf("Tokens made from %s get the rights of %s, except making tokens: %s.\n", name, from, rightsText(rights))
	}
	return json.Marshal(rights)
}

// otherCloudflare names another Cloudflare key in f for an example.
func otherCloudflare(f *store.File, not string) string {
	for _, t := range f.Tokens {
		if t.Provider == "cloudflare" && t.Name != not && !t.MakesKeys {
			return t.Name
		}
	}
	return "CLOUDFLARE_API_TOKEN"
}

// guardParent puts the key that makes keys for the hour behind Touch ID, asked
// once an hour: else any program running as the user could have ocluso make
// as many as it likes.
func (a *App) guardParent(name string, p *args) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(name)
	kind := shortKind(f, t)
	if t != nil && t.SignIn != "" {
		return a.guardSignIn(t, p)
	}
	if t == nil || !t.ShortLived || kind != "tailscale" && kind != "cloudflare" && kind != "vault" && kind != "jfrog" && kind != "kube" {
		return nil
	}
	s := shortParent(f, t)
	as := ""
	switch kind {
	case "tailscale":
		as = ", as $TAILSCALE_API_KEY"
	case "vault":
		as = " and is revoked when the command ends, with what it read (at " + vaultAddr(t) + " only)"
	case "jfrog":
		as = ", with its user's permissions (made at " + strings.TrimRight(t.APIURL, "/") + " only)"
	case "kube":
		as = ", for the service account " + t.Kube.SA + " (kubectl and the other clients get it)"
	}
	a.printf("  Commands get a key made from %s that ends within the hour%s, never %s itself.\n", s.Name, as, s.Name)
	if isTouch(s) || p.has("no-touch-id") || p.has("touch-id") {
		return nil
	}
	if err := touchHere(); err != nil {
		a.printf("  This computer can't ask for Touch ID, so a program running as you can still have ocluso make keys from %s.\n", s.Name)
		return nil
	}
	a.printf("  To make them ocluso needs %s, so it asks for Touch ID from now on: once an hour in each terminal or AI agent conversation.\n", s.Name)
	if err := a.cmdEdit([]string{s.Name, "--touch-id", "--every", "1h"}); err != nil {
		return fmt.Errorf("commands get keys for the hour, but %s doesn't ask for Touch ID: %w. To try again: ocluso edit %s --touch-id --every 1h", s.Name, err, s.Name)
	}
	return nil
}

// shortOffer is a key from which commands could get keys for the hour.
type shortOffer struct {
	Name    string `json:"name"`
	Kind    string `json:"provider"`
	Command string `json:"command"`
}

// shortCandidates lists them: Tailscale OAuth clients, Cloudflare tokens
// that Cloudflare said may create tokens, and GitHub and GitLab tokens where
// ocluso knows an app to sign in through.
func shortCandidates(f *store.File) (out []shortOffer) {
	for _, t := range f.Tokens {
		kind := shortKind(f, t)
		if t.ShortLived || kind == "tailscale" && shortParent(f, t).Name != t.Name {
			continue // a client is listed by its secret
		}
		if kind == "tailscale" || kind == "cloudflare" && t.MakesKeys || kind == "github" || kind == "gitlab" || kind == "vault" || kind == "jfrog" || kind == "kube" && t.Kube.SA != "" {
			out = append(out, shortOffer{t.Name, kind, "ocluso edit " + t.Name + " --short-lived"})
		}
	}
	return out
}

// hintShort says which keys could give commands keys for the hour.
func (a *App) hintShort() {
	f, err := a.load()
	if err != nil || a.Agent {
		return
	}
	for _, o := range shortCandidates(f) {
		a.printf("%s could give commands keys that end within the hour: %s\n", o.Name, o.Command)
	}
}

// offerShort is asked after add stored name: if it is a key that can make keys
// for the hour, it says so, and a person at the terminal can turn that on.
// flag: they asked for it with --short-lived.
func (a *App) offerShort(name, value string, flag bool) error {
	f, err := a.load()
	if err != nil || a.Agent {
		return nil
	}
	t := f.Get(name)
	kind := shortKind(f, t)
	if flag && kind == "" {
		a.printf("  --short-lived needs the OAuth client's other half in ocluso. Once it is there: ocluso edit %s --short-lived\n", name)
		return nil
	}
	if kind == "" || kind == "aws" || t.ShortLived && !flag {
		return nil
	}
	if flag {
		return a.cmdEdit([]string{name, "--short-lived"})
	}
	guard := "behind Touch ID, asked once an hour,"
	if touchHere() != nil {
		guard = "where it is (this computer can't ask for Touch ID),"
	}
	switch kind {
	case "github", "gitlab":
		app, _ := signInApp(f, kind, t)
		through := "ocluso's app"
		if kind == "github" && app.Name != "" {
			through = "the GitHub App " + app.Name
		} else if kind == "gitlab" {
			through = "ocluso's GitLab application"
		}
		a.printf("%s can give commands keys that end after %s in place of this token: you sign in once in the browser, through %s, and ocluso keeps the sign-in %s Then delete this token at %s.\n", signInLabel[kind], signInLife[kind], through, strings.TrimSuffix(guard, ","), signInLabel[kind])
	case "jfrog":
		a.printf("JFrog can make a token from this one that ends after an hour, with its user's permissions. ocluso can keep this token %s and give commands those instead.\n", guard)
	case "vault":
		if strings.HasPrefix(value, "hvb.") { // a batch token can't make tokens
			return nil
		}
		a.printf("Vault can make a token from this one for each command, which ends within the hour and is revoked when the command ends, with the secrets it read. ocluso can keep this token %s and give commands those instead.\n", guard)
	case "tailscale":
		if s := shortParent(f, t); s.Name == name && !strings.HasPrefix(value, "tskey-client-") {
			return nil
		}
		a.printf("Tailscale can make keys that end after an hour from this OAuth client. ocluso can keep the client %s and give commands such a key as $TAILSCALE_API_KEY instead.\n", guard)
	case "cloudflare":
		if !a.stdinTTY() || strings.HasPrefix(value, "cfat_") { // asking Cloudflare is for when a person waits
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		makes, rights, err := cloudflareParent(ctx, a.shortHTTP(), firstNonEmpty(t.APIURL, cloudflareAPI()), value)
		if err != nil || !makes {
			return nil
		}
		_ = a.update(func(f *store.File) error {
			if x := f.Get(name); x != nil {
				x.MakesKeys = true
			}
			return nil
		})
		if !allows(rights) {
			a.printf("This token may create tokens. ocluso can give commands tokens made for the hour from it, with the rights of a token you use today: ocluso edit %s --short-lived --like %s\n", name, otherCloudflare(f, name))
			return nil
		}
		a.printf("This token may create tokens. ocluso can keep it %s and give commands a token made for the hour, with its other rights: %s.\n", guard, rightsText(rights))
	}
	if !a.stdinTTY() {
		a.printf("  To do that: ocluso edit %s --short-lived\n", name)
		return nil
	}
	if !a.confirm("Do that?") {
		a.printf("  Later: ocluso edit %s --short-lived\n", name)
		return nil
	}
	return a.cmdEdit([]string{name, "--short-lived"})
}

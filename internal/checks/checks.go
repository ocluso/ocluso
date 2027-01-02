// Package checks tests whether a token still works by calling its provider.
// Besides `ocluso log --to` and the daily look for a new release (package
// update), these are the only network calls ocluso makes by itself, and only
// when asked (`ocluso check`, or the GUI's periodic check).
package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ocluso/ocluso/internal/dotenv"
	"github.com/ocluso/ocluso/internal/redact"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/store"
)

// Result of a check. Never contains the value (messages are masked).
type Result struct {
	Status    string     `json:"status"` // valid | invalid | error | skipped
	Message   string     `json:"message,omitempty"`
	Identity  string     `json:"identity,omitempty"`
	Scopes    []string   `json:"scopes,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"` // from provider/JWT
	// NoExpiry is true when the provider confirmed the token never expires.
	NoExpiry bool `json:"no_expiry,omitempty"`
	// Unsure marks an "invalid" that may only mean the token lacks permission
	// for the endpoint used by the check (e.g. HTTP 403).
	Unsure bool `json:"-"`
	gone   bool // Unsure for other reasons, but the key itself is surely not accepted
}

// Dead reports whether r shows that the key is not accepted any more. A 403
// doesn't: it can come from a proxy, or mean that only this request is refused.
func (r Result) Dead() bool { return r.Status == "invalid" && (!r.Unsure || r.gone) }

// BackgroundEnv marks a process nobody is waiting for.
const BackgroundEnv = "OCLUSO_BACKGROUND"

// Env provides what a check needs besides the value.
type Env struct {
	HTTP *http.Client
	Now  func() time.Time
	// Lookup returns another token's value and metadata (for custom checks).
	Lookup func(name string) (string, *store.Token, error)
	// SkipPathDir is removed from PATH for check commands. Set it to the shim
	// directory when testing a value that isn't stored yet: a shim would
	// replace it with the stored one.
	SkipPathDir string
	// Agent is the agent that asked for the check, passed on to check commands
	// so an ocluso they start knows about it too.
	Agent string
	// Background keeps an ocluso started by a check command from reading
	// another secret manager, which could prompt the user.
	Background bool
}

// Detect guesses the provider from a value's well-known prefix.
func Detect(value string, envs ...string) string {
	if dotenv.IsRef(value) { // ocluso://NAME stands for a key; it isn't one
		return ""
	}
	for _, p := range table {
		if hasAny(value, p.Prefixes...) {
			return p.Name
		}
	}
	switch {
	case strings.HasPrefix(value, "AIza") && len(value) == 39:
		return "gemini"
	case hasAny(value, "AKIA", "ASIA") && len(value) == 20:
		return "aws"
	case LooksLikeJWT(value):
		for _, have := range envs { // JFrog's access tokens are JWTs
			if byEnv(have) == "jfrog" {
				return "jfrog"
			}
		}
		return "jwt"
	case PairFor("azure").Is(1, value): // no prefix, but a mark in the middle
		return "azure"
	}
	// Only now the variable name: NPM_TOKEN often holds a GitHub token.
	for _, have := range envs {
		if strings.HasPrefix(have, "AWS_SECRET_ACCESS_KEY") && len(value) == 40 {
			return "aws"
		}
		if p := byEnv(have); p != "" { // also CLOUDFLARE_API_TOKEN_2
			return p
		}
	}
	if strings.HasPrefix(value, "sk-") && len(value) > 30 {
		return "openai"
	}
	return ""
}

func hasAny(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// Run performs the check for t using value.
func Run(ctx context.Context, t *store.Token, value string, e Env) Result {
	if e.HTTP == nil {
		e.HTTP = &http.Client{Timeout: 15 * time.Second}
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	secrets := []redact.Secret{{Name: t.Name, Value: value}}
	var r Result
	if t.BaseURL != "" && t.Check == nil { // the provider must not get a company gateway's key
		return Result{Status: "skipped", Message: "a key for " + t.BaseURL + ", which ocluso does not check"}
	}
	provider := t.Provider
	if t.BaseURL != "" {
		provider = "custom"
	}
	switch provider {
	case "github":
		r = github(ctx, t, value, e)
	case "gitlab":
		r = gitlab(ctx, t, value, e)
	case "openai":
		r = bearerModels(ctx, e, api(t), "/v1/models", map[string]string{"Authorization": "Bearer " + value})
	case "anthropic":
		r = bearerModels(ctx, e, api(t), "/v1/models", map[string]string{"x-api-key": value, "anthropic-version": "2023-06-01"})
	case "gemini":
		r = bearerModels(ctx, e, api(t), "/v1beta/models", map[string]string{"x-goog-api-key": value})
	case "jwt":
		r = jwtCheck(value, e.Now())
	case "vault":
		r = vault(ctx, t, value, e)
	case "jfrog":
		r = jfrog(ctx, t, value, e)
	case "custom", "":
		if t.Check == nil {
			return Result{Status: "skipped", Message: "no check configured (set --provider or --check-cmd/--check-url)"}
		}
	case "aws":
		r = awsKey(ctx, t, value, e)
	case "tailscale":
		r = tailscaleKey(ctx, t, value, e)
	case "datadog":
		r = datadogKey(ctx, t, value, e)
	case "docker":
		r = dockerKey(ctx, t, value, e)
	case "azure":
		r = azureKey(ctx, t, value, e)
	default:
		p := find(t.Provider)
		if p == nil || p.Path == "" {
			return Result{Status: "error", Message: "unknown provider " + t.Provider}
		}
		r = generic(ctx, p, t, value, e)
	}
	// A custom check can complement a provider check (e.g. JWT + endpoint).
	if t.Check != nil && (t.Check.Command != "" || t.Check.URL != "") && (r.Status == "" || r.Status == "valid") {
		c := custom(ctx, t, value, e)
		if r.Status == "valid" && c.Status == "valid" {
			c.ExpiresAt, c.Identity = r.ExpiresAt, firstNonEmpty(c.Identity, r.Identity)
		}
		r = c
	}
	r.Message = redact.String(r.Message, secrets)
	r.Identity = redact.String(r.Identity, secrets)
	return r
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// TestAPI answers for every provider in test builds, where it is set.
var TestAPI string

func api(t *store.Token) string {
	if TestAPI != "" && t.APIURL == "" {
		return TestAPI
	}
	if t.APIURL != "" {
		return strings.TrimRight(t.APIURL, "/")
	}
	return DefaultAPI(t.Provider)
}

// unreachable says in a few words that a provider was not reached. The address
// itself stays out: it can hold a key.
func unreachable(err error) error {
	host := "the provider"
	var ue *url.Error
	if errors.As(err, &ue) {
		if u, perr := url.Parse(ue.URL); perr == nil && u.Host != "" {
			host = u.Hostname()
		}
		err = ue.Err
	}
	why := err.Error()
	var dns *net.DNSError
	switch {
	case errors.As(err, &dns):
		why = "its address was not found; are you online"
	case errors.Is(err, context.DeadlineExceeded) || ue != nil && ue.Timeout():
		why = "no answer"
	case errors.Is(err, syscall.ECONNREFUSED):
		why = "connection refused"
	}
	return fmt.Errorf("could not reach %s: %s", host, strings.SplitN(why, "?", 2)[0])
}

func get(ctx context.Context, e Env, url string, headers map[string]string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "ocluso-check")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.HTTP.Do(req)
	if err != nil {
		// Strip the URL's query (some APIs put keys there) from the error.
		return nil, nil, unreachable(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp, body, nil
}

func statusResult(resp *http.Response, body []byte) Result {
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return Result{Status: "valid", Message: "HTTP " + fmt.Sprint(resp.StatusCode)}
	case resp.StatusCode == 401:
		return Result{Status: "invalid", Message: "HTTP 401 Unauthorized (revoked, expired or wrong token)"}
	case resp.StatusCode == 403:
		if resp.Header.Get("X-RateLimit-Remaining") == "0" {
			return Result{Status: "error", Message: "HTTP 403 rate limited"}
		}
		return Result{Status: "invalid", Unsure: true, Message: "HTTP 403 Forbidden: " + snippet(body)}
	case resp.StatusCode == 429 || resp.StatusCode >= 500:
		return Result{Status: "error", Message: fmt.Sprintf("HTTP %d (provider problem, try later)", resp.StatusCode)}
	}
	return Result{Status: "invalid", Unsure: true, Message: fmt.Sprintf("HTTP %d: %s", resp.StatusCode, snippet(body))}
}

func snippet(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

// GitHub: GET /user. The response header GitHub-Authentication-Token-Expiration
// carries the PAT's real expiry (fine-grained and classic PATs with an expiry).
func github(ctx context.Context, t *store.Token, value string, e Env) Result {
	if strings.HasPrefix(value, "ghs_") {
		return githubApp(ctx, t, value, e)
	}
	resp, body, err := get(ctx, e, api(t)+"/user", map[string]string{
		"Authorization":        "Bearer " + value,
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	})
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	r := statusResult(resp, body)
	if r.Status != "valid" {
		return r
	}
	var u struct {
		Login string `json:"login"`
	}
	_ = json.Unmarshal(body, &u)
	r.Identity = u.Login
	if s := resp.Header.Get("X-OAuth-Scopes"); s != "" {
		for _, sc := range strings.Split(s, ",") {
			if sc = strings.TrimSpace(sc); sc != "" {
				r.Scopes = append(r.Scopes, sc)
			}
		}
	}
	if exp := resp.Header.Get("GitHub-Authentication-Token-Expiration"); exp != "" {
		if ts, ok := parseGitHubTime(exp); ok {
			r.ExpiresAt = &ts
		}
	} else if strings.HasPrefix(value, "ghp_") || strings.HasPrefix(value, "github_pat_") {
		r.NoExpiry = true
	}
	r.Message = "authenticated as " + u.Login
	return r
}

// GitHubAppAccepted is the message of a check that found a GitHub App's
// installation token: one that ends by itself within the hour.
const GitHubAppAccepted = "GitHub App token accepted (these expire within an hour)"

// GitHub App installation tokens (and Actions' GITHUB_TOKEN) belong to no
// user, so /user always refuses them.
func githubApp(ctx context.Context, t *store.Token, value string, e Env) Result {
	resp, body, err := get(ctx, e, api(t)+"/installation/repositories?per_page=1", map[string]string{
		"Authorization":        "Bearer " + value,
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	})
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	r := statusResult(resp, body)
	if resp.StatusCode == 403 && strings.Contains(string(body), "not accessible by integration") {
		r = Result{Status: "valid"} // authenticated, just not allowed to list repositories
	}
	if r.Status == "valid" {
		r.Message = GitHubAppAccepted
	}
	return r
}

func parseGitHubTime(s string) (time.Time, bool) {
	for _, layout := range []string{"2006-01-02 15:04:05 MST", "2006-01-02 15:04:05 -0700", time.RFC3339} {
		if ts, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return ts.UTC(), true
		}
	}
	return time.Time{}, false
}

// GitLab: GET /api/v4/personal_access_tokens/self (works for personal,
// project and group access tokens) returns active/revoked/expires_at.
func gitlab(ctx context.Context, t *store.Token, value string, e Env) Result {
	resp, body, err := get(ctx, e, api(t)+"/api/v4/personal_access_tokens/self", map[string]string{"PRIVATE-TOKEN": value})
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	r := statusResult(resp, body)
	if r.Status != "valid" {
		return r
	}
	var info struct {
		Name      string   `json:"name"`
		Active    bool     `json:"active"`
		Revoked   bool     `json:"revoked"`
		ExpiresAt *string  `json:"expires_at"`
		Scopes    []string `json:"scopes"`
		UserID    int      `json:"user_id"`
	}
	if err := json.Unmarshal(body, &info); err != nil {
		return Result{Status: "error", Message: "unexpected GitLab response"}
	}
	if info.Revoked || !info.Active {
		return Result{Status: "invalid", Message: "GitLab reports the token as revoked or inactive"}
	}
	r.Scopes = info.Scopes
	r.Identity = fmt.Sprintf("%s (user %d)", info.Name, info.UserID)
	if info.ExpiresAt != nil && *info.ExpiresAt != "" {
		if ts, err := time.Parse("2006-01-02", *info.ExpiresAt); err == nil {
			r.ExpiresAt = &ts
		}
	} else {
		r.NoExpiry = true
	}
	r.Message = "token " + info.Name + " active"
	return r
}

func bearerModels(ctx context.Context, e Env, base, path string, headers map[string]string) Result {
	resp, body, err := get(ctx, e, base+path, headers)
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	r := statusResult(resp, body)
	if r.Status == "invalid" && resp.StatusCode == 400 && strings.Contains(string(body), "API_KEY_INVALID") {
		r.Message, r.Unsure = "API key not valid", false
	}
	if r.Status == "valid" {
		r.Message = "API key accepted (listed models)"
	}
	return r
}

func custom(ctx context.Context, t *store.Token, value string, e Env) Result {
	c := t.Check
	secrets := []redact.Secret{{Name: t.Name, Value: value}}
	if c.Command != "" {
		env := map[string]string{}
		for _, n := range t.AllNames() {
			env[n] = value
		}
		for _, other := range c.With {
			if e.Lookup == nil {
				return Result{Status: "error", Message: "cannot load " + other}
			}
			v, ot, err := e.Lookup(other)
			if err != nil {
				return Result{Status: "error", Message: fmt.Sprintf("cannot load %s: %v", other, err)}
			}
			for _, n := range ot.AllNames() {
				env[n] = v
			}
			secrets = append(secrets, redact.Secret{Name: ot.Name, Value: v})
		}
		if e.Agent != "" {
			env["OCLUSO_AGENT"] = e.Agent
		}
		if e.Background {
			env[BackgroundEnv] = "1"
		}
		if e.SkipPathDir != "" {
			var dirs []string
			for _, d := range filepath.SplitList(os.Getenv("PATH")) {
				if filepath.Clean(d) != filepath.Clean(e.SkipPathDir) {
					dirs = append(dirs, d)
				}
			}
			env["PATH"] = strings.Join(dirs, string(os.PathListSeparator))
		}
		out, code, err := runner.CaptureContext(ctx, []string{"/bin/sh", "-c", c.Command}, env, secrets, "", 60*time.Second, 64*1024)
		if err != nil {
			return Result{Status: "error", Message: err.Error()}
		}
		last := lastLine(out)
		if code == 0 {
			return Result{Status: "valid", Message: "check command succeeded", Identity: truncate(last, 120)}
		}
		switch code {
		case 124, 126, 127, 130: // timed out, not executable, not found, cancelled
			return Result{Status: "error", Message: fmt.Sprintf("check command could not run (exit %d): %s", code, truncate(last, 200))}
		}
		return Result{Status: "invalid", Message: fmt.Sprintf("check command exited %d: %s", code, truncate(last, 200))}
	}
	if c.URL != "" {
		headers := map[string]string{}
		for _, h := range c.Headers {
			k, v, ok := strings.Cut(h, ":")
			if !ok {
				continue
			}
			headers[strings.TrimSpace(k)] = strings.ReplaceAll(strings.TrimSpace(v), "{{value}}", value)
		}
		if len(headers) == 0 {
			headers["Authorization"] = "Bearer " + value
		}
		resp, body, err := get(ctx, e, c.URL, headers)
		if err != nil {
			return Result{Status: "error", Message: err.Error()}
		}
		return statusResult(resp, body)
	}
	return Result{Status: "skipped", Message: "no check configured"}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

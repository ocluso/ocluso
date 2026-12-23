package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// Provider describes a service tokens belong to. Those with a Path are
// checked by the generic code below. How each API answers a bad token was
// tested on 2026-12-06: they all send 401 unless Bad says otherwise.
type Provider struct {
	Name     string   `json:"name"`
	Label    string   `json:"label"`
	Page     string   `json:"page,omitempty"` // where to create a new token
	Prefixes []string `json:"-"`              // what its tokens start with
	Envs     []string `json:"-"`              // usual variable names, for tokens without a prefix
	API      string   `json:"-"`
	Path     string   `json:"-"`
	Header   string   `json:"-"` // "Name: format"; default "Authorization: Bearer %s"
	Extra    string   `json:"-"` // one more header
	Post     string   `json:"-"` // body; makes it a POST
	Identity []string `json:"-"` // JSON paths to who the token belongs to
	Expiry   string   `json:"-"` // JSON path to its expiry
	Bad      string   `json:"-"` // text in a non-401 answer that means the token is invalid
	Limited  string   `json:"-"` // text in a 401 answer that means valid but restricted
	Shortest int      `json:"-"` // the length of its shortest keys, from its own documentation
}

var table = []Provider{
	{Name: "github", Label: "GitHub", Page: "https://github.com/settings/tokens", Prefixes: []string{"ghp_", "github_pat_", "gho_", "ghu_", "ghs_", "ghr_"}, API: "https://api.github.com"},
	{Name: "gitlab", Label: "GitLab", Page: "https://gitlab.com/-/user_settings/personal_access_tokens", Prefixes: []string{"glpat-", "gloas-", "gldt-", "glrt-", "glptt-"}, API: "https://gitlab.com"},
	{Name: "openai", Label: "OpenAI", Page: "https://platform.openai.com/api-keys", Prefixes: []string{"sk-proj-", "sk-svcacct-", "sk-admin-"}, API: "https://api.openai.com"},
	{Name: "anthropic", Label: "Anthropic", Page: "https://console.anthropic.com/settings/keys", Prefixes: []string{"sk-ant-"}, API: "https://api.anthropic.com"},
	{Name: "gemini", Label: "Gemini", Page: "https://aistudio.google.com/apikey", API: "https://generativelanguage.googleapis.com"},
	{Name: "aws", Label: "AWS", Page: "https://console.aws.amazon.com/iam/home#/security_credentials", API: "https://sts.amazonaws.com"},
	{Name: "jwt", Label: "JWT"},
	// JFrog and Vault have no address of their own: a key's is --api-url (jfrog.go, vault.go).
	{Name: "jfrog", Label: "JFrog", Envs: []string{"JFROG_ACCESS_TOKEN", "JF_ACCESS_TOKEN", "JFROG_CLI_ACCESS_TOKEN", "ARTIFACTORY_ACCESS_TOKEN"}},
	{Name: "vault", Label: "HashiCorp Vault", Prefixes: []string{"hvs.", "hvb."}, Envs: []string{"VAULT_TOKEN", "BAO_TOKEN"}},
	{Name: "custom", Label: "Custom check"},

	// Cloud and hosting
	{Name: "cloudflare", Label: "Cloudflare", Page: "https://dash.cloudflare.com/profile/api-tokens", Prefixes: []string{"cfut_"}, Envs: []string{"CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"}, Shortest: 37,
		API: "https://api.cloudflare.com", Path: "/client/v4/user/tokens/verify", Identity: []string{"result.id"}, Expiry: "result.expires_on"},
	{Name: "vercel", Label: "Vercel", Page: "https://vercel.com/account/settings/tokens", Prefixes: []string{"vcp_"}, Envs: []string{"VERCEL_TOKEN"},
		API: "https://api.vercel.com", Path: "/v5/user/tokens/current", Identity: []string{"token.name"}, Expiry: "token.expiresAt", Bad: `"invalidToken":true`},
	{Name: "netlify", Label: "Netlify", Page: "https://app.netlify.com/user/applications", Prefixes: []string{"nfp_"}, Envs: []string{"NETLIFY_AUTH_TOKEN"},
		API: "https://api.netlify.com", Path: "/api/v1/user", Identity: []string{"email", "full_name"}},
	{Name: "digitalocean", Label: "DigitalOcean", Page: "https://cloud.digitalocean.com/account/api/tokens", Prefixes: []string{"dop_v1_", "doo_v1_"}, Envs: []string{"DIGITALOCEAN_TOKEN", "DIGITALOCEAN_ACCESS_TOKEN"},
		API: "https://api.digitalocean.com", Path: "/v2/account", Identity: []string{"account.email"}},
	{Name: "heroku", Label: "Heroku", Page: "https://dashboard.heroku.com/account/applications", Prefixes: []string{"HRKU-"}, Envs: []string{"HEROKU_API_KEY"},
		API: "https://api.heroku.com", Path: "/account", Extra: "Accept: application/vnd.heroku+json; version=3", Identity: []string{"email"}},
	{Name: "render", Label: "Render", Page: "https://dashboard.render.com/u/settings", Prefixes: []string{"rnd_"}, Envs: []string{"RENDER_API_KEY"},
		API: "https://api.render.com", Path: "/v1/owners?limit=1"},
	{Name: "supabase", Label: "Supabase", Page: "https://supabase.com/dashboard/account/tokens", Prefixes: []string{"sbp_"}, Envs: []string{"SUPABASE_ACCESS_TOKEN"},
		API: "https://api.supabase.com", Path: "/v1/projects"},
	{Name: "neon", Label: "Neon", Page: "https://console.neon.tech/app/settings/api-keys", Prefixes: []string{"napi_"}, Envs: []string{"NEON_API_KEY"},
		API: "https://console.neon.tech", Path: "/api/v2/users/me", Identity: []string{"email"}},
	{Name: "terraform", Label: "HCP Terraform", Page: "https://app.terraform.io/app/settings/tokens", Envs: []string{"TFE_TOKEN", "TF_TOKEN_app_terraform_io"},
		API: "https://app.terraform.io", Path: "/api/v2/account/details", Identity: []string{"data.attributes.username"}},
	{Name: "pulumi", Label: "Pulumi", Page: "https://app.pulumi.com/account/tokens", Prefixes: []string{"pul-"}, Envs: []string{"PULUMI_ACCESS_TOKEN"},
		API: "https://api.pulumi.com", Path: "/api/user", Header: "Authorization: token %s", Identity: []string{"githubLogin", "email"}},

	// Developer tools
	{Name: "npm", Label: "npm", Page: "https://www.npmjs.com/settings/~/tokens", Prefixes: []string{"npm_"}, Envs: []string{"NPM_TOKEN"},
		API: "https://registry.npmjs.org", Path: "/-/whoami", Identity: []string{"username"}},
	{Name: "circleci", Label: "CircleCI", Page: "https://app.circleci.com/settings/user/tokens", Prefixes: []string{"CCIPAT_"}, Envs: []string{"CIRCLE_TOKEN", "CIRCLECI_TOKEN"},
		API: "https://circleci.com", Path: "/api/v2/me", Header: "Circle-Token: %s", Identity: []string{"login", "name"}},
	{Name: "buildkite", Label: "Buildkite", Page: "https://buildkite.com/user/api-access-tokens", Prefixes: []string{"bkua_"}, Envs: []string{"BUILDKITE_API_TOKEN"},
		API: "https://api.buildkite.com", Path: "/v2/access-token", Identity: []string{"user.email", "uuid"}},
	{Name: "snyk", Label: "Snyk", Page: "https://app.snyk.io/account", Prefixes: []string{"snyk_"}, Envs: []string{"SNYK_TOKEN"},
		API: "https://api.snyk.io", Path: "/rest/self?version=2024-10-15", Header: "Authorization: token %s", Identity: []string{"data.attributes.username", "data.attributes.name"}},
	{Name: "postman", Label: "Postman", Page: "https://go.postman.co/settings/me/api-keys", Prefixes: []string{"PMAK-"}, Envs: []string{"POSTMAN_API_KEY"},
		API: "https://api.getpostman.com", Path: "/me", Header: "X-Api-Key: %s", Identity: []string{"user.username"}},
	{Name: "sentry", Label: "Sentry", Page: "https://sentry.io/settings/account/api/auth-tokens/", Prefixes: []string{"sntryu_", "sntrys_"}, Envs: []string{"SENTRY_AUTH_TOKEN"},
		API: "https://sentry.io", Path: "/api/0/", Identity: []string{"user.email"}},
	{Name: "datadog", Label: "Datadog", Page: "https://app.datadoghq.com/organization-settings/api-keys", Envs: []string{"DD_API_KEY", "DATADOG_API_KEY", "DD_APP_KEY", "DATADOG_APP_KEY"},
		API: "https://api.datadoghq.com", Path: "/api/v1/validate", Header: "DD-API-KEY: %s"},
	{Name: "tailscale", Label: "Tailscale", Page: "https://login.tailscale.com/admin/settings/keys", Prefixes: []string{"tskey-api-", "tskey-client-"},
		Envs: []string{"TAILSCALE_API_KEY", "TAILSCALE_OAUTH_CLIENT_SECRET", "TAILSCALE_OAUTH_CLIENT_ID", "TS_API_CLIENT_SECRET", "TS_API_CLIENT_ID", "TS_OAUTH_CLIENT_SECRET", "TS_OAUTH_CLIENT_ID"},
		API:  "https://api.tailscale.com", Path: "/api/v2/tailnet/-/devices"},
	// Both are checked in pairs.go: a token with its username, a secret with its client and tenant.
	{Name: "docker", Label: "Docker Hub", Page: "https://app.docker.com/settings/personal-access-tokens", Prefixes: []string{"dckr_pat_", "dckr_oat_"},
		Envs: []string{"DOCKERHUB_TOKEN", "DOCKER_HUB_TOKEN", "DOCKERHUB_USERNAME", "DOCKER_HUB_USERNAME"}, API: "https://hub.docker.com"},
	{Name: "azure", Label: "Azure", Page: "https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
		Envs: []string{"AZURE_CLIENT_SECRET", "ARM_CLIENT_SECRET", "AZURE_CLIENT_ID", "ARM_CLIENT_ID", "AZURE_TENANT_ID", "ARM_TENANT_ID"}, API: "https://login.microsoftonline.com"},
	{Name: "pagerduty", Label: "PagerDuty", Page: "https://support.pagerduty.com/main/docs/api-access-keys", Envs: []string{"PAGERDUTY_TOKEN", "PAGERDUTY_API_KEY"},
		API: "https://api.pagerduty.com", Path: "/abilities", Header: "Authorization: Token token=%s"},

	// Work apps
	{Name: "slack", Label: "Slack", Page: "https://api.slack.com/apps", Prefixes: []string{"xoxb-", "xoxp-", "xoxe.xox"}, Envs: []string{"SLACK_BOT_TOKEN", "SLACK_TOKEN"},
		API: "https://slack.com", Path: "/api/auth.test", Post: " ", Identity: []string{"user", "team"}},
	{Name: "linear", Label: "Linear", Page: "https://linear.app/settings/account/security", Prefixes: []string{"lin_api_"}, Envs: []string{"LINEAR_API_KEY"},
		API: "https://api.linear.app", Path: "/graphql", Header: "Authorization: %s", Extra: "Content-Type: application/json", Post: `{"query":"{ viewer { email } }"}`, Identity: []string{"data.viewer.email"}},
	{Name: "notion", Label: "Notion", Page: "https://www.notion.so/profile/integrations", Prefixes: []string{"ntn_"}, Envs: []string{"NOTION_TOKEN", "NOTION_API_KEY"},
		API: "https://api.notion.com", Path: "/v1/users/me", Extra: "Notion-Version: 2022-06-28", Identity: []string{"name"}},
	{Name: "figma", Label: "Figma", Page: "https://www.figma.com/settings", Prefixes: []string{"figd_"}, Envs: []string{"FIGMA_TOKEN", "FIGMA_API_KEY"},
		API: "https://api.figma.com", Path: "/v1/me", Header: "X-Figma-Token: %s", Identity: []string{"email", "handle"}},
	{Name: "airtable", Label: "Airtable", Page: "https://airtable.com/create/tokens", Envs: []string{"AIRTABLE_API_KEY", "AIRTABLE_TOKEN"},
		API: "https://api.airtable.com", Path: "/v0/meta/whoami", Identity: []string{"email", "id"}},
	{Name: "asana", Label: "Asana", Page: "https://app.asana.com/0/my-apps", Envs: []string{"ASANA_ACCESS_TOKEN", "ASANA_TOKEN"},
		API: "https://app.asana.com", Path: "/api/1.0/users/me", Identity: []string{"data.email", "data.name"}},

	// Payments and email
	{Name: "stripe", Label: "Stripe", Page: "https://dashboard.stripe.com/apikeys", Prefixes: []string{"sk_live_", "sk_test_", "rk_live_", "rk_test_"}, Envs: []string{"STRIPE_API_KEY", "STRIPE_SECRET_KEY"},
		API: "https://api.stripe.com", Path: "/v1/balance"},
	{Name: "sendgrid", Label: "SendGrid", Page: "https://app.sendgrid.com/settings/api_keys", Prefixes: []string{"SG."}, Envs: []string{"SENDGRID_API_KEY"},
		API: "https://api.sendgrid.com", Path: "/v3/scopes"},
	{Name: "resend", Label: "Resend", Page: "https://resend.com/api-keys", Envs: []string{"RESEND_API_KEY"},
		API: "https://api.resend.com", Path: "/domains", Bad: "API key is invalid", Limited: "restricted_api_key"},

	// AI
	{Name: "typesafe", Label: "TypeSafe", Page: "https://console.typesafe.ai/keys", Envs: []string{"TYPESAFE_API_KEY"},
		API: "https://api.typesafe.ai", Path: "/v1/models"},
	{Name: "huggingface", Label: "Hugging Face", Page: "https://huggingface.co/settings/tokens", Prefixes: []string{"hf_"}, Envs: []string{"HF_TOKEN", "HUGGINGFACE_TOKEN"},
		API: "https://huggingface.co", Path: "/api/whoami-v2", Identity: []string{"name"}},
	{Name: "openrouter", Label: "OpenRouter", Page: "https://openrouter.ai/settings/keys", Prefixes: []string{"sk-or-"}, Envs: []string{"OPENROUTER_API_KEY"},
		API: "https://openrouter.ai", Path: "/api/v1/key", Expiry: "data.expires_at"},
	{Name: "groq", Label: "Groq", Page: "https://console.groq.com/keys", Prefixes: []string{"gsk_"}, Envs: []string{"GROQ_API_KEY"},
		API: "https://api.groq.com", Path: "/openai/v1/models"},
	{Name: "mistral", Label: "Mistral", Page: "https://console.mistral.ai/api-keys", Envs: []string{"MISTRAL_API_KEY"},
		API: "https://api.mistral.ai", Path: "/v1/models"},
	{Name: "xai", Label: "xAI", Page: "https://console.x.ai", Prefixes: []string{"xai-"}, Envs: []string{"XAI_API_KEY"},
		API: "https://api.x.ai", Path: "/v1/api-key", Identity: []string{"name"}, Bad: "Incorrect API key"},
	{Name: "deepseek", Label: "DeepSeek", Page: "https://platform.deepseek.com/api_keys", Envs: []string{"DEEPSEEK_API_KEY"},
		API: "https://api.deepseek.com", Path: "/models"},
	{Name: "cohere", Label: "Cohere", Page: "https://dashboard.cohere.com/api-keys", Envs: []string{"COHERE_API_KEY", "CO_API_KEY"},
		API: "https://api.cohere.com", Path: "/v1/models"},
	{Name: "replicate", Label: "Replicate", Page: "https://replicate.com/account/api-tokens", Prefixes: []string{"r8_"}, Envs: []string{"REPLICATE_API_TOKEN"},
		API: "https://api.replicate.com", Path: "/v1/account", Identity: []string{"username"}},
	{Name: "elevenlabs", Label: "ElevenLabs", Page: "https://elevenlabs.io/app/settings/api-keys", Envs: []string{"ELEVENLABS_API_KEY", "ELEVEN_API_KEY"},
		API: "https://api.elevenlabs.io", Path: "/v1/user", Header: "xi-api-key: %s", Bad: "invalid_api_key", Limited: "missing_permissions"},
}

// All lists every provider, sorted by label.
func All() []Provider {
	out := append([]Provider{}, table...)
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Label) < strings.ToLower(out[j].Label) })
	return out
}

// Can says what ocluso learns about a provider's keys when it checks them,
// and whether a key can cancel itself there. A note says when one only works
// for some keys, or needs something more. The tests run every check and
// cancel against made-up answers, so this stays true.
type Can struct {
	Check    bool              `json:"check"`    // whether the key works
	Identity bool              `json:"identity"` // whose key it is
	Scopes   bool              `json:"scopes"`   // what it may do
	Expiry   bool              `json:"expiry"`   // when it ends, from the provider
	Cancel   bool              `json:"cancel"`   // it can cancel itself: Cancel
	Notes    map[string]string `json:"notes,omitempty"`
}

// Capabilities says what ocluso can do with a provider's keys. Those in the
// table follow from their Identity and Expiry; the others from their code.
func Capabilities(name string) Can {
	p := find(name)
	if p == nil {
		return Can{}
	}
	c := Can{Check: true, Identity: len(p.Identity) > 0, Expiry: p.Expiry != "", Cancel: Cancels(&store.Token{Provider: name}) != "", Notes: map[string]string{}}
	switch name {
	case "github":
		c.Identity, c.Scopes, c.Expiry = true, true, true
		c.Notes["check"] = "app tokens (ghs_): only whether they work"
		c.Notes["scopes"] = "classic tokens only"
		c.Notes["expiry"] = "personal access tokens that have an end date"
		c.Notes["cancel"] = "not app tokens, not GitHub Enterprise"
	case "gitlab":
		c.Identity, c.Scopes, c.Expiry = true, true, true
		c.Notes["cancel"] = "access tokens (glpat-) only"
	case "aws":
		c.Identity = true
		c.Notes["check"] = "needs both halves in ocluso"
		c.Notes["cancel"] = "switches it off (undo in the console); needs iam:UpdateAccessKey"
	case "jwt":
		c.Identity, c.Expiry = true, true
		c.Notes["check"] = "reads it here, without verifying the signature"
		c.Notes["identity"] = "from the token itself"
		c.Notes["expiry"] = "from the token itself"
	case "custom":
		c.Notes["check"] = "runs your --check-cmd or --check-url"
	case "jfrog":
		c.Identity, c.Scopes, c.Expiry = true, true, true
		c.Notes["check"] = "at the key's --api-url"
		c.Notes["identity"] = "from the token itself"
		c.Notes["scopes"] = "from the token itself"
		c.Notes["expiry"] = "from the token itself"
	case "vault":
		c.Identity, c.Scopes, c.Expiry = true, true, true
		c.Notes["check"] = "at the key's --api-url"
		c.Notes["scopes"] = "its policies"
	case "cloudflare":
		c.Notes["check"] = "user tokens only, not account tokens"
		c.Notes["identity"] = "only the token's id"
	case "vercel":
		c.Notes["identity"] = "only the token's name"
	case "xai":
		c.Notes["identity"] = "only the key's name"
	case "npm":
		c.Notes["cancel"] = "not if npm asks for a one-time code"
	case "tailscale":
		c.Notes["check"] = "API keys, and OAuth clients with both halves in ocluso"
	case "datadog":
		c.Notes["check"] = "an application key needs its API key in ocluso"
	case "docker":
		c.Notes["check"] = "needs the username and the token in ocluso"
	case "azure":
		c.Notes["check"] = "a service principal's secret, with its client ID and tenant ID in ocluso"
	}
	if len(c.Notes) == 0 {
		c.Notes = nil
	}
	return c
}

// Providers lists the names of all providers.
var Providers = func() []string {
	out := make([]string, len(table))
	for i, p := range table {
		out[i] = p.Name
	}
	return out
}()

func find(name string) *Provider {
	for i := range table {
		if table[i].Name == name {
			return &table[i]
		}
	}
	return nil
}

// DefaultAPI returns the default base URL for a provider.
func DefaultAPI(provider string) string {
	if p := find(provider); p != nil {
		return p.API
	}
	return ""
}

// generic checks a token against a provider from the table.
func generic(ctx context.Context, p *Provider, t *store.Token, value string, e Env) Result {
	if p.Name == "cloudflare" && strings.HasPrefix(value, "cfat_") {
		return Result{Status: "skipped", Message: "Cloudflare can't verify account-owned tokens without the account ID"}
	}
	method, body := http.MethodGet, io.Reader(nil)
	if p.Post != "" {
		method, body = http.MethodPost, strings.NewReader(strings.TrimSpace(p.Post))
	}
	req, err := http.NewRequestWithContext(ctx, method, api(t)+p.Path, body)
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	header := p.Header
	if header == "" {
		header = "Authorization: Bearer %s"
	}
	name, format, _ := strings.Cut(header, ": ")
	req.Header.Set("User-Agent", "ocluso-check")
	req.Header.Set(name, fmt.Sprintf(format, value))
	if k, v, ok := strings.Cut(p.Extra, ": "); ok {
		req.Header.Set(k, v)
	}
	client := *e.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // never forward the token
	resp, err := client.Do(req)
	if err != nil {
		return Result{Status: "error", Message: unreachable(err).Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	text := string(raw)
	code := resp.StatusCode
	limited := Result{Status: "valid", Message: "accepted by " + p.Label + " (limited permissions)"}
	switch {
	case p.Limited != "" && strings.Contains(text, p.Limited):
		return limited
	case code == 401 && p.Name == "cloudflare" && !strings.HasPrefix(value, "cfut_"):
		return Result{Status: "error", Message: "Cloudflare did not recognise it as a user token; it can't verify account-owned tokens this way"}
	case code == 401:
		return Result{Status: "invalid", Message: "HTTP 401 Unauthorized (revoked, expired or wrong token)"}
	case code >= 400 && p.Bad != "" && strings.Contains(strings.ReplaceAll(text, " ", ""), strings.ReplaceAll(p.Bad, " ", "")):
		return Result{Status: "invalid", Message: fmt.Sprintf("rejected by %s (HTTP %d)", p.Label, code)}
	case code == 403 && p.Name == "datadog": // also what a key for another region gets
		return Result{Status: "invalid", Unsure: true, Message: "HTTP 403: rejected. If your account is on another Datadog site, set its API URL"}
	case code == 403 && resp.Header.Get("X-RateLimit-Remaining") != "0" && strings.HasPrefix(strings.TrimSpace(text), "{"):
		return limited // these APIs answer 401 to a bad token, so 403 means it is real
	case code < 200 || code > 299:
		return Result{Status: "error", Message: fmt.Sprintf("unexpected answer from %s: HTTP %d", p.Label, code)}
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Result{Status: "error", Message: "unexpected answer from " + p.Label}
	}
	// Two APIs report a bad token with HTTP 200.
	if p.Name == "slack" && jsonAt(doc, "ok") != "true" {
		switch why := jsonAt(doc, "error"); why {
		case "invalid_auth", "token_revoked", "token_expired", "account_inactive", "not_authed":
			return Result{Status: "invalid", Message: "Slack says: " + why}
		default:
			return Result{Status: "error", Message: "Slack says: " + truncate(why, 60)}
		}
	}
	if s := jsonAt(doc, "result.status"); p.Name == "cloudflare" && s != "active" {
		return Result{Status: "invalid", Message: "Cloudflare reports the token as " + truncate(s, 30)}
	}
	r := Result{Status: "valid", Message: "accepted by " + p.Label}
	for _, path := range p.Identity {
		if id := jsonAt(doc, path); id != "" {
			r.Identity = truncate(id, 120)
			break
		}
	}
	if p.Expiry != "" {
		if ts, ok := parseExpiry(jsonAt(doc, p.Expiry)); ok {
			r.ExpiresAt = &ts
		} else {
			r.NoExpiry = true
		}
	}
	return r
}

// jsonAt returns the scalar at a dotted path, or "".
func jsonAt(doc any, path string) string {
	for _, k := range strings.Split(path, ".") {
		m, ok := doc.(map[string]any)
		if !ok {
			return ""
		}
		doc = m[k]
	}
	switch v := doc.(type) {
	case string:
		return v
	case bool:
		return fmt.Sprint(v)
	case float64:
		return fmt.Sprintf("%.0f", v)
	}
	return ""
}

// parseExpiry reads RFC 3339 or milliseconds since 1970.
func parseExpiry(s string) (time.Time, bool) {
	if ts, err := time.Parse(time.RFC3339, s); err == nil {
		return ts.UTC(), true
	}
	var ms int64
	if n, _ := fmt.Sscanf(s, "%d", &ms); n == 1 && ms > 1e12 {
		return time.UnixMilli(ms).UTC(), true
	}
	return time.Time{}, false
}

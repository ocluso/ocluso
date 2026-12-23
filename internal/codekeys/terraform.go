package codekeys

import (
	"bytes"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// A Terraform provider reads its key from a variable that the code never names.
// Some take one of several: all are named, and the user picks.
var providerVar = map[string][]string{
	"border0": {"BORDER0_TOKEN"}, "cloudflare": {"CLOUDFLARE_API_TOKEN"}, "datadog": {"DD_API_KEY", "DD_APP_KEY"}, "digitalocean": {"DIGITALOCEAN_TOKEN"},
	"doppler": {"DOPPLER_TOKEN"}, "fastly": {"FASTLY_API_KEY"}, "github": {"GITHUB_TOKEN"}, "gitlab": {"GITLAB_TOKEN"}, "grafana": {"GRAFANA_AUTH"},
	"hcloud": {"HCLOUD_TOKEN"}, "heroku": {"HEROKU_API_KEY"}, "linode": {"LINODE_TOKEN"}, "neon": {"NEON_API_KEY"}, "okta": {"OKTA_API_TOKEN"},
	"pagerduty": {"PAGERDUTY_TOKEN"}, "scalr": {"SCALR_TOKEN"}, "sentry": {"SENTRY_AUTH_TOKEN"}, "supabase": {"SUPABASE_ACCESS_TOKEN"},
	"tailscale": {"TAILSCALE_OAUTH_CLIENT_ID", "TAILSCALE_OAUTH_CLIENT_SECRET", "TAILSCALE_API_KEY"}, "tfe": {"TFE_TOKEN"}, "vercel": {"VERCEL_API_TOKEN"},
}

// These sign in with a profile, a login or a file of their own, not a key in a variable.
var ownLogin = map[string]bool{"aws": true, "google": true, "google-beta": true, "azurerm": true, "azuread": true, "kubernetes": true, "helm": true}

var (
	providerRe = regexp.MustCompile(`(?m)^[ \t]*provider[ \t]+"([a-z0-9_-]+)"[ \t]*\{([^{}]*)`)
	// The block gets its key in another way.
	givenRe = regexp.MustCompile(`(?m)(?:^|[ \t])(?:(?:api_)?(?:token|key|auth|access_token|auth_token)|oauth_client_(?:id|secret))[ \t]*=`)
)

func findProviders(b []byte) (out []Use) {
	for _, m := range providerRe.FindAllSubmatchIndex(b, -1) {
		if givenRe.Match(b[m[4]:m[5]]) {
			continue
		}
		for _, v := range providerVar[string(b[m[2]:m[3]])] {
			out = append(out, Use{Name: v, Line: 1 + bytes.Count(b[:m[2]], []byte("\n"))})
		}
	}
	return out
}

// Provider is a provider block that ocluso doesn't know the key of, and that
// is given none in the code: its key comes from a variable all the same.
type Provider struct {
	Name string `json:"name"`
	File string `json:"file"`
	Line int    `json:"line"`
}

// Providers lists them in dir, each once. A key the user keeps under the
// provider's name (border0: BORDER0_TOKEN) is likely the one.
func Providers(dir string) (out []Provider) {
	seen := map[string]bool{}
	walkTerraform(dir, func(rel string, b []byte) {
		for _, m := range providerRe.FindAllSubmatchIndex(b, -1) {
			n := string(b[m[2]:m[3]])
			if seen[n] || providerVar[n] != nil || ownLogin[n] || givenRe.Match(b[m[4]:m[5]]) {
				continue
			}
			seen[n] = true
			out = append(out, Provider{Name: n, File: rel, Line: 1 + bytes.Count(b[:m[2]], []byte("\n"))})
		}
	})
	return out
}

// walkTerraform reads the Terraform and OpenTofu files in dir, within Scan's limits.
func walkTerraform(dir string, look func(rel string, b []byte)) {
	end, left := time.Now().Add(maxTime/2), maxFiles
	_ = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if left--; left < 0 || time.Now().After(end) {
			return filepath.SkipAll
		}
		if err != nil || e.IsDir() && path != dir && skipRe.MatchString(e.Name()) {
			if e != nil && e.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if ext := strings.ToLower(filepath.Ext(path)); e.Type().IsRegular() && (ext == ".tf" || ext == ".tofu") && !testRe.MatchString(e.Name()) {
			if rel, err := filepath.Rel(dir, path); err == nil {
				look(rel, read(path))
			}
		}
		return nil
	})
}

// HasTerraform reports Terraform or OpenTofu code in dir or below it.
func HasTerraform(dir string) (found bool) {
	end, left := time.Now().Add(maxTime/2), maxFiles
	_ = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if left--; left < 0 || time.Now().After(end) {
			return filepath.SkipAll
		}
		if err != nil || e.IsDir() && path != dir && skipRe.MatchString(e.Name()) {
			if e != nil && e.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if ext := strings.ToLower(filepath.Ext(path)); !e.IsDir() && (ext == ".tf" || ext == ".tofu") {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

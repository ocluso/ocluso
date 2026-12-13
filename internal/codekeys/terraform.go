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
var providerVar = map[string]string{
	"cloudflare": "CLOUDFLARE_API_TOKEN", "datadog": "DD_API_KEY", "digitalocean": "DIGITALOCEAN_TOKEN", "doppler": "DOPPLER_TOKEN",
	"fastly": "FASTLY_API_KEY", "github": "GITHUB_TOKEN", "gitlab": "GITLAB_TOKEN", "grafana": "GRAFANA_AUTH", "hcloud": "HCLOUD_TOKEN",
	"heroku": "HEROKU_API_KEY", "linode": "LINODE_TOKEN", "neon": "NEON_API_KEY", "okta": "OKTA_API_TOKEN", "pagerduty": "PAGERDUTY_TOKEN",
	"scalr": "SCALR_TOKEN", "sentry": "SENTRY_AUTH_TOKEN", "supabase": "SUPABASE_ACCESS_TOKEN", "tfe": "TFE_TOKEN", "vercel": "VERCEL_API_TOKEN",
}

var (
	providerRe = regexp.MustCompile(`(?m)^[ \t]*provider[ \t]+"([a-z0-9_-]+)"[ \t]*\{([^{}]*)`)
	// The block gets its key in another way.
	givenRe = regexp.MustCompile(`(?m)(?:^|[ \t])(?:api_)?(?:token|key|auth|access_token|auth_token)[ \t]*=`)
)

func findProviders(b []byte) (out []Use) {
	for _, m := range providerRe.FindAllSubmatchIndex(b, -1) {
		if v := providerVar[string(b[m[2]:m[3]])]; v != "" && !givenRe.Match(b[m[4]:m[5]]) {
			out = append(out, Use{Name: v, Line: 1 + bytes.Count(b[:m[2]], []byte("\n"))})
		}
	}
	return out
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

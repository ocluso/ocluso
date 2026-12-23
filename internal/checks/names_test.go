package checks

import (
	"strings"
	"testing"
)

func TestFromName(t *testing.T) {
	for name, want := range map[string]string{
		// A provider's usual name, with an ending or more around it.
		"CLOUDFLARE_API_TOKEN": "cloudflare", "CLOUDFLARE_API_TOKEN_2": "cloudflare", "CF_API_TOKEN_PROD": "cloudflare",
		"NPM_TOKEN_V2_OLD": "npm", "ACME_NPM_TOKEN": "npm", "DD_API_KEY_BOOZ_ALLEN": "datadog", "DATADOG_APP_KEY": "datadog", "DD_APP_KEY_2": "datadog",
		// A provider's own name as one part.
		"BOOZ_ALLEN_CLOUDFLARE_TOKEN": "cloudflare", "DATADOG_BOOZ_ALLEN": "datadog", "GITHUB_TOKEN_TEST": "github",
		"MY_OPENAI_KEY": "openai", "SLACK_BOT_TOKEN_WORK": "slack",
		// Two providers: none, the user chooses.
		"GITHUB_TOKEN_FOR_GITLAB_MIRROR": "", "NPM_TOKEN_FOR_GITHUB": "",
		// Settings, and keys that a provider's check doesn't take.
		"CLOUDFLARE_ACCOUNT_ID": "", "CLOUDFLARE_API_TOKEN_URL": "", "STRIPE_WEBHOOK_SECRET": "", "GITHUB_CLIENT_SECRET": "",
		"STRIPE_PUBLISHABLE_KEY": "", "SENTRY_DSN": "", "SLACK_APP_TOKEN": "",
		// Names that only look alike, and those that say too little.
		"ACME_CO_API_KEY": "", "GITHUBBER_TOKEN": "", "TERRAFORM_LOGIN_TRUEFOUNDRY_SCALR_IO": "", "AWS_REGION": "", "API_TOKEN": "",
	} {
		if got, _ := FromName(name); got != want {
			t.Errorf("FromName(%s) = %q, want %q", name, got, want)
		}
	}
	if _, both := FromName("GITHUB_TOKEN_FOR_GITLAB_MIRROR"); strings.Join(both, ",") != "github,gitlab" {
		t.Errorf("both: %v", both)
	}
	if _, both := FromName("API_TOKEN"); both != nil {
		t.Errorf("none: %v", both)
	}
}

// The usual name with an ending also counts where a value is judged by its name.
func TestDetectByName(t *testing.T) {
	for _, c := range [][3]string{
		{"0123456789abcdef", "CLOUDFLARE_API_TOKEN_2", "cloudflare"}, {"0123456789abcdef", "NPM_TOKEN_PROD", "npm"},
		{"0123456789abcdef", "HF_TOKEN_PATH", ""}, {"0123456789abcdef", "BOOZ_ALLEN_CLOUDFLARE_TOKEN", ""}, // only add guesses that far
	} {
		if got := Detect(c[0], c[1]); got != c[2] {
			t.Errorf("Detect(%s) = %q, want %q", c[1], got, c[2])
		}
	}
}

func TestTooShort(t *testing.T) {
	for _, c := range []struct {
		provider, value string
		short           bool
	}{
		{"cloudflare", "abc123", true}, {"cloudflare", strings.Repeat("a1", 18), true}, {"cloudflare", strings.Repeat("a1", 20), false},
		{"github", "ghp_abc123", true}, {"github", "ghp_" + strings.Repeat("aB3", 12), false},
		{"github", "abc123", false},  // no prefix: GitHub's length isn't known then
		{"datadog", "abc123", false}, // no known length
		{"", "abc", false}, {"nope", "abc", false},
	} {
		if got := TooShort(c.provider, c.value); (got != "") != c.short {
			t.Errorf("TooShort(%s, %s) = %q", c.provider, c.value, got)
		}
	}
	if got := TooShort("cloudflare", "abc123"); got != "it is 6 characters, far shorter than Cloudflare keys are" {
		t.Errorf("message: %q", got)
	}
}

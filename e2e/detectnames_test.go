package e2e

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// add goes by a key's name when its value has no known format, says what it
// took, and warns about a value too short to be a whole key.
func TestAddProviderFromName(t *testing.T) {
	s := newSandbox(t)
	provider := func(name string) string {
		t.Helper()
		out, _, _ := s.tw("", nil, "list", "--json")
		var l struct {
			Tokens []struct{ Name, Provider string } `json:"tokens"`
		}
		must(t, json.Unmarshal([]byte(out), &l) == nil, "list: %s", out)
		for _, x := range l.Tokens {
			if x.Name == name {
				return x.Provider
			}
		}
		t.Fatalf("%s not listed: %s", name, out)
		return ""
	}

	out, errb, code := s.tw(randomToken("", 40), nil, "add", "CLOUDFLARE_API_TOKEN_2", "--stdin")
	must(t, code == 0 && strings.Contains(out, "provider: cloudflare (from its name; change with: ocluso edit CLOUDFLARE_API_TOKEN_2 --provider"), "ending: %s %s", out, errb)
	must(t, !strings.Contains(errb, "far shorter"), "a whole key: %s", errb)
	must(t, provider("CLOUDFLARE_API_TOKEN_2") == "cloudflare", "stored provider")

	out, errb, code = s.tw(randomToken("", 20), nil, "add", "BOOZ_ALLEN_CLOUDFLARE_TOKEN", "--stdin")
	must(t, code == 0 && strings.Contains(out, "provider: cloudflare (from its name"), "a word in the name: %s %s", out, errb)
	must(t, strings.Contains(errb, "is the whole key there? it is 20 characters, far shorter than Cloudflare keys are. If part is missing: ocluso rotate BOOZ_ALLEN_CLOUDFLARE_TOKEN"), "short: %s", errb)

	out, errb, code = s.tw(randomToken("", 32), nil, "add", "GITHUB_TOKEN_FOR_GITLAB_MIRROR", "--stdin")
	must(t, code == 0 && strings.Contains(out, "provider: none, so no check: the name has github and gitlab in it. Choose one: ocluso edit GITHUB_TOKEN_FOR_GITLAB_MIRROR --provider github"), "two providers: %s %s", out, errb)
	must(t, provider("GITHUB_TOKEN_FOR_GITLAB_MIRROR") == "", "two providers, stored")

	// The format still comes first, and says so.
	out, _, _ = s.tw(randomToken("ghp_", 36), nil, "add", "DATADOG_GH", "--stdin")
	must(t, strings.Contains(out, "provider: github (from the token format"), "format: %s", out)
	// --provider decides.
	out, _, _ = s.tw(randomToken("", 32), nil, "add", "DATADOG_OTHER", "--stdin", "--provider", "none")
	must(t, !strings.Contains(out, "provider:"), "--provider none: %s", out)
}

// A variable whose name says it is an address is not a key, also with TOKEN
// in its name; a key's own format still counts.
func TestEndpointIsNotAKey(t *testing.T) {
	b := newEnvBox(t)
	key := randomToken("ghp_", 36)
	b.write(filepath.Join(b.repo, ".env"), "OAUTH2_TOKEN_ENDPOINT=login.acme.io/oauth2/v2.0/token\nTOKEN_HOST=auth2.acme-internal.io\nOIDC_TOKEN_URI=/connect/token2\nSIGNING_TOKEN_ENDPOINT="+key+"\n")
	out, errb, _ := b.in(b.repo, nil, "convert", "--dry-run", "--json")
	for _, n := range []string{"OAUTH2_TOKEN_ENDPOINT", "TOKEN_HOST", "OIDC_TOKEN_URI"} {
		must(t, !strings.Contains(out, `"`+n+`"`), "%s counted: %s %s", n, out, errb)
	}
	must(t, strings.Contains(out, `"SIGNING_TOKEN_ENDPOINT"`), "a key in a known format: %s %s", out, errb)
}

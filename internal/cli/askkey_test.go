package cli

import (
	"testing"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// A program that manages other services' keys still has one key of its own.
func TestKeyOf(t *testing.T) {
	f := &store.File{}
	for prog, want := range map[string]string{
		"pulumi":   "PULUMI_ACCESS_TOKEN", // also usual for the Tailscale and Datadog keys
		"gh":       "GITHUB_TOKEN",
		"wrangler": "CLOUDFLARE_API_TOKEN",
		"tofu":     "", // many keys, none its own
		"npm":      "", // two of its own
		"nothing":  "",
	} {
		if got := keyOf(f, prog); got != want {
			t.Errorf("keyOf(%q) = %q, want %q", prog, got, want)
		}
	}
	f.Tokens = []*store.Token{{Name: "DD_API_KEY", Commands: []string{"pulumi"}}}
	if got := keyOf(f, "pulumi"); got != "DD_API_KEY" {
		t.Errorf("a linked key comes first: got %q", got)
	}
}

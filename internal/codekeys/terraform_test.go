package codekeys

import "testing"

func TestProviders(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "prod/providers.tf", "terraform {}\n\nprovider \"cloudflare\" {}\nprovider \"aws\" {\n  region = \"eu-west-1\"\n}\n")
	put(t, dir, "prod/given.tf", "provider \"datadog\" {\n  api_key = var.key\n}\n# provider \"github\" {}\n")
	put(t, dir, "prod/.terraform/x/providers.tf", "provider \"gitlab\" {}\n")
	uses, whole := Scan(dir, all)
	if !whole || names(uses) != "CLOUDFLARE_API_TOKEN" || uses[0].Line != 3 {
		t.Fatalf("got %v", uses)
	}
}

// Tailscale takes an OAuth client or an API key: all are named. A provider
// that ocluso has no entry for is listed, to be matched with the user's keys.
func TestProvidersMore(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "providers.tf", "# Reads BORDER0_TOKEN\nprovider \"border0\" {}\nprovider \"tailscale\" {}\nprovider \"aws\" {}\nprovider \"acme-dns\" {\n  token = var.t\n}\n")
	put(t, dir, "given.tf", "provider \"tailscale\" {\n  alias = \"b\"\n  oauth_client_id = var.id\n}\n")
	put(t, dir, "tests/x.tf", "provider \"stripe\" {}\n")
	uses, _ := Scan(dir, all)
	if names(uses) != "BORDER0_TOKEN TAILSCALE_API_KEY TAILSCALE_OAUTH_CLIENT_ID TAILSCALE_OAUTH_CLIENT_SECRET" {
		t.Fatalf("got %v", uses)
	}
	put(t, dir, "more.tf", "provider \"netbird\" {}\nprovider \"netbird\" {\n  alias = \"b\"\n}\n")
	ps := Providers(dir)
	if len(ps) != 1 || ps[0].Name != "netbird" || ps[0].File != "more.tf" || ps[0].Line != 1 {
		t.Fatalf("got %v", ps)
	}
}

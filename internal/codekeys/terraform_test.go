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

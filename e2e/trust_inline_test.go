package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Someone who types a command in a folder whose file changed since they
// trusted it is asked there, and the command goes on with the keys.
func TestTrustAsksAtCommand(t *testing.T) {
	s := newSandbox(t)
	s.tw(randomToken("ghp_", 36), nil, "add", "GITHUB_TOKEN")
	s.tw(randomToken("cf_", 37), nil, "add", "CLOUDFLARE_API_TOKEN")
	repo := filepath.Join(s.root, "infra")
	os.MkdirAll(repo, 0o755)
	decl := filepath.Join(repo, ".ocluso.toml")
	os.WriteFile(decl, []byte("tokens = [\"GITHUB_TOKEN\"]\ncommands = [\"tofu\"]\n"), 0o644)
	os.WriteFile(filepath.Join(s.fakebin, "tofu"), []byte("#!/bin/sh\necho \"cf=${CLOUDFLARE_API_TOKEN:+set} gh=${GITHUB_TOKEN:+set}\"\n"), 0o755)
	_, errb, code := s.run(repo, "", s.env(), twBin, "trust", "--yes")
	must(t, code == 0, "trust: %s", errb)
	os.WriteFile(decl, []byte("tokens = [\"GITHUB_TOKEN\", \"CLOUDFLARE_API_TOKEN\"]\ncommands = [\"tofu\"]\n"), 0o644)

	// Without a terminal nothing is asked: scripts, CI and agents get the refusal.
	out, errb, _ := s.run(repo, "", s.env(), twBin, "shim-exec", "tofu")
	must(t, strings.Contains(out, "cf= ") && strings.Contains(errb, "has changed since you trusted it") && !strings.Contains(errb, "[y/N]"), "no terminal: %s | %s", out, errb)

	out, _ = s.typed(repo, []string{"Trust this file? [y/N] ", "n"}, "shim-exec", "tofu")
	must(t, strings.Contains(out, "CLOUDFLARE_API_TOKEN (new)") && !strings.Contains(out, "GITHUB_TOKEN (new)") && strings.Contains(out, "cf= "), "said no: %s", out)
	must(t, strings.Count(out, "has changed since you trusted it") == 1 && strings.Contains(out, "not trusted, so tofu goes on without CLOUDFLARE_API_TOKEN, GITHUB_TOKEN"), "said briefly: %s", out)

	out, _ = s.typed(repo, []string{"Trust this file? [y/N] ", "y"}, "shim-exec", "tofu")
	must(t, strings.Contains(out, "Going on with tofu") && strings.Contains(out, "cf=set gh=set") && !strings.Contains(out, "NOT injected"), "said yes: %s", out)
	out, _ = s.typed(repo, nil, "shim-exec", "tofu")
	must(t, strings.Contains(out, "cf=set gh=set") && !strings.Contains(out, "[y/N]"), "asked once: %s", out)
}

// A Terraform provider that ocluso has no entry for is matched with the
// user's keys by its name; a folder with no code at all asks for names.
func TestProjectInitProviderKeys(t *testing.T) {
	s := newSandbox(t)
	s.tw(randomToken("b0_", 40), nil, "add", "BORDER0_TOKEN")
	s.tw(randomToken("nb_", 40), nil, "add", "NETBIRD_TOKEN")
	repo := filepath.Join(s.root, "pam")
	os.MkdirAll(repo, 0o755)
	os.WriteFile(filepath.Join(repo, "providers.tf"), []byte("provider \"border0\" {}\nprovider \"netbird\" {}\n"), 0o644)
	out, errb, code := s.run(repo, "", s.env(), twBin, "project", "init")
	must(t, code != 0 && strings.Contains(errb, "Its code reads: BORDER0_TOKEN, NETBIRD_TOKEN"), "providers: %s %s", out, errb)

	empty := filepath.Join(s.root, "empty")
	os.MkdirAll(empty, 0o755)
	_, errb, code = s.run(empty, "", s.env(), twBin, "project", "init")
	must(t, code != 0 && strings.Contains(errb, "ocluso project init NAME") && !strings.Contains(errb, "GITHUB_TOKEN"), "no terminal: %s", errb)
	out, code = s.typed(empty, []string{"Which keys does this project need?", "NETBIRD_TOKEN", "Return for none", ""}, "project", "init")
	b, _ := os.ReadFile(filepath.Join(empty, ".ocluso.toml"))
	must(t, code == 0 && strings.Contains(string(b), `tokens = ["NETBIRD_TOKEN"]`), "typed: %s\n%s", out, b)
}

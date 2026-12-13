package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// With the app integration `op whoami` fails in every new terminal, so only
// the list of accounts tells a working setup from one that can't work.
func TestBackendSays1PasswordState(t *testing.T) {
	for _, c := range []struct{ name, script, want string }{
		{"app integration", `[ "$1" = account ] && echo '[{"url":"my.1password.com"}]' && exit 0; echo '[ERROR] account is not signed in' >&2; exit 1`,
			"1Password: connected; it may ask for approval"},
		{"no account", `[ "$1" = account ] && exit 0; echo '[ERROR] no account found for filter' >&2; exit 1`,
			"1Password: not connected. To use it, open the 1Password app"},
		{"signed in", `echo '{"url":"my.1password.com"}'`, "1Password: signed in"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, out, _ := testApp(t)
			t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "")
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "op"), []byte("#!/bin/sh\n"+c.script+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+":/usr/bin:/bin")
			if err := a.cmdBackend(nil); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), c.want) {
				t.Fatalf("got %q, want %q", out, c.want)
			}
		})
	}
}

func TestAddFromTwice(t *testing.T) {
	a, _, _ := testApp(t)
	const ref = "op://Personal/Stripe/credential"
	if err := a.update(func(f *store.File) error {
		f.Tokens = append(f.Tokens, &store.Token{Name: "K", Env: []string{"K"}, Store: "op", From: ref})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for from, want := range map[string]string{ref: "set up already", "op://Personal/Other/credential": "ocluso edit K --from"} {
		if err := a.cmdAdd([]string{"K", "--from", from}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("--from %s: got %v, want %q", from, err, want)
		}
	}
}

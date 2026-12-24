package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Vault tokens for one command. The Vault token in ocluso stays there, behind
// Touch ID once an hour, and each command gets a child token made from it
// that ends within the hour, and is revoked as soon as the command ends when
// ocluso waits for it (ocluso run does, unless --no-mask). Revoking a token
// revokes the dynamic secrets read with it, so database or cloud credentials
// that the command reads with `vault read …/creds/…` go with it.
// https://developer.hashicorp.com/vault/api-docs/auth/token#create-token
// https://developer.hashicorp.com/vault/docs/concepts/tokens#token-hierarchies-and-orphan-tokens
//
// The token goes only to the address the key was set up with (its --api-url),
// never to $VAULT_ADDR as a command finds it, which anything could set.

const vaultLife = time.Hour

func vaultAddr(t *store.Token) string { return strings.TrimRight(t.APIURL, "/") }

// vaultCall sends a request to Vault with token and reads its JSON answer.
func (a *App) vaultCall(ctx context.Context, addr, path, token string, body any, out any) (int, error) {
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr+path, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("Content-Type", "application/json")
	if ns := os.Getenv("VAULT_NAMESPACE"); ns != "" {
		req.Header.Set("X-Vault-Namespace", ns)
	}
	code, raw, err := send(a.shortHTTP(), req)
	if err != nil {
		return 0, errors.New("could not reach Vault at " + hostOf(addr))
	}
	if out != nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, out)
	}
	return code, nil
}

type vaultAnswer struct {
	Auth struct {
		Token string `json:"client_token"`
		TTL   int    `json:"lease_duration"`
	} `json:"auth"`
	Errors []string `json:"errors"`
}

// vaultChild makes a token from parent that ends after life.
func (a *App) vaultChild(ctx context.Context, addr, parent string, life time.Duration) (string, time.Time, error) {
	var ans vaultAnswer
	ttl := fmt.Sprintf("%ds", int(life/time.Second))
	code, err := a.vaultCall(ctx, addr, "/v1/auth/token/create", parent, map[string]any{
		"ttl": ttl, "explicit_max_ttl": ttl, "renewable": false, "display_name": "ocluso", "meta": map[string]string{"made_by": "ocluso"},
	}, &ans)
	switch {
	case err != nil:
		return "", time.Time{}, err
	case code == 403:
		return "", time.Time{}, errors.New("Vault doesn't let it make tokens (HTTP 403): its policies need update on auth/token/create, or it has ended")
	case code != 200 || ans.Auth.Token == "":
		return "", time.Time{}, fmt.Errorf("Vault made no token (HTTP %d%s)", code, vaultSays(ans.Errors))
	}
	ends := time.Duration(ans.Auth.TTL) * time.Second
	if ends <= 0 || ends > life {
		ends = life
	}
	return ans.Auth.Token, a.Now().Add(ends), nil
}

func vaultSays(errs []string) string {
	if len(errs) == 0 {
		return ""
	}
	return ": " + strings.Join(errs, "; ")
}

// vaultRevoke revokes child, and with it what was read with it.
func (a *App) vaultRevoke(ctx context.Context, addr, child string) error {
	code, err := a.vaultCall(ctx, addr, "/v1/auth/token/revoke-self", child, nil, nil)
	if err == nil && code >= 300 {
		err = fmt.Errorf("HTTP %d", code)
	}
	return err
}

// shortenVault is shorten for Vault tokens: the command gets a child of t,
// never t itself.
func (a *App) shortenVault(f *store.File, r *resolved, t *store.Token, values map[string]string, done map[string]bool) error {
	if done[t.Name] {
		return nil
	}
	done[t.Name] = true
	v := values[t.Name]
	addr := vaultAddr(t)
	switch {
	case v == "":
		return fmt.Errorf("%s only makes Vault tokens for one command, so the command needs %s", t.Name, t.Name)
	case addr == "":
		return fmt.Errorf("ocluso doesn't know where %s's Vault is: ocluso edit %s --api-url https://vault.example:8200", t.Name, t.Name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	child, until, err := a.vaultChild(ctx, addr, v, vaultLife)
	if err != nil {
		a.audit(audit.Entry{Event: "failed", Via: "vault", Tokens: []string{t.Name}, Command: a.asked(), Result: "no temporary key: " + why(err)})
		return err
	}
	given := false
	for k, x := range r.env {
		if x == v {
			r.env[k], given = child, true
		}
	}
	if !given {
		_ = a.vaultRevoke(ctx, addr, child)
		return fmt.Errorf("%s only makes Vault tokens for one command, so the command needs %s", t.Name, t.Name)
	}
	a.handed(t.Name, child)
	r.secrets = append(r.secrets, redact.Secret{Name: t.Name, Value: child})
	a.audit(audit.Entry{Event: "mint", Via: "vault", Tokens: []string{t.Name}, Command: a.asked(), Result: "temporary key, until " + until.Local().Format("15:04")},
		redact.Secret{Name: t.Name, Value: child})
	r.keys.closeAfter(closeFunc(func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return a.vaultRevoke(ctx, addr, child) // if this fails, the token still ends within the hour
	}))
	return nil
}

// prepareVault checks, before an edit turns on --short-lived for a Vault
// token, that Vault lets it make tokens, and returns the address that the
// token will only ever be sent to: its --api-url, or $VAULT_ADDR now, which
// the person at the terminal sees.
func (a *App) prepareVault(t *store.Token, given string) (string, error) {
	addr := strings.TrimRight(firstNonEmpty(given, firstNonEmpty(t.APIURL, os.Getenv("VAULT_ADDR"))), "/")
	if addr == "" {
		return "", fmt.Errorf("nothing was changed: say where Vault is: ocluso edit %s --short-lived --api-url https://vault.example:8200", t.Name)
	}
	if u, err := url.Parse(addr); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" || u.User != nil {
		return "", fmt.Errorf("nothing was changed: %q is not Vault's address", addr)
	}
	kr, err := a.keyring()
	if err != nil {
		return "", err
	}
	v, err := kr.Fetch(t.Name)
	if err != nil {
		return "", fmt.Errorf("nothing was changed: cannot read %s: %w", t.Name, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	child, _, err := a.vaultChild(ctx, addr, v, time.Minute)
	if err != nil {
		return "", fmt.Errorf("nothing was changed: %s at %s: %v", t.Name, addr, err)
	}
	if err := a.vaultRevoke(ctx, addr, child); err != nil {
		return "", fmt.Errorf("nothing was changed: Vault made a token from %s, but didn't let it revoke itself (%v), so ocluso couldn't end the ones it makes when their command ends", t.Name, err)
	}
	if strings.HasPrefix(addr, "http://") {
		a.printf("  Vault is at %s, without https: the tokens cross the network in the open.\n", addr)
	}
	return addr, nil
}

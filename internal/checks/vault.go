package checks

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// vault checks a Vault token with auth/token/lookup-self, at the key's own
// address: Vault has none that all keys share.
// https://developer.hashicorp.com/vault/api-docs/auth/token#lookup-a-token-self
func vault(ctx context.Context, t *store.Token, value string, e Env) Result {
	addr := strings.TrimRight(t.APIURL, "/")
	if TestAPI != "" && addr == "" {
		addr = TestAPI
	}
	if addr == "" {
		return Result{Status: "skipped", Message: "ocluso doesn't know where its Vault is: ocluso edit " + t.Name + " --api-url https://vault.example:8200"}
	}
	resp, body, err := get(ctx, e, addr+"/v1/auth/token/lookup-self", map[string]string{"X-Vault-Token": value})
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	if resp.StatusCode == 403 { // Vault's answer to a token it doesn't know
		return Result{Status: "invalid", Message: "Vault refuses it (HTTP 403)"}
	}
	r := statusResult(resp, body)
	if r.Status != "valid" {
		return r
	}
	var info struct {
		Data struct {
			DisplayName string   `json:"display_name"`
			Policies    []string `json:"policies"`
			ExpireTime  *string  `json:"expire_time"`
			Type        string   `json:"type"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &info) != nil {
		return Result{Status: "error", Message: "unexpected Vault response"}
	}
	r.Identity, r.Scopes = info.Data.DisplayName, info.Data.Policies
	r.Message = "token " + firstNonEmpty(info.Data.Type, "service") + " active"
	if info.Data.ExpireTime != nil && *info.Data.ExpireTime != "" {
		if ts, err := time.Parse(time.RFC3339Nano, *info.Data.ExpireTime); err == nil {
			r.ExpiresAt = &ts
		}
	} else {
		r.NoExpiry = true
	}
	return r
}

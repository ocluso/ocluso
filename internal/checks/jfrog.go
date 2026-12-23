package checks

import (
	"context"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// jfrog checks a JFrog access token at the key's own platform address (each
// customer has one), by listing the tokens it may see. Who it is, what it may
// do and when it ends come from the token, a JWT.
// https://docs.jfrog.com/administration/reference/getTokens
func jfrog(ctx context.Context, t *store.Token, value string, e Env) Result {
	addr := strings.TrimRight(t.APIURL, "/")
	if TestAPI != "" && addr == "" {
		addr = TestAPI
	}
	c, _ := ParseJWT(value)
	fill := func(r Result) Result {
		if c != nil {
			r.Identity = JFrogUser(c.Sub)
			r.Scopes = strings.Fields(c.Scp)
			r.ExpiresAt = c.Exp
			r.NoExpiry = c.Exp == nil
		}
		return r
	}
	if addr == "" {
		return Result{Status: "skipped", Message: "ocluso doesn't know its JFrog address: ocluso edit " + t.Name + " --api-url https://ACME.jfrog.io"}
	}
	resp, body, err := get(ctx, e, addr+"/access/api/v1/tokens", map[string]string{"Authorization": "Bearer " + value})
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	r := statusResult(resp, body)
	if r.Status != "valid" {
		return r
	}
	r.Message = "token active"
	return fill(r)
}

// JFrogUser is the user name in a JFrog token's subject, "jfac@ID/users/NAME".
func JFrogUser(sub string) string {
	if _, name, ok := strings.Cut(sub, "/users/"); ok {
		return name
	}
	return sub
}

package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/ocluso/ocluso/internal/redact"
	"github.com/ocluso/ocluso/internal/store"
)

// A few providers let a key cancel itself, with nothing but that key. Their
// documentation was read on 2026-12-08:
//
//	GitHub     POST /credentials/revoke, unauthenticated, 202. For leaked tokens,
//	           whoever finds them. The owner gets an email.
//	GitLab     DELETE /personal_access_tokens/self, 204
//	Slack      auth.revoke
//	Buildkite  DELETE /v2/access-token, 204
//	Vercel     DELETE /v3/user/tokens/current, 200
//	npm        DELETE /-/user/token/TOKEN, which is what `npm logout` sends
//	AWS        iam:UpdateAccessKey with Status=Inactive. The user needs that
//	           permission. The one that can be undone.

// Cancels says what cancelling t would do, or "" if its provider has no way.
// It goes by t alone, so nothing has to be read to show a plan.
func Cancels(t *store.Token) string {
	if t.BaseURL != "" || t.AWSProfile != "" || t.KeyFile != nil || t.Kube != nil {
		return ""
	}
	if t.APIURL != "" && t.Provider != "gitlab" { // GitHub Enterprise Server and the like
		return ""
	}
	switch t.Provider {
	case "github":
		return "GitHub revokes it and sends you an email"
	case "gitlab", "buildkite", "vercel", "npm":
		return find(t.Provider).Label + " revokes it"
	case "slack":
		return "Slack revokes it; a bot also leaves its channels"
	case "aws":
		return "AWS switches it off; you can switch it on again in the console"
	}
	return ""
}

// Cancel has the provider cancel value. Status is "cancelled", "invalid" (it
// didn't work any more), "refused" or "error". The answer alone is not proof:
// check the key afterwards.
func Cancel(ctx context.Context, t *store.Token, value string, e Env) Result {
	secrets := []redact.Secret{{Name: t.Name, Value: value}}
	var r Result
	switch {
	case Cancels(t) == "":
		return Result{Status: "refused", Message: "its provider has no way for a key to cancel itself"}
	case t.Provider == "aws":
		var more []redact.Secret
		r, more = cancelAWS(ctx, t, value, e)
		secrets = append(secrets, more...)
	default:
		r = cancelHTTP(ctx, t, value, e)
	}
	r.Message = redact.String(r.Message, secrets)
	return r
}

func cancelHTTP(ctx context.Context, t *store.Token, value string, e Env) Result {
	label := find(t.Provider).Label
	method, path, body := http.MethodDelete, "", io.Reader(nil)
	header := http.Header{"User-Agent": {"ocluso"}}
	switch t.Provider {
	case "github":
		if !hasAny(value, "ghp_", "github_pat_", "gho_", "ghu_", "ghr_") {
			return Result{Status: "refused", Message: "GitHub only revokes personal and app user tokens this way"}
		}
		b, _ := json.Marshal(map[string][]string{"credentials": {value}})
		method, path, body = http.MethodPost, "/credentials/revoke", strings.NewReader(string(b))
		header.Set("Accept", "application/vnd.github+json")
		header.Set("Content-Type", "application/json")
	case "gitlab":
		path = "/api/v4/personal_access_tokens/self"
		header.Set("PRIVATE-TOKEN", value)
	case "buildkite":
		path = "/v2/access-token"
	case "vercel":
		path = "/v3/user/tokens/current"
	case "npm":
		path = "/-/user/token/" + url.PathEscape(value)
	case "slack":
		method, path = http.MethodPost, "/api/auth.revoke"
	}
	if t.Provider != "github" && t.Provider != "gitlab" {
		header.Set("Authorization", "Bearer "+value)
	}
	req, err := http.NewRequestWithContext(ctx, method, api(t)+path, body)
	if err != nil {
		return Result{Status: "error", Message: "could not ask " + label} // err can hold the address, and so the key
	}
	req.Header = header
	client := *e.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // never forward the key
	resp, err := client.Do(req)
	if err != nil {
		return Result{Status: "error", Message: unreachable(err).Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	code := resp.StatusCode
	if t.Provider == "slack" && code == 200 {
		var doc any
		_ = json.Unmarshal(raw, &doc)
		switch why := jsonAt(doc, "error"); {
		case jsonAt(doc, "revoked") == "true":
			return Result{Status: "cancelled", Message: "revoked by Slack"}
		case why == "invalid_auth" || why == "token_revoked" || why == "token_expired" || why == "account_inactive":
			return Result{Status: "invalid", Message: "Slack says: " + why}
		default:
			return Result{Status: "refused", Message: "Slack says: " + truncate(why, 60)}
		}
	}
	switch {
	case code >= 200 && code <= 299:
		return Result{Status: "cancelled", Message: "revoked by " + label}
	case code == 401:
		return Result{Status: "invalid", Message: label + " no longer accepts it (HTTP 401)"}
	case code >= 400 && code <= 499:
		return Result{Status: "refused", Message: fmt.Sprintf("%s refused (HTTP %d)", label, code)}
	}
	return Result{Status: "error", Message: fmt.Sprintf("unexpected answer from %s: HTTP %d", label, code)}
}

func cancelAWS(ctx context.Context, t *store.Token, value string, e Env) (Result, []redact.Secret) {
	c, secrets, problem := AWSPair(t, value, e)
	if problem != nil {
		return Result{Status: "refused", Message: problem.Message}, secrets
	}
	if c.Session != "" {
		return Result{Status: "refused", Message: "a temporary key can't be switched off; it ends by itself"}, secrets
	}
	base := "https://iam.amazonaws.com"
	if TestAPI != "" {
		base = TestAPI
	}
	doc, code, err := awsCall(ctx, base, "iam", url.Values{"Action": {"UpdateAccessKey"}, "Version": {"2010-05-08"}, "AccessKeyId": {c.ID}, "Status": {"Inactive"}}.Encode(), c, e)
	switch why := jsonAt(doc, "Error.Code"); {
	case err != nil:
		return Result{Status: "error", Message: err.Error()}, secrets
	case code == 200:
		return Result{Status: "cancelled", Message: "switched off by AWS"}, secrets
	case why == "InvalidClientTokenId":
		return Result{Status: "invalid", Message: "AWS no longer accepts it"}, secrets
	case why == "AccessDenied":
		return Result{Status: "refused", Message: "this user may not switch off its own keys (iam:UpdateAccessKey)"}, secrets
	default:
		return Result{Status: "refused", Message: fmt.Sprintf("AWS refused (HTTP %d %s)", code, truncate(why, 60))}, secrets
	}
}

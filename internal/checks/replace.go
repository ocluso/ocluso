package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// Two providers let ocluso make the new key and end the old one itself, for
// `ocluso replace`. Their documentation was read on 2026-12-24; none of this
// was tried with a real account.
//
//	AWS     iam:CreateAccessKey without a user name makes a key for the user
//	        whose key signs the request; it is active at once. Then
//	        iam:UpdateAccessKey with Status=Inactive for the old one, which
//	        can be undone. The user needs both permissions for itself.
//	OpenAI  Only with an organization's admin key. No call makes a key for a
//	        person: POST /v1/organization/projects/P/service_accounts makes a
//	        service account and returns its key. The old key is found in
//	        GET .../projects/P/api_keys by its redacted value, and ended with
//	        DELETE .../api_keys/ID.
//
// Stripe has no call for either: a key is rotated on its Dashboard. GitHub
// has none that makes a personal token; it does revoke one (cancel.go).

// AWSBase is where t's access key is checked (STS).
func AWSBase(t *store.Token) string { return api(t) }

func iamBase() string {
	if TestAPI != "" {
		return TestAPI
	}
	return "https://iam.amazonaws.com"
}

// AWSNewKey has AWS make another access key for the user c belongs to.
func AWSNewKey(ctx context.Context, c AWSCreds, e Env) (AWSCreds, error) {
	if c.Session != "" || strings.HasPrefix(c.ID, "ASIA") {
		return AWSCreds{}, errors.New("a temporary key can't make keys; it ends by itself")
	}
	doc, code, err := awsCall(ctx, iamBase(), "iam", url.Values{"Action": {"CreateAccessKey"}, "Version": {"2010-05-08"}}.Encode(), c, e)
	if err != nil {
		return AWSCreds{}, err
	}
	const at = "CreateAccessKeyResponse.CreateAccessKeyResult.AccessKey."
	n := AWSCreds{ID: jsonAt(doc, at+"AccessKeyId"), Secret: jsonAt(doc, at+"SecretAccessKey")}
	switch why := jsonAt(doc, "Error.Code"); {
	case code == 200 && n.ID != "" && n.Secret != "":
		return n, nil
	case code == 200:
		return AWSCreds{}, errors.New("AWS said yes but sent no key")
	case why == "LimitExceeded":
		return AWSCreds{}, errors.New("AWS makes no more keys for this user: it has as many as AWS allows. Delete one that nothing uses, then try again")
	case why == "AccessDenied":
		return AWSCreds{}, errors.New("this user may not make keys for itself (iam:CreateAccessKey)")
	case why == "InvalidClientTokenId":
		return AWSCreds{}, errors.New("AWS no longer accepts the old key, so it can't make the new one")
	default:
		return AWSCreds{}, fmt.Errorf("AWS refused (HTTP %d %s)", code, truncate(why, 60))
	}
}

// AWSKeyOff switches the access key id off, signed with by, a key of the same
// user. It is not deleted: the console can switch it on again.
func AWSKeyOff(ctx context.Context, by AWSCreds, id string, e Env) error {
	return awsKeyCall(ctx, by, url.Values{"Action": {"UpdateAccessKey"}, "Version": {"2010-05-08"}, "AccessKeyId": {id}, "Status": {"Inactive"}}, "switch off its own keys (iam:UpdateAccessKey)", e)
}

// AWSDeleteKey deletes the access key id for good, signed with by.
func AWSDeleteKey(ctx context.Context, by AWSCreds, id string, e Env) error {
	return awsKeyCall(ctx, by, url.Values{"Action": {"DeleteAccessKey"}, "Version": {"2010-05-08"}, "AccessKeyId": {id}}, "delete its own keys (iam:DeleteAccessKey)", e)
}

func awsKeyCall(ctx context.Context, by AWSCreds, q url.Values, right string, e Env) error {
	doc, code, err := awsCall(ctx, iamBase(), "iam", q.Encode(), by, e)
	switch why := jsonAt(doc, "Error.Code"); {
	case err != nil:
		return err
	case code == 200:
		return nil
	case why == "AccessDenied":
		return fmt.Errorf("this user may not %s", right)
	default:
		return fmt.Errorf("AWS refused (HTTP %d %s)", code, truncate(why, 60))
	}
}

// OpenAIKey is where one project key is, for the admin API.
type OpenAIKey struct{ Project, ID, Owner string }

// openAI sends one admin request and decodes the answer. Errors never hold
// the admin key: it only travels in a header.
func openAI(ctx context.Context, t *store.Token, admin, method, path string, body any, e Env) (doc any, code int, err error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, api(t)+"/v1/organization"+path, rd)
	if err != nil {
		return nil, 0, errors.New("could not ask OpenAI")
	}
	req.Header.Set("Authorization", "Bearer "+admin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ocluso")
	client := *e.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // never forward the key
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, unreachable(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = json.Unmarshal(raw, &doc)
	return doc, resp.StatusCode, nil
}

func openAIProblem(code int, what string) error {
	switch code {
	case 401:
		return errors.New("OpenAI does not accept the admin key (HTTP 401)")
	case 403:
		return fmt.Errorf("the admin key may not %s (HTTP 403)", what)
	}
	return fmt.Errorf("OpenAI refused to %s (HTTP %d)", what, code)
}

// openAIList reads every page of a list.
func openAIList(ctx context.Context, t *store.Token, admin, path, what string, e Env, each func(map[string]any)) error {
	after := ""
	for page := 0; page < 50; page++ {
		q := "?limit=100"
		if after != "" {
			q += "&after=" + url.QueryEscape(after)
		}
		doc, code, err := openAI(ctx, t, admin, http.MethodGet, path+q, nil, e)
		if err != nil {
			return err
		}
		if code != 200 {
			return openAIProblem(code, what)
		}
		m, _ := doc.(map[string]any)
		rows, _ := m["data"].([]any)
		for _, r := range rows {
			if x, ok := r.(map[string]any); ok {
				each(x)
			}
		}
		if after = jsonAt(doc, "last_id"); jsonAt(doc, "has_more") != "true" || after == "" || len(rows) == 0 {
			return nil
		}
	}
	return nil
}

// redactedIs reports whether redacted, as OpenAI lists a key ("sk-abc...xyz"),
// can be value: its start and its end, with dots or stars between.
func redactedIs(redacted, value string) bool {
	cut := strings.IndexAny(redacted, ".*…•")
	if cut < 0 {
		return false
	}
	head, tail := redacted[:cut], strings.TrimLeft(redacted[cut:], ".*…•")
	return len(head) >= 3 && len(tail) >= 3 && len(head)+len(tail) < len(value) && strings.HasPrefix(value, head) && strings.HasSuffix(value, tail)
}

// OpenAIFind looks through the organization's projects for the key that
// value is. Only its start and end are listed, so two keys can look the
// same: then it is an error, and nothing is guessed.
func OpenAIFind(ctx context.Context, t *store.Token, admin, value string, e Env) (OpenAIKey, error) {
	var projects []string
	if err := openAIList(ctx, t, admin, "/projects", "list the projects", e, func(p map[string]any) {
		if id, _ := p["id"].(string); id != "" {
			projects = append(projects, id)
		}
	}); err != nil {
		return OpenAIKey{}, err
	}
	var found []OpenAIKey
	for _, p := range projects {
		if err := openAIList(ctx, t, admin, "/projects/"+url.PathEscape(p)+"/api_keys", "list a project's keys", e, func(k map[string]any) {
			id, _ := k["id"].(string)
			red, _ := k["redacted_value"].(string)
			if id != "" && redactedIs(red, value) {
				found = append(found, OpenAIKey{Project: p, ID: id, Owner: jsonAt(k, "owner.type")})
			}
		}); err != nil {
			return OpenAIKey{}, err
		}
	}
	switch len(found) {
	case 0:
		return OpenAIKey{}, errors.New("no project of this organization lists the old key")
	case 1:
		return found[0], nil
	}
	return OpenAIKey{}, fmt.Errorf("%d keys of this organization start and end like the old one, and OpenAI shows no more of them", len(found))
}

// OpenAINewKey makes a service account called name in the project, and
// returns the key OpenAI gives it. That key belongs to the project, not to a
// person.
func OpenAINewKey(ctx context.Context, t *store.Token, admin, project, name string, e Env) (string, error) {
	doc, code, err := openAI(ctx, t, admin, http.MethodPost, "/projects/"+url.PathEscape(project)+"/service_accounts", map[string]string{"name": name}, e)
	if err != nil {
		return "", err
	}
	if code != 200 && code != 201 {
		return "", openAIProblem(code, "make a service account")
	}
	v := jsonAt(doc, "api_key.value")
	if v == "" {
		return "", errors.New("OpenAI made a service account but sent no key")
	}
	return v, nil
}

// OpenAIDeleteKey deletes one project key.
func OpenAIDeleteKey(ctx context.Context, t *store.Token, admin string, k OpenAIKey, e Env) error {
	_, code, err := openAI(ctx, t, admin, http.MethodDelete, "/projects/"+url.PathEscape(k.Project)+"/api_keys/"+url.PathEscape(k.ID), nil, e)
	if err != nil {
		return err
	}
	if code != 200 && code != 204 {
		return openAIProblem(code, "delete the old key")
	}
	return nil
}

package checks

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/redact"
	"github.com/ocluso/ocluso/internal/store"
)

// AWSCreds is one set of AWS credentials.
type AWSCreds struct{ ID, Secret, Session string }

// awsKey checks an access key. It is two tokens: t is either half, and the
// other is found by its usual variable name (or the first --with token).
func awsKey(ctx context.Context, t *store.Token, value string, e Env) Result {
	c, secrets, problem := AWSPair(t, value, e)
	if problem != nil {
		return *problem
	}
	r := AWSIdentity(ctx, api(t), c, e)
	r.Unsure = true // the other half may need replacing too
	r.Message = redact.String(r.Message, secrets)
	return r
}

// AWSPair finds the whole access key that value is one half of.
func AWSPair(t *store.Token, value string, e Env) (c AWSCreds, secrets []redact.Secret, problem *Result) {
	if e.Lookup == nil {
		return c, nil, &Result{Status: "error", Message: "cannot load the other half of the key"}
	}
	half := func(env string) (string, error) {
		v, o, err := e.Lookup(env)
		if err == nil {
			secrets = append(secrets, redact.Secret{Name: o.Name, Value: v})
		}
		return v, err
	}
	// AWS_ACCESS_KEY_ID_PROD belongs with AWS_SECRET_ACCESS_KEY_PROD.
	const idName, secretName = "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"
	tail := ""
	for _, n := range append([]string{t.Name}, t.Env...) {
		for _, base := range []string{idName, secretName} {
			if rest, ok := strings.CutPrefix(n, base); ok && tail == "" {
				tail = rest
			}
		}
	}
	c = AWSCreds{Secret: value}
	other := idName + tail
	if strings.HasPrefix(value, "AKIA") || strings.HasPrefix(value, "ASIA") {
		c, other = AWSCreds{ID: value}, secretName+tail
	}
	if t.Check != nil && len(t.Check.With) > 0 {
		other = t.Check.With[0]
	}
	v, err := half(other)
	if err != nil {
		return c, nil, &Result{Status: "skipped", Message: "an AWS key has two halves; store the other one as " + other + " to check it"}
	}
	if c.ID == "" {
		c.ID = v
	} else {
		c.Secret = v
	}
	if strings.HasPrefix(c.ID, "ASIA") {
		if c.Session, err = half("AWS_SESSION_TOKEN" + tail); err != nil {
			return c, nil, &Result{Status: "skipped", Message: "a temporary AWS key also needs AWS_SESSION_TOKEN"}
		}
	}
	return c, secrets, nil
}

// AWSIdentity asks AWS who the credentials belong to (sts:GetCallerIdentity,
// which needs no permissions).
func AWSIdentity(ctx context.Context, base string, c AWSCreds, e Env) Result {
	doc, code, err := awsCall(ctx, base, "sts", "Action=GetCallerIdentity&Version=2011-06-15", c, e)
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	if code == 200 {
		arn := jsonAt(doc, "GetCallerIdentityResponse.GetCallerIdentityResult.Arn")
		return Result{Status: "valid", Identity: truncate(arn, 200), Message: "accepted by AWS"}
	}
	if msg := jsonAt(doc, "Error.Message"); strings.Contains(msg, "Signature expired") || strings.Contains(msg, "Signature not yet current") {
		return Result{Status: "error", Message: "AWS refused the request because this computer's clock is wrong"}
	}
	switch why := jsonAt(doc, "Error.Code"); why {
	case "InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken", "AuthFailure", "UnrecognizedClientException":
		// A wrong signature may only mean that one half was replaced.
		return Result{Status: "invalid", Message: "AWS says: " + why, gone: why == "InvalidClientTokenId" || why == "ExpiredToken"}
	default:
		return Result{Status: "error", Message: fmt.Sprintf("unexpected answer from AWS: HTTP %d %s", code, truncate(why, 60))}
	}
}

// AWSSession trades a long-lived access key for one that ends by itself
// (sts:GetSessionToken, which needs no permissions). What comes back can't use
// IAM, and of STS little more than AssumeRole and GetCallerIdentity.
func AWSSession(ctx context.Context, t *store.Token, c AWSCreds, d time.Duration, e Env) (AWSCreds, time.Time, error) {
	doc, code, err := awsCall(ctx, api(t), "sts", fmt.Sprintf("Action=GetSessionToken&DurationSeconds=%d&Version=2011-06-15", int(d.Seconds())), c, e)
	if err != nil {
		return AWSCreds{}, time.Time{}, err
	}
	const at = "GetSessionTokenResponse.GetSessionTokenResult.Credentials."
	n := AWSCreds{jsonAt(doc, at+"AccessKeyId"), jsonAt(doc, at+"SecretAccessKey"), jsonAt(doc, at+"SessionToken")}
	if code != 200 || n.ID == "" || n.Secret == "" || n.Session == "" {
		return AWSCreds{}, time.Time{}, fmt.Errorf("AWS gave no temporary key (HTTP %d %s)", code, truncate(jsonAt(doc, "Error.Code"), 60))
	}
	until := e.Now().Add(d)
	if secs, err := strconv.ParseFloat(jsonAt(doc, at+"Expiration"), 64); err == nil && secs > 0 { // JSON has seconds since 1970
		until = time.Unix(int64(secs), 0)
	}
	return n, until.UTC(), nil
}

// awsCall sends one signed request to an AWS query API.
func awsCall(ctx context.Context, base, service, body string, c AWSCreds, e Env) (doc any, code int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/", strings.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	u, _ := url.Parse(base)
	region := "us-east-1"
	if parts := strings.Split(u.Host, "."); len(parts) >= 4 && parts[0] == "sts" { // sts.eu-west-1.amazonaws.com
		region = parts[1]
	}
	now := e.Now().UTC()
	stamp, day := now.Format("20060102T150405Z"), now.Format("20060102")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Amz-Date", stamp)
	headers, signed := "host:"+u.Host+"\nx-amz-date:"+stamp+"\n", "host;x-amz-date"
	if c.Session != "" {
		req.Header.Set("X-Amz-Security-Token", c.Session)
		headers += "x-amz-security-token:" + c.Session + "\n"
		signed += ";x-amz-security-token"
	}
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	mac := func(key []byte, s string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(s))
		return m.Sum(nil)
	}
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + sum("POST\n/\n\n"+headers+"\n"+signed+"\n"+sum(body))
	key := mac(mac(mac(mac([]byte("AWS4"+c.Secret), day), region), service), "aws4_request")
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", c.ID, scope, signed, hex.EncodeToString(mac(key, toSign))))
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return nil, 0, unreachable(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = json.Unmarshal(raw, &doc)
	return doc, resp.StatusCode, nil
}

package decoy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// The providers reject decoys. This asks the real APIs with fresh decoys, so
// it runs only when OCLUSO_DECOY_LIVE=1: once a week in CI (decoy-live.yml),
// never in the ordinary tests. No key with any rights is involved.
func TestLiveProvidersRejectDecoys(t *testing.T) {
	if os.Getenv("OCLUSO_DECOY_LIVE") != "1" {
		t.Skip("set OCLUSO_DECOY_LIVE=1 to ask the providers")
	}
	c := &http.Client{Timeout: 20 * time.Second}
	ask := func(kind string, req *http.Request, must ...string) {
		t.Helper()
		req.Header.Set("User-Agent", "ocluso-decoy-check")
		resp, err := c.Do(req)
		if err != nil {
			t.Errorf("%s: %v", kind, err)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: the provider answered %d, not 401/403: %.200s", kind, resp.StatusCode, body)
		}
		for _, m := range must {
			if !strings.Contains(string(body), m) {
				t.Errorf("%s: the answer does not say %s: %.300s", kind, m, body)
			}
		}
	}
	value := func(kind, name string) string {
		vs, err := Generate(kind, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range vs {
			if v.Name == name {
				return v.Value
			}
		}
		t.Fatalf("no %s", name)
		return ""
	}

	req, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "Bearer "+value("github", "GITHUB_TOKEN"))
	ask("github", req)

	req, _ = http.NewRequest("GET", "https://api.stripe.com/v1/balance", nil)
	req.SetBasicAuth(value("stripe", "STRIPE_SECRET_KEY"), "")
	ask("stripe", req)

	req, _ = http.NewRequest("GET", "https://api.anthropic.com/v1/models", nil)
	req.Header.Set("x-api-key", value("anthropic", "ANTHROPIC_API_KEY"))
	req.Header.Set("anthropic-version", "2023-06-01")
	ask("anthropic", req)

	req, _ = http.NewRequest("GET", "https://api.openai.com/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+value("openai", "OPENAI_API_KEY"))
	ask("openai", req)

	vs, _ := Generate("aws", nil)
	// Not a wrong signature: the key itself is unknown.
	ask("aws", stsRequest(vs[0].Value, vs[1].Value, time.Now().UTC()), "InvalidClientTokenId")
}

// stsRequest is STS GetCallerIdentity signed with AWS Signature Version 4: the
// one call every key may make, which says whether the key exists.
func stsRequest(id, secret string, now time.Time) *http.Request {
	const host, region, service = "sts.amazonaws.com", "us-east-1", "sts"
	body := "Action=GetCallerIdentity&Version=2011-06-15"
	date, stamp := now.Format("20060102"), now.Format("20060102T150405Z")
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	mac := func(k []byte, s string) []byte { m := hmac.New(sha256.New, k); m.Write([]byte(s)); return m.Sum(nil) }
	headers := "content-type:application/x-www-form-urlencoded; charset=utf-8\nhost:" + host + "\nx-amz-date:" + stamp + "\n"
	signed := "content-type;host;x-amz-date"
	canonical := strings.Join([]string{"POST", "/", "", headers, signed, sum(body)}, "\n")
	scope := date + "/" + region + "/" + service + "/aws4_request"
	toSign := strings.Join([]string{"AWS4-HMAC-SHA256", stamp, scope, sum(canonical)}, "\n")
	k := mac(mac(mac(mac([]byte("AWS4"+secret), date), region), service), "aws4_request")
	req, _ := http.NewRequest("POST", "https://"+host+"/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+id+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(mac(k, toSign)))
	return req
}

package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An AWS access key is two values. --pair stores both or neither.
func TestAddAWSPair(t *testing.T) {
	s := newSandbox(t)
	id, secret := "AKIAABCDEFGHIJ234567", randomToken("zz", 38)
	sts, tmp := fakeSTS(t, id)
	env := []string{"OCLUSO_TEST_AWS=" + sts.URL}
	names := func() string {
		out, _, _ := s.tw("", nil, "list", "--json")
		return strings.NewReplacer(" ", "", "\n", "").Replace(out)
	}

	// What the app asks before it shows the second field.
	out, _, _ := s.tw(id, nil, "_detect")
	must(t, strings.Contains(out, `"name":"AWS_ACCESS_KEY_ID"`) && strings.Contains(out, `"other":"Secret access key"`) && strings.Contains(out, `"other_base":"AWS_SECRET_ACCESS_KEY"`) &&
		strings.Contains(out, `"one_hour":true`) && strings.Contains(out, `"pattern":"^[A-Za-z0-9/+]{40}$"`) && !strings.Contains(out, `"main"`), "detect: %s", out)
	out, _, _ = s.tw(secret, nil, "_detect")
	must(t, !strings.Contains(out, "pair"), "a secret alone is no pair: %s", out)

	// Nothing is stored when a half is missing, wrong or temporary.
	for _, bad := range []string{id, id + "\n" + secret[:30], "ASIA" + id[4:] + "\n" + secret, secret + "\n" + secret, id + "\n" + id[:19] + "8", id + "\n" + secret + "\nmore"} {
		_, errb, code := s.tw(bad, nil, "add", "AWS_ACCESS_KEY_ID", "--pair")
		must(t, code != 0 && !strings.Contains(names(), "AWS_"), "bad input was stored: %s", errb)
		must(t, !strings.Contains(errb, secret) && !strings.Contains(errb, secret[:30]), "the secret is in the message: %s", errb)
	}
	_, errb, code := s.tw(id+"\n"+secret, nil, "add", "MY_AWS", "--pair")
	must(t, code != 0 && strings.Contains(errb, "AWS_ACCESS_KEY_ID_WORK") && strings.Contains(errb, "DD_API_KEY"), "name: %s", errb)
	_, errb, code = s.tw(id+"\n"+secret, nil, "add", "AWS_ACCESS_KEY_ID", "--pair", "--env", "X")
	must(t, code != 0 && strings.Contains(errb, "--env does not go with --pair"), "options: %s", errb)

	// Both halves, the secret first: the order doesn't matter.
	out, errb, code = s.tw(secret+"\n"+id+"\n", nil, "add", "AWS_ACCESS_KEY_ID", "--pair", "--for", "apicall", "--short-lived", "--no-agents")
	must(t, code == 0 && strings.Contains(out, "Stored AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY") && strings.Contains(out, "lasts an hour"), "add: %s%s", out, errb)
	must(t, !strings.Contains(out+errb, secret), "the secret was printed: %s%s", out, errb)
	list := names()
	must(t, strings.Count(list, `"short_lived":true`) == 2 && strings.Count(list, `"provider":"aws"`) == 2, "list: %s", list)
	script := `[ "$AWS_SECRET_ACCESS_KEY" = "` + tmp["SecretAccessKey"] + `" ] && [ "$AWS_ACCESS_KEY_ID" = "` + tmp["AccessKeyId"] + `" ] && echo TEMP; [ "$AWS_SECRET_ACCESS_KEY" = "` + secret + `" ] && echo REAL`
	out, errb, _ = s.tw("", env, "run", "-t", "AWS_ACCESS_KEY_ID", "-t", "AWS_SECRET_ACCESS_KEY", "--", "sh", "-c", script)
	must(t, strings.Contains(out, "TEMP") && !strings.Contains(out, "REAL"), "run: %s%s", out, errb)

	// A second key gets the next free pair of names, and a taken name changes nothing.
	id2, secret2 := "AKIAZYXWVUTSRQ765432", randomToken("zz", 38)
	_, errb, code = s.tw(id2+"\n"+secret2, nil, "add", "AWS_ACCESS_KEY_ID", "--pair")
	must(t, code != 0 && strings.Contains(errb, "already exists"), "taken: %s", errb)
	out, _, _ = s.tw(id2, nil, "_detect")
	must(t, strings.Contains(out, `"name":"AWS_ACCESS_KEY_ID_2"`) && strings.Contains(out, `"pair":{`) && strings.Contains(out, `"taken":"AWS_ACCESS_KEY_ID"`), "detect 2: %s", out)
	// Named by its secret half: that works too.
	out, errb, code = s.tw(id2+"\n"+secret2, nil, "add", "AWS_SECRET_ACCESS_KEY_2", "--pair")
	must(t, code == 0 && strings.Contains(out, "commands get this key itself"), "add 2: %s%s", out, errb)
	out, _, _ = s.tw("", nil, "run", "-t", "AWS_ACCESS_KEY_ID_2", "-t", "AWS_SECRET_ACCESS_KEY_2", "--", "sh", "-c", `[ "$AWS_SECRET_ACCESS_KEY_2" = "`+secret2+`" ] && [ "$AWS_ACCESS_KEY_ID_2" = "`+id2+`" ] && echo BOTH`)
	must(t, strings.Contains(out, "BOTH"), "run 2: %s", out)

	// The secret's name is taken while the ID's is free: neither half is stored,
	// and the app is told that the ID completes what is there.
	s3 := newSandbox(t)
	s3.tw(secret, nil, "add", "AWS_SECRET_ACCESS_KEY")
	_, errb, code = s3.tw(id+"\n"+secret2, nil, "add", "AWS_ACCESS_KEY_ID", "--pair")
	out, _, _ = s3.tw("", nil, "list", "--json")
	must(t, code != 0 && strings.Contains(errb, "AWS_SECRET_ACCESS_KEY already exists") && !strings.Contains(out, "AWS_ACCESS_KEY_ID"), "half taken: %s %s", errb, out)
	out, _, _ = s3.tw(id, nil, "_detect")
	must(t, strings.Contains(out, `"name":"AWS_ACCESS_KEY_ID"`) && !strings.Contains(out, "pair") && !strings.Contains(out, "taken"), "detect, half there: %s", out)
}

func hexKey(n int) string {
	b := make([]byte, n/2)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// A Tailscale OAuth client: the secret is known by its start, the ID by not being it.
func TestAddTailscalePair(t *testing.T) {
	s := newSandbox(t)
	id, secret := "k"+randomToken("", 10)+"CNTRL", "tskey-client-"+randomToken("k", 11)+"-"+randomToken("", 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Method != "POST" || r.URL.Path != "/api/v2/oauth/token" || r.Form.Get("client_id") != id || r.Form.Get("client_secret") != secret {
			w.WriteHeader(401)
			io.WriteString(w, `{"error":"invalid_client"}`)
			return
		}
		io.WriteString(w, `{"access_token":"tskey-api-made","token_type":"Bearer","expires_in":3600}`)
	}))
	t.Cleanup(srv.Close)

	out, _, _ := s.tw(secret, nil, "_detect")
	must(t, strings.Contains(out, `"provider":"tailscale"`) && strings.Contains(out, `"name":"TAILSCALE_OAUTH_CLIENT_SECRET"`) && strings.Contains(out, `"other":"Client ID"`) &&
		strings.Contains(out, `"other_base":"TAILSCALE_OAUTH_CLIENT_ID"`) && strings.Contains(out, `"main":true`) && !strings.Contains(out, "one_hour") && !strings.Contains(out, "pattern"), "detect: %s", out)

	_, errb, code := s.tw(secret+"\n"+id, nil, "add", "TAILSCALE_OAUTH_CLIENT_SECRET", "--pair", "--short-lived")
	must(t, code != 0 && strings.Contains(errb, "--short-lived is for AWS"), "short-lived: %s", errb)
	_, errb, code = s.tw(secret+"\n"+secret+"x", nil, "add", "TAILSCALE_OAUTH_CLIENT_SECRET", "--pair")
	must(t, code != 0 && strings.Contains(errb, "both values look like the client secret"), "two secrets: %s", errb)
	_, errb, code = s.tw(id+"\nnot-a-secret", nil, "add", "TAILSCALE_OAUTH_CLIENT_ID", "--pair")
	must(t, code != 0 && strings.Contains(errb, "starts with tskey-client-"), "no secret: %s", errb)
	out, _, _ = s.tw("", nil, "list", "--quiet")
	must(t, !strings.Contains(out, "TAILSCALE"), "bad input was stored: %s", out)

	// Named by the ID, with the secret given first: each still lands in its place.
	out, errb, code = s.tw(secret+"\n"+id, nil, "add", "TAILSCALE_OAUTH_CLIENT_ID", "--pair", "--for", "apicall", "--api-url", srv.URL)
	must(t, code == 0 && strings.Contains(out, "Stored TAILSCALE_OAUTH_CLIENT_ID and TAILSCALE_OAUTH_CLIENT_SECRET") && !strings.Contains(out, "hour"), "add: %s%s", out, errb)
	out, _, _ = s.tw("", nil, "run", "-t", "TAILSCALE_OAUTH_CLIENT_ID", "-t", "TAILSCALE_OAUTH_CLIENT_SECRET", "--", "sh", "-c",
		`[ "$TAILSCALE_OAUTH_CLIENT_ID" = "`+id+`" ] && [ "$TAILSCALE_OAUTH_CLIENT_SECRET" = "`+secret+`" ] && echo BOTH`)
	must(t, strings.Contains(out, "BOTH"), "run: %s", out)

	// Either half is checked with the other.
	for _, n := range []string{"TAILSCALE_OAUTH_CLIENT_SECRET", "TAILSCALE_OAUTH_CLIENT_ID"} {
		out, errb, code = s.tw("", nil, "check", n)
		must(t, code == 0 && strings.Contains(out, "accepted by Tailscale"), "check %s: %s%s", n, out, errb)
	}
	// With the ID there already, a new secret completes it and is no pair.
	s2 := newSandbox(t)
	s2.tw(id, nil, "add", "TAILSCALE_OAUTH_CLIENT_ID")
	out, _, _ = s2.tw(secret, nil, "_detect")
	must(t, strings.Contains(out, `"name":"TAILSCALE_OAUTH_CLIENT_SECRET"`) && !strings.Contains(out, "pair"), "detect, half there: %s", out)
	// The two that don't go together.
	s2.tw(secret+"x", nil, "add", "TAILSCALE_OAUTH_CLIENT_SECRET", "--api-url", srv.URL)
	out, errb, code = s2.tw("", nil, "check", "TAILSCALE_OAUTH_CLIENT_SECRET")
	must(t, code != 0 && strings.Contains(out+errb, "don't go together"), "wrong pair: %s%s", out, errb)
}

// Datadog's keys have no mark of their own: the name says what they are.
func TestAddDatadogPair(t *testing.T) {
	s := newSandbox(t)
	apiKey, appKey := hexKey(32), hexKey(40)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := r.Header.Get("DD-API-KEY") == apiKey
		if r.URL.Path == "/api/v2/validate_keys" {
			ok = ok && r.Header.Get("DD-APPLICATION-KEY") == appKey
		} else if r.URL.Path != "/api/v1/validate" {
			ok = false
		}
		if !ok {
			w.WriteHeader(403)
			io.WriteString(w, `{"errors":["Forbidden"]}`)
			return
		}
		io.WriteString(w, `{"valid":true,"status":"ok"}`)
	}))
	t.Cleanup(srv.Close)

	out, _, _ := s.tw(apiKey, nil, "_detect")
	must(t, !strings.Contains(out, "datadog") && !strings.Contains(out, "pair"), "without a name it could be anything: %s", out)
	out, _, _ = s.tw(apiKey, nil, "_detect", "DD_API_KEY")
	must(t, strings.Contains(out, `"provider":"datadog"`) && strings.Contains(out, `"name":"DD_API_KEY"`) && strings.Contains(out, `"other":"Application key"`) && strings.Contains(out, `"other_base":"DD_APP_KEY"`), "detect: %s", out)
	out, _, _ = s.tw(appKey, nil, "_detect", "DATADOG_APP_KEY_EU")
	must(t, strings.Contains(out, `"name":"DATADOG_APP_KEY"`) && strings.Contains(out, `"base":"DATADOG_APP_KEY"`) && strings.Contains(out, `"other_base":"DATADOG_API_KEY"`) && strings.Contains(out, `"main":true`), "detect, other names: %s", out)

	// The application key first: their lengths say which is which.
	out, errb, code := s.tw(appKey+"\n"+apiKey, nil, "add", "DD_API_KEY", "--pair", "--for", "apicall", "--api-url", srv.URL)
	must(t, code == 0 && strings.Contains(out, "Stored DD_API_KEY and DD_APP_KEY"), "add: %s%s", out, errb)
	out, _, _ = s.tw("", nil, "run", "-t", "DD_API_KEY", "-t", "DD_APP_KEY", "--", "sh", "-c", `[ "$DD_API_KEY" = "`+apiKey+`" ] && [ "$DD_APP_KEY" = "`+appKey+`" ] && echo BOTH`)
	must(t, strings.Contains(out, "BOTH"), "run: %s", out)
	out, errb, code = s.tw("", nil, "check", "DD_API_KEY")
	must(t, code == 0 && strings.Contains(out, "accepted by Datadog"), "check the API key: %s%s", out, errb)
	out, errb, code = s.tw("", nil, "check", "DD_APP_KEY")
	must(t, code == 0 && strings.Contains(out, "together with DD_API_KEY"), "check the application key: %s%s", out, errb)

	// An application key alone says what it needs. One that Datadog refuses is not called valid.
	s2 := newSandbox(t)
	s2.tw(appKey, nil, "add", "DD_APP_KEY", "--api-url", srv.URL)
	out, errb, _ = s2.tw("", nil, "check", "DD_APP_KEY")
	must(t, strings.Contains(out+errb, "store the other one as DD_API_KEY"), "alone: %s%s", out, errb)
	s2.tw(hexKey(32), nil, "add", "DD_API_KEY", "--api-url", srv.URL)
	out, errb, code = s2.tw("", nil, "check", "DD_APP_KEY")
	must(t, code != 0 && strings.Contains(out+errb, "refused it together with DD_API_KEY"), "refused: %s%s", out, errb)
}

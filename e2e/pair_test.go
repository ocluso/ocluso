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
		strings.Contains(out, `"other_base":"TAILSCALE_OAUTH_CLIENT_ID"`) && strings.Contains(out, `"main":true`) && strings.Contains(out, `"one_hour":true`) && strings.Contains(out, `"one_hour_touch":true`) && !strings.Contains(out, "pattern"), "detect: %s", out)

	_, errb, code := s.tw(secret+"\n"+id, nil, "add", "DD_API_KEY", "--pair", "--short-lived")
	must(t, code != 0 && strings.Contains(errb, "--short-lived is for AWS access keys and Tailscale OAuth clients"), "short-lived: %s", errb)
	_, errb, code = s.tw(secret+"\n"+secret+"x", nil, "add", "TAILSCALE_OAUTH_CLIENT_SECRET", "--pair")
	must(t, code != 0 && strings.Contains(errb, "both values look like the client secret"), "two secrets: %s", errb)
	_, errb, code = s.tw(id+"\nnot-a-secret", nil, "add", "TAILSCALE_OAUTH_CLIENT_ID", "--pair")
	must(t, code != 0 && strings.Contains(errb, "starts with tskey-client-"), "no secret: %s", errb)
	out, _, _ = s.tw("", nil, "list", "--quiet")
	must(t, !strings.Contains(out, "TAILSCALE"), "bad input was stored: %s", out)

	// Named by the ID, with the secret given first: each still lands in its place.
	out, errb, code = s.tw(secret+"\n"+id, nil, "add", "TAILSCALE_OAUTH_CLIENT_ID", "--pair", "--for", "apicall", "--api-url", srv.URL)
	must(t, code == 0 && strings.Contains(out, "Stored TAILSCALE_OAUTH_CLIENT_ID and TAILSCALE_OAUTH_CLIENT_SECRET") &&
		strings.Contains(out, "Tailscale can make keys that end after an hour") && strings.Contains(out, "ocluso edit TAILSCALE_OAUTH_CLIENT_SECRET --short-lived"), "add: %s%s", out, errb)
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

// A Docker Hub token is only of use, and can only be checked, with its username.
func TestAddDockerPair(t *testing.T) {
	s := newSandbox(t)
	user, token := "dckr"+strings.ToLower(randomToken("", 8)), "dckr_pat_"+randomToken("", 27)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.Path != "/v2/auth/token" || !strings.Contains(string(body), `"identifier":"`+user+`"`) || !strings.Contains(string(body), `"secret":"`+token+`"`) {
			w.WriteHeader(401)
			io.WriteString(w, `{"errinfo":null,"message":"unauthorized"}`)
			return
		}
		io.WriteString(w, `{"access_token":"made.for.now"}`)
	}))
	t.Cleanup(srv.Close)

	out, _, _ := s.tw(token, nil, "_detect")
	must(t, strings.Contains(out, `"provider":"docker"`) && strings.Contains(out, `"name":"DOCKERHUB_TOKEN"`) && strings.Contains(out, `"other":"Username"`) &&
		strings.Contains(out, `"other_base":"DOCKERHUB_USERNAME"`) && strings.Contains(out, `"other_open":true`) && strings.Contains(out, `"main":true`) && !strings.Contains(out, "extra"), "detect: %s", out)

	// Named by the username, with the token given first: each still lands in its place.
	out, errb, code := s.tw(token+"\n"+user, nil, "add", "DOCKERHUB_USERNAME", "--pair", "--api-url", srv.URL)
	must(t, code == 0 && strings.Contains(out, "Stored DOCKERHUB_USERNAME and DOCKERHUB_TOKEN"), "add: %s%s", out, errb)
	out, _, _ = s.tw("", nil, "run", "-t", "DOCKERHUB_USERNAME", "-t", "DOCKERHUB_TOKEN", "--", "sh", "-c",
		`[ "$DOCKERHUB_USERNAME" = "`+user+`" ] && [ "$DOCKERHUB_TOKEN" = "`+token+`" ] && echo BOTH`)
	must(t, strings.Contains(out, "BOTH"), "run: %s", out)
	for _, n := range []string{"DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME"} {
		out, errb, code = s.tw("", nil, "check", n)
		must(t, code == 0 && strings.Contains(out, "accepted by Docker Hub"), "check %s: %s%s", n, out, errb)
	}

	// A token by itself is stored, and its check says what it needs.
	s2 := newSandbox(t)
	out, errb, code = s2.tw(token, nil, "add", "DOCKER_HUB_TOKEN", "--api-url", srv.URL)
	must(t, code == 0, "add alone: %s%s", out, errb)
	out, errb, _ = s2.tw("", nil, "check", "DOCKER_HUB_TOKEN")
	must(t, strings.Contains(out+errb, "store the username as DOCKER_HUB_USERNAME"), "check alone: %s%s", out, errb)
	// With the wrong username, Docker Hub refuses the two.
	s2.tw("someoneelse", nil, "add", "DOCKER_HUB_USERNAME", "--api-url", srv.URL)
	out, errb, code = s2.tw("", nil, "check", "DOCKER_HUB_TOKEN")
	must(t, code != 0 && strings.Contains(out+errb, "refused DOCKER_HUB_USERNAME and DOCKER_HUB_TOKEN together"), "wrong pair: %s%s", out, errb)
}

// An Azure service principal is three values: the secret, and the client ID
// and tenant ID that it is of no use without.
func TestAddAzurePair(t *testing.T) {
	s := newSandbox(t)
	guid := func() string {
		b := make([]byte, 16)
		rand.Read(b)
		h := hex.EncodeToString(b)
		return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	}
	client, tenant, secret := guid(), guid(), randomToken("", 3)+"8Q~"+randomToken("", 34)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch {
		case r.Method != "POST" || r.URL.Path != "/"+tenant+"/oauth2/v2.0/token":
			w.WriteHeader(400)
			io.WriteString(w, `{"error":"invalid_request","error_codes":[90002]}`)
		case r.Form.Get("client_id") != client:
			w.WriteHeader(400)
			io.WriteString(w, `{"error":"unauthorized_client","error_codes":[700016]}`)
		case r.Form.Get("client_secret") != secret || r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("scope") == "":
			w.WriteHeader(401)
			io.WriteString(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.","error_codes":[7000215]}`)
		default:
			io.WriteString(w, `{"token_type":"Bearer","expires_in":3599,"access_token":"made.for.now"}`)
		}
	}))
	t.Cleanup(srv.Close)

	// The secret has a mark of its own. The sheet asks for the two IDs.
	out, _, _ := s.tw(secret, nil, "_detect")
	must(t, strings.Contains(out, `"provider":"azure"`) && strings.Contains(out, `"name":"AZURE_CLIENT_SECRET"`) && strings.Contains(out, `"other":"Client ID"`) &&
		strings.Contains(out, `"other_base":"AZURE_CLIENT_ID"`) && strings.Contains(out, `"other_open":true`) && strings.Contains(out, `"main":true`) &&
		strings.Contains(out, `"extra":{"label":"Tenant ID","base":"AZURE_TENANT_ID"`), "detect: %s", out)
	out, _, _ = s.tw(secret, nil, "_detect", "ARM_CLIENT_SECRET_CI")
	must(t, strings.Contains(out, `"other_base":"ARM_CLIENT_ID"`) && strings.Contains(out, `"base":"ARM_TENANT_ID"`), "detect, Terraform's names: %s", out)

	_, errb, code := s.tw(secret+"\n"+client, nil, "add", "AZURE_CLIENT_SECRET", "--pair")
	must(t, code != 0 && strings.Contains(errb, "three lines"), "two values: %s", errb)
	_, errb, code = s.tw(secret+"\n"+client+"\nnot a tenant", nil, "add", "AZURE_CLIENT_SECRET", "--pair")
	must(t, code != 0, "four words: %s", errb)
	_, errb, code = s.tw(secret+"\n"+client+"\n../common", nil, "add", "AZURE_CLIENT_SECRET", "--pair")
	must(t, code != 0 && strings.Contains(errb, "A tenant ID looks like"), "bad tenant: %s", errb)
	_, errb, code = s.tw(secret+"\nnot-an-id\n"+tenant, nil, "add", "AZURE_CLIENT_SECRET", "--pair")
	must(t, code != 0 && strings.Contains(errb, "A client ID looks like"), "bad client ID: %s", errb)
	out, _, _ = s.tw("", nil, "list", "--quiet")
	must(t, !strings.Contains(out, "AZURE"), "bad input was stored: %s", out)

	// Named by the secret: the secret, the client ID, then the tenant.
	out, errb, code = s.tw(secret+"\n"+client+"\n"+tenant, nil, "add", "AZURE_CLIENT_SECRET", "--pair", "--for", "apicall", "--api-url", srv.URL)
	must(t, code == 0 && strings.Contains(out, "Stored AZURE_CLIENT_ID, AZURE_CLIENT_SECRET and AZURE_TENANT_ID") &&
		strings.Contains(out, "-t AZURE_CLIENT_ID -t AZURE_CLIENT_SECRET -t AZURE_TENANT_ID"), "add: %s%s", out, errb)
	out, _, _ = s.tw("", nil, "run", "-t", "AZURE_CLIENT_ID", "-t", "AZURE_CLIENT_SECRET", "-t", "AZURE_TENANT_ID", "--", "sh", "-c",
		`[ "$AZURE_CLIENT_ID" = "`+client+`" ] && [ "$AZURE_CLIENT_SECRET" = "`+secret+`" ] && [ "$AZURE_TENANT_ID" = "`+tenant+`" ] && echo ALL`)
	must(t, strings.Contains(out, "ALL"), "run: %s", out)
	// Any of the three is checked with the other two.
	for _, n := range []string{"AZURE_CLIENT_SECRET", "AZURE_CLIENT_ID", "AZURE_TENANT_ID"} {
		out, errb, code = s.tw("", nil, "check", n)
		must(t, code == 0 && strings.Contains(out, "accepted by Microsoft"), "check %s: %s%s", n, out, errb)
	}
	// A second one, by Terraform's names and named by its tenant: the client ID comes first then.
	out, errb, code = s.tw(client+"\n"+secret+"x\n"+tenant, nil, "add", "ARM_TENANT_ID_CI", "--pair", "--api-url", srv.URL)
	must(t, code == 0 && strings.Contains(out, "Stored ARM_CLIENT_ID_CI, ARM_CLIENT_SECRET_CI and ARM_TENANT_ID_CI"), "add by tenant: %s%s", out, errb)
	out, errb, code = s.tw("", nil, "check", "ARM_CLIENT_SECRET_CI")
	must(t, code != 0 && strings.Contains(out+errb, "not a secret of the app in ARM_CLIENT_ID_CI") && !strings.Contains(out+errb, secret), "wrong secret: %s%s", out, errb)
	// A pasted secret is now a second one: its names must all be free.
	out, _, _ = s.tw(randomToken("", 3)+"7Q~"+randomToken("", 34), nil, "_detect")
	must(t, strings.Contains(out, `"taken":"AZURE_CLIENT_SECRET"`) && strings.Contains(out, `"name":"AZURE_CLIENT_SECRET_2"`) && strings.Contains(out, `"extra"`), "detect, second: %s", out)
}

// --pair --short-lived for a Tailscale OAuth client: both halves are stored,
// the secret goes behind Touch ID, and commands get a key for the hour.
func TestShortLivedTailscalePair(t *testing.T) {
	x, _, _ := newTimedBox(t)
	id, secret := "k"+randomToken("", 12)+"CNTRL", "tskey-client-"+randomToken("", 40)
	ts := newE2ETailscale(t, id, secret)
	x.env = append(x.env, "OCLUSO_TEST_TAILSCALE="+ts.srv.URL)
	out, code := x.do(secret+"\n"+id, "add", "TS_API_CLIENT_ID", "--pair", "--short-lived", "--for", "apicall")
	must(t, code == 0 && strings.Contains(out, "Stored TS_API_CLIENT_ID and TS_API_CLIENT_SECRET") && strings.Contains(out, "asks for Touch ID from now on"), "add: %s", out)
	must(t, x.stored("ocluso-touch-id", "TS_API_CLIENT_SECRET") && !x.stored("ocluso", "TS_API_CLIENT_SECRET"), "the secret is not behind Touch ID")
	x.prompts()
	o, e, _ := x.run(x.home, "", x.sandbox.env(x.env...), twBin, "run", "-t", "TS_API_CLIENT_ID", "-t", "TS_API_CLIENT_SECRET", "--", "sh", "-c",
		`[ -n "$TAILSCALE_API_KEY" ] && echo made; echo "id=${TS_API_CLIENT_ID:-none} secret=${TS_API_CLIENT_SECRET:-none}"`)
	n, _ := ts.count()
	must(t, n == 1 && strings.Contains(o, "made") && strings.Contains(o, "id=none secret=none"), "use: %d %s%s", n, o, e)

	// --no-short-lived, as the app sends it for "The key itself": stored as they are, and nothing is offered.
	out, code = x.do(secret+"\n"+id, "add", "TAILSCALE_OAUTH_CLIENT_ID_2", "--pair", "--no-short-lived")
	must(t, code == 0 && strings.Contains(out, "Stored TAILSCALE_OAUTH_CLIENT_ID_2 and TAILSCALE_OAUTH_CLIENT_SECRET_2") && !strings.Contains(out, "hour"), "add, the key itself: %s", out)
	must(t, x.stored("ocluso", "TAILSCALE_OAUTH_CLIENT_SECRET_2"), "the second secret is not in the plain keychain")
}

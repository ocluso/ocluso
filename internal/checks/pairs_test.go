package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestPairs(t *testing.T) {
	for _, x := range []struct {
		name, provider, other string
		half                  int
	}{
		{"AWS_ACCESS_KEY_ID", "aws", "AWS_SECRET_ACCESS_KEY", 0}, {"AWS_SECRET_ACCESS_KEY_WORK", "aws", "AWS_ACCESS_KEY_ID_WORK", 1},
		{"TAILSCALE_OAUTH_CLIENT_SECRET", "tailscale", "TAILSCALE_OAUTH_CLIENT_ID", 1},
		{"DD_APP_KEY_EU", "datadog", "DD_API_KEY_EU", 1}, {"DATADOG_API_KEY", "datadog", "DATADOG_APP_KEY", 0},
		{"AWS_ACCESS_KEY_IDX", "", "", 0}, {"TAILSCALE_API_KEY", "", "", 0}, {"MY_DD_API_KEY", "", "", 0}, {"", "", "", 0},
	} {
		p, half, other := PairOf(x.name)
		if got := map[bool]string{true: ""}[p == nil]; p != nil {
			got = p.Provider
			if got != x.provider || half != x.half || other != x.other {
				t.Errorf("%s: got %s half %d with %s", x.name, got, half, other)
			}
		} else if x.provider != "" {
			t.Errorf("%s: no pair", x.name)
		}
	}
	// Every pair's provider is one ocluso can check, and its strict halves have a shape and a message.
	for _, p := range Pairs {
		if find(p.Provider) == nil && p.Provider != "aws" {
			t.Errorf("%s: no such provider", p.Provider)
		}
		for h := range p.Labels {
			if p.Strict[h] && (p.Shapes[h] == nil || p.Wrong[h] == "") {
				t.Errorf("%s: half %d is strict without a shape or a message", p.Provider, h)
			}
		}
	}
	aws, ts, dd := PairFor("aws"), PairFor("tailscale"), PairFor("datadog")
	id, secret := "AKIAABCDEFGHIJ234567", strings.Repeat("zZ9/", 10) // made up, and not written out as a key
	for _, first := range []int{0, 1} {                              // shapes decide, whichever was meant
		if v, err := aws.Halves(secret, id, first); err != nil || v != [2]string{id, secret} {
			t.Errorf("aws, first %d: %v %v", first, v, err)
		}
	}
	for _, bad := range [][2]string{{id, id}, {id, secret[:39]}, {secret, secret[:39] + "y"}, {id, "AKIAZZZZZZZZZZZZZZZZ"}} {
		if _, err := aws.Halves(bad[0], bad[1], 0); err == nil {
			t.Errorf("aws took %v", bad)
		}
	}
	tsSecret := "tskey-client-kAbc123CNTRL-zzzzzzzzzzzzzzzzzzzz"
	if v, err := ts.Halves(tsSecret, "kAbc123CNTRL", 0); err != nil || v != [2]string{"kAbc123CNTRL", tsSecret} {
		t.Errorf("tailscale: %v %v", v, err)
	}
	if _, err := ts.Halves("kAbc123CNTRL", "plain", 0); err == nil {
		t.Error("tailscale took a secret without its start")
	}
	if _, err := ts.Halves(tsSecret, tsSecret+"2", 1); err == nil {
		t.Error("tailscale took two secrets")
	}
	apiKey, appKey := "0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef01234567"
	if v, err := dd.Halves(appKey, apiKey, 0); err != nil || v != [2]string{apiKey, appKey} {
		t.Errorf("datadog: %v %v", v, err)
	}
	// Keys in a shape ocluso doesn't know are taken in the order given.
	if v, err := dd.Halves("new-style-app", "new-style-api", 1); err != nil || v != [2]string{"new-style-api", "new-style-app"} {
		t.Errorf("datadog, unknown shapes: %v %v", v, err)
	}
	if aws.Said(0) != "access key ID" || dd.Said(0) != "API key" || ts.Said(1) != "client secret" {
		t.Errorf("said: %s, %s, %s", aws.Said(0), dd.Said(0), ts.Said(1))
	}
}

// A pair can need a third value. Its name goes with the halves' names.
func TestFamily(t *testing.T) {
	for name, want := range map[string][3]string{
		"AZURE_TENANT_ID_CI":   {"AZURE_CLIENT_ID_CI", "AZURE_CLIENT_SECRET_CI", "AZURE_TENANT_ID_CI"},
		"ARM_CLIENT_SECRET":    {"ARM_CLIENT_ID", "ARM_CLIENT_SECRET", "ARM_TENANT_ID"},
		"DOCKER_HUB_TOKEN_ORG": {"DOCKER_HUB_USERNAME_ORG", "DOCKER_HUB_TOKEN_ORG", ""},
		"DD_APP_KEY":           {"DD_API_KEY", "DD_APP_KEY", ""},
		"AZURE_TENANT_IDS":     {},
		"AZURE_STORAGE_KEY":    {},
	} {
		p, halves, extra := Family(name)
		if got := [3]string{halves[0], halves[1], extra}; got != want || (p == nil) != (want[0] == "") {
			t.Errorf("Family(%s) = %v, want %v", name, got, want)
		}
	}
	for _, p := range Pairs {
		if p.Extra != nil && (len(p.Extra.Names) != len(p.Names) || p.Extra.Shape == nil || p.Extra.Wrong == "") {
			t.Errorf("%s: the third value needs a name for each pair of names, a shape and a message", p.Provider)
		}
	}
	az, secret := PairFor("azure"), "abc"+"8Q~"+strings.Repeat("zZ9-", 8)+"ab" // made up, and not written out as a key
	id := "00001111-aaaa-2222-bbbb-3333cccc4444"
	if v, err := az.Halves(secret, id, 0); err != nil || v != [2]string{id, secret} {
		t.Errorf("azure: %v %v", v, err)
	}
	if _, err := az.Halves("my-app", secret, 0); err == nil {
		t.Error("azure took a client ID that is no ID")
	}
	for _, x := range []string{id, "contoso.onmicrosoft.com"} {
		if !az.Extra.Shape.MatchString(x) {
			t.Errorf("%s is a tenant", x)
		}
	}
	for _, x := range []string{"../common", "common/x", "contoso", "a b.com", ""} {
		if az.Extra.Shape.MatchString(x) {
			t.Errorf("%q is no tenant", x)
		}
	}
	for value, want := range map[string]string{secret: "azure", "dckr_pat_" + strings.Repeat("aB3", 9): "docker", id: ""} {
		if got := Detect(value); got != want {
			t.Errorf("Detect = %q, want %q", got, want)
		}
	}
	for name, want := range map[string]string{"AZURE_CLIENT_SECRET_PROD": "azure", "DOCKERHUB_TOKEN_2": "docker", "DOCKER_HOST": "", "AZURE_STORAGE_KEY": "", "DOCKER_REGISTRY_TOKEN": ""} {
		if got, _ := FromName(name); got != want {
			t.Errorf("FromName(%s) = %q, want %q", name, got, want)
		}
	}
}

// What Microsoft answers decides what ocluso says, and whether the key is surely dead.
func TestAzureAnswers(t *testing.T) {
	id, tenant, secret := "00001111-aaaa-2222-bbbb-3333cccc4444", "contoso.onmicrosoft.com", "abc"+"8Q~"+strings.Repeat("zZ9-", 8)+"ab"
	for _, c := range []struct {
		code       int
		body, want string
		dead       bool
	}{
		{200, `{"token_type":"Bearer","access_token":"made"}`, "accepted by Microsoft", false},
		{401, `{"error":"invalid_client","error_codes":[7000215]}`, "not a secret of the app", true},
		{401, `{"error":"invalid_client","error_codes":[7000222]}`, "has expired", true},
		{400, `{"error":"unauthorized_client","error_codes":[700016]}`, "client ID or the tenant ID is wrong", false},
		{400, `{"error":"invalid_request","error_codes":[90002]}`, "knows no tenant", false},
		{400, `{"error":"access_denied","error_codes":[53003]}`, "Conditional Access", false},
		{400, `{"error":"invalid_request","error_description":"` + secret + `","error_codes":[90014]}`, "(AADSTS90014)", false},
		{503, `busy`, "try later", false},
	} {
		path := ""
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			w.WriteHeader(c.code)
			w.Write([]byte(c.body))
		}))
		e := env()
		e.Lookup = func(n string) (string, *store.Token, error) {
			return map[string]string{"AZURE_CLIENT_ID": id, "AZURE_TENANT_ID": tenant}[n], &store.Token{Name: n}, nil
		}
		r := Run(context.Background(), &store.Token{Name: "AZURE_CLIENT_SECRET", Provider: "azure", APIURL: s.URL}, secret, e)
		s.Close()
		if !strings.Contains(r.Message, c.want) || r.Dead() != c.dead || path != "/"+tenant+"/oauth2/v2.0/token" {
			t.Errorf("%d %s: %+v (dead %v, path %s)", c.code, c.body, r, r.Dead(), path)
		}
		noLeak(t, r, secret)
	}
	// A tenant that is no tenant is never put in an address.
	e := env()
	e.Lookup = func(n string) (string, *store.Token, error) { return "../common", &store.Token{Name: n}, nil }
	if r := Run(context.Background(), &store.Token{Name: "AZURE_CLIENT_SECRET", Provider: "azure", APIURL: "http://127.0.0.1:1"}, secret, e); r.Status != "error" || !strings.Contains(r.Message, "is not a tenant ID") {
		t.Errorf("bad tenant: %+v", r)
	}
}

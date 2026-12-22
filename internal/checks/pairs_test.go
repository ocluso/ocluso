package checks

import (
	"strings"
	"testing"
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

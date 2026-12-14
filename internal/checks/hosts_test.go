package checks

import (
	"testing"

	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestPlaceOf(t *testing.T) {
	github, stripe, aws := &store.Token{Provider: "github"}, &store.Token{Provider: "stripe"}, &store.Token{Provider: "aws"}
	ghe := &store.Token{Provider: "github", APIURL: "https://Git.Corp.example:443/api/v3"}
	lab := &store.Token{Provider: "gitlab", APIURL: "http://lab.example:8080"}
	own := func(p string) string { return "+" + p + "'s own address" }
	unknown := func(p string) string { return "-Not an address Ocluso knows for " + p }
	for _, x := range []struct {
		t          *store.Token
		host, want string
	}{
		{github, "api.github.com", own("GitHub")}, {github, "GitHub.com.", own("GitHub")}, {stripe, "api.stripe.com", own("Stripe")},
		// Names that only look like it, and other ports.
		{github, "api.github.com.evil.example", unknown("GitHub")}, {github, "api-github.com", unknown("GitHub")},
		{github, "xapi.github.com", unknown("GitHub")}, {github, "evil.github.com", unknown("GitHub")},
		{github, "api.github.com:8443", unknown("GitHub")}, {github, "140.82.121.6", unknown("GitHub")},
		{stripe, "registry.npmjs.org", "-npm's address, not Stripe's"},
		// What the user set, and the provider's own all the same.
		{ghe, "git.corp.example", "+The address you set for this key"}, {ghe, "api.github.com", own("GitHub")}, {ghe, "git.corp.example:8443", unknown("GitHub")},
		{lab, "lab.example:8080", "+The address you set for this key"}, {lab, "lab.example", unknown("GitLab")},
		{&store.Token{Provider: "openai", BaseURL: "https://llm.corp.example/v1"}, "llm.corp.example", "+The address you set for this key"},
		{&store.Token{Provider: "terraform", Login: "terraform:corp.scalr.io"}, "corp.scalr.io", "+The address this login was saved for"},
		{&store.Token{Provider: "github", Login: "gh"}, "api.github.com", own("GitHub")},
		// AWS itself, and what its customers have there.
		{aws, "sts.amazonaws.com", own("AWS")}, {aws, "s3.eu-west-1.amazonaws.com", own("AWS")}, {aws, "ec2.us-gov-west-1.amazonaws.com", own("AWS")},
		{aws, "bucket.s3.amazonaws.com", unknown("AWS")}, {aws, "bucket.s3.eu-west-1.amazonaws.com", unknown("AWS")},
		{aws, "ab12.execute-api.us-east-1.amazonaws.com", unknown("AWS")}, {aws, "x-1.us-east-1.elb.amazonaws.com", unknown("AWS")},
		{aws, "ec2-1-2-3-4.compute-1.amazonaws.com", unknown("AWS")}, {aws, "sts.amazonaws.com.evil.example", unknown("AWS")},
		// No provider to compare with.
		{&store.Token{}, "api.stripe.com", "?Stripe's address"}, {&store.Token{Provider: "custom"}, "api.stripe.com", "?Stripe's address"},
		{&store.Token{Provider: "jwt"}, "x.example", ""}, {&store.Token{Provider: "gone"}, "x.example", ""}, {nil, "api.stripe.com", ""}, {github, "", ""},
	} {
		got := ""
		if p := PlaceOf(x.t, x.host); p != nil {
			got = map[[2]bool]string{{true, false}: "+", {false, true}: "-", {false, false}: "?"}[[2]bool{p.OK, p.Odd}] + p.Text
		}
		if got != x.want {
			t.Errorf("%+v %s: got %q, want %q", x.t, x.host, got, x.want)
		}
	}
}

// Every host is one provider's, and spelled as the recorder would.
func TestHosts(t *testing.T) {
	seen := map[string]string{}
	for name, hs := range hosts {
		p := find(name)
		if p == nil {
			t.Fatalf("no provider %q", name)
		}
		for _, h := range append([]string{hostOf(p.API)}, hs...) {
			if seen[h] != "" || hostOf("https://"+h) != h || owner(h) != p {
				t.Errorf("%s: %s is also %s's, or odd", name, h, seen[h])
			}
			seen[h] = name
		}
	}
}

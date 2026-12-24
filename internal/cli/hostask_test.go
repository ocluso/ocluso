package cli

import (
	"testing"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// What a command with a key may reach without a question.
func TestMayReach(t *testing.T) {
	gh := &store.Token{Name: "GH", Provider: "github", AskHosts: true, Hosts: []string{"uploads.example.org:8443", "owner:aws"}}
	for host, want := range map[string]bool{
		"api.github.com":                  true,  // its provider's own address
		"uploads.example.org:8443":        true,  // in its list, with that port
		"uploads.example.org":             false, // another port is another host
		"ec2.eu-west-1.amazonaws.com":     true,  // a yes for one AWS service covers AWS's services
		"sts.amazonaws.com":               true,
		"evil.s3.eu-west-1.amazonaws.com": false, // never a name a customer picked there
		"evil.example":                    false,
		"api.stripe.com":                  false, // another provider's
	} {
		if got := mayReach(gh, host); got != want {
			t.Errorf("%s: %v, want %v", host, got, want)
		}
	}
	set := &store.Token{Name: "K", APIURL: "https://git.corp.example/api/v3", AskHosts: true}
	if !mayReach(set, "git.corp.example") || mayReach(set, "git.corp.example.evil.test") {
		t.Error("the address set for a key, and only that one")
	}
}

func TestHostEntry(t *testing.T) {
	for host, want := range map[string]string{
		"ec2.eu-west-1.amazonaws.com":     "owner:aws",
		"my-bucket.s3.amazonaws.com":      "my-bucket.s3.amazonaws.com",
		"api.github.com":                  "owner:github",
		"collect.example.net":             "collect.example.net",
		"something.cloudfunctions.net":    "something.cloudfunctions.net",
		"oauth2.googleapis.com":           "owner:google",
		"evil.s3.eu-west-1.amazonaws.com": "evil.s3.eu-west-1.amazonaws.com",
	} {
		if got := hostEntry(host); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
	if w := entryWords("owner:aws"); w != "AWS's own services" {
		t.Errorf("words: %q", w)
	}
}

func TestValidHost(t *testing.T) {
	for _, h := range []string{"api.github.com", "example.com:8443", "[::1]:8080", "10.0.0.7", "a_b.internal"} {
		if !validHost(h) {
			t.Errorf("%q should be a host", h)
		}
	}
	for _, h := range []string{"", "evil.example\nYes covers everything", "a b", "x/y", "é.example", "Allow?"} {
		if validHost(h) {
			t.Errorf("%q should not be a host", h)
		}
	}
	if s := hostShown("a." + string(make([]byte, 0)) + "very-long-name-that-goes-on-and-on-and-on-and-on-and-on-and-on-and-on.evil.example"); len([]rune(s)) != 64 || s[len(s)-12:] != "evil.example" {
		t.Errorf("shown: %q", s)
	}
}

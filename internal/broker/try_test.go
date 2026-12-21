package broker

import (
	"strings"
	"testing"
)

// What Try refuses before anything is sent. The request itself is tested in
// cmd/ocluso-holder, against a server that calls itself api.example.com.
func TestTryRefuses(t *testing.T) {
	const value = "ghp_THROWAWAYtryVALUE0123456789abcdefXYZ"
	tp := TokenPolicy{Hosts: []string{"api.example.com"}}
	for _, c := range []struct {
		tp        TokenPolicy
		url, want string
	}{
		{tp, "http://api.example.com/me", "must look like"},
		{tp, "https://me:pw@api.example.com/me", "must look like"},
		{tp, "api.example.com/me", "must look like"},
		{tp, "https://api.example.com/me#x", "must look like"},
		{tp, "", "must look like"},
		{tp, "https://evil.example/me", "not allowed to reach evil.example"},
		{tp, "https://api.example.com:8443/me", "not allowed to reach"},
		{TokenPolicy{Hosts: tp.Hosts, Methods: []string{"POST"}}, "https://api.example.com/me", "only POST"},
		{TokenPolicy{Hosts: tp.Hosts, Paths: []string{"/v1"}}, "https://api.example.com/me", "only under /v1"},
	} {
		code, err := Try("K", c.tp, value, c.url)
		if err == nil || code != 0 || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %+v: %d %v, want %q", c.url, c.tp, code, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), value) {
			t.Errorf("%s: the error holds the key", c.url)
		}
	}
}

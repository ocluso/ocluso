package checks

import (
	"net"
	"slices"
	"strings"
)

// Owner is who runs a host, as far as its name tells. It groups the hosts a
// command connected to, so that one answer can cover them.
type Owner struct {
	Name  string // "aws", "google", "github", or "site:example.com" when only the domain is known
	Label string // "AWS", "Google", "example.com"
	// Known: the name is a company Ocluso knows, not only a domain.
	Known bool
	// Resource: a name a customer of that company picked, such as a bucket or a
	// function. Anybody can get one, so an answer for the company never covers it.
	Resource bool
}

// cloud is a company whose service addresses are many (one per service and
// region), and whose customers get names of their own under it.
type cloud struct {
	name, label string
	suffixes    []string               // every name under these is theirs
	service     func(rest string) bool // rest: the name without the suffix and its dot
	exact       map[string]bool        // whole names that are services
	resources   []string               // suffixes where customers pick the first part
}

var clouds = []cloud{
	{name: "aws", label: "AWS", suffixes: []string{"amazonaws.com", "amazonaws.com.cn", "api.aws", "on.aws", "cloudfront.net", "awsapps.com"},
		service: func(rest string) bool { return awsHost.MatchString(rest + ".amazonaws.com") }},
	{name: "google", label: "Google", suffixes: []string{"googleapis.com", "google.com", "gcr.io", "pkg.dev", "run.app", "cloudfunctions.net", "appspot.com", "web.app", "firebaseapp.com"},
		service:   func(rest string) bool { return !strings.Contains(rest, ".") }, // oauth2.googleapis.com, not bucket.storage.googleapis.com
		resources: []string{"run.app", "cloudfunctions.net", "appspot.com", "web.app", "firebaseapp.com"}},
	{name: "azure", label: "Azure", suffixes: []string{"azure.com", "microsoftonline.com", "windows.net", "azure.net", "azurewebsites.net", "azurecr.io", "azure-api.net", "microsoft.com"},
		exact:     map[string]bool{"management.azure.com": true, "login.microsoftonline.com": true, "graph.microsoft.com": true, "management.core.windows.net": true, "login.windows.net": true, "graph.windows.net": true},
		resources: []string{"windows.net", "azure.net", "azurewebsites.net", "azurecr.io", "azure-api.net"}},
}

// OwnerLabel is what people call an owner: "AWS" for "aws". A name Ocluso
// doesn't know is returned as it is.
func OwnerLabel(name string) string {
	for _, c := range clouds {
		if c.name == name {
			return c.label
		}
	}
	if p := find(name); p != nil && p.Label != "" {
		return p.Label
	}
	return strings.TrimPrefix(name, "site:")
}

// OwnAddress is what people call provider, if Ocluso knows an address of its
// own that a key of it belongs at.
func OwnAddress(provider string) (label string, ok bool) {
	if p := find(provider); p != nil && p.API != "" {
		return p.Label, true
	}
	return "", false
}

// HostOwner says who runs host. A host Ocluso can't place is owned by its
// domain: api.linode.com by linode.com.
func HostOwner(host string) Owner {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, c := range clouds {
		for _, suf := range c.suffixes {
			if host != suf && !strings.HasSuffix(host, "."+suf) {
				continue
			}
			o := Owner{Name: c.name, Label: c.label, Known: true, Resource: true}
			rest := strings.TrimSuffix(strings.TrimSuffix(host, suf), ".")
			switch {
			case c.exact[host]:
				o.Resource = false
			case slices.Contains(c.resources, suf):
			case suf == c.suffixes[0] && c.service != nil && rest != "" && c.service(rest):
				o.Resource = false
			case c.name == "aws" && suf == "api.aws" && strings.Count(rest, ".") == 1: // sts.eu-west-1.api.aws
				o.Resource = false
			case c.name == "google" && (suf == "google.com" || suf == "gcr.io" || suf == "pkg.dev") && !strings.Contains(rest, "."):
				o.Resource = false // accounts.google.com, europe-docker.pkg.dev
			}
			return o
		}
	}
	if p := owner(host); p != nil {
		return Owner{Name: p.Name, Label: p.Label, Known: true}
	}
	site := siteOf(host)
	return Owner{Name: "site:" + site, Label: site, Resource: true}
}

// siteOf is the name a company registers: example.com for api.example.com,
// example.co.uk for api.example.co.uk. A guess without the public suffix list.
func siteOf(host string) string {
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		return host
	}
	l := strings.Split(host, ".")
	if len(l) <= 2 {
		return host
	}
	n := 2
	switch second := l[len(l)-2]; {
	case len(l[len(l)-1]) == 2 && (second == "co" || second == "com" || second == "net" || second == "org" || second == "gov" || second == "ac" || second == "edu" || second == "ne" || second == "or"):
		n = 3
	}
	return strings.Join(l[len(l)-min(n, len(l)):], ".")
}

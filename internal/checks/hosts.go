package checks

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// hosts are a provider's addresses besides its API's. Whole names only, and
// none where a customer gets a name of their own, or everybody could be "Slack".
// A host that is missing here is only unknown, so it is better to leave one out.
var hosts = map[string][]string{
	"github":       {"github.com", "uploads.github.com", "ghcr.io", "npm.pkg.github.com", "maven.pkg.github.com"},
	"gitlab":       {"registry.gitlab.com"},
	"openai":       {"eu.api.openai.com", "us.api.openai.com"},
	"vercel":       {"vercel.com"},
	"digitalocean": {"registry.digitalocean.com"},
	"heroku":       {"git.heroku.com"},
	"terraform":    {"app.eu.terraform.io"},
	"buildkite":    {"graphql.buildkite.com"},
	"snyk":         {"api.us.snyk.io", "api.eu.snyk.io", "api.au.snyk.io"},
	"postman":      {"api.postman.com"},
	"sentry":       {"us.sentry.io", "de.sentry.io"},
	"datadog":      {"api.us3.datadoghq.com", "api.us5.datadoghq.com", "api.ap1.datadoghq.com", "api.ap2.datadoghq.com", "api.datadoghq.eu", "api.ddog-gov.com"},
	"pagerduty":    {"api.eu.pagerduty.com", "events.pagerduty.com", "events.eu.pagerduty.com"},
	"slack":        {"files.slack.com", "wss-primary.slack.com", "wss-backup.slack.com"},
	"linear":       {"mcp.linear.app"},
	"airtable":     {"content.airtable.com"},
	"stripe":       {"files.stripe.com", "connect.stripe.com", "mcp.stripe.com"},
	"sendgrid":     {"api.eu.sendgrid.com"},
	"huggingface":  {"router.huggingface.co"},
	"mistral":      {"codestral.mistral.ai"},
	"cohere":       {"api.cohere.ai"},
	"elevenlabs":   {"api.us.elevenlabs.io", "api.eu.residency.elevenlabs.io"},
	"docker":       {"auth.docker.io", "registry-1.docker.io", "index.docker.io"},
}

// awsHost is a service of AWS itself, with or without a region. Not a name
// with more in front, as buckets, functions and load balancers of customers have.
var awsHost = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z]{2}(-[a-z]+)+-\d)?\.amazonaws\.com$`)

// hostOf returns the host of an address as the recorder notes it: with a port
// only if it is not the usual one.
func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	h := strings.ToLower(u.Host)
	if u.Scheme == "http" {
		return strings.TrimSuffix(h, ":80")
	}
	return strings.TrimSuffix(h, ":443")
}

// owner returns the provider host belongs to, or nil.
func owner(host string) *Provider {
	for i := range table {
		p := &table[i]
		if p.API != "" && host == hostOf(p.API) || p.Name == "aws" && awsHost.MatchString(host) {
			return p
		}
		for _, h := range hosts[p.Name] {
			if h == host {
				return p
			}
		}
	}
	return nil
}

// Place is what can be said about a host that a command with a key connected to.
type Place struct {
	OK   bool   `json:"ok"`  // the key belongs there
	Odd  bool   `json:"odd"` // it belongs elsewhere, as far as ocluso knows. Neither: no idea where it belongs
	Text string `json:"text"`
}

// PlaceOf compares host with where t belongs: at its provider, or where the
// user said. It looks nothing up. nil: there is nothing to compare with.
func PlaceOf(t *store.Token, host string) *Place {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if t == nil || host == "" {
		return nil
	}
	if _, at, ok := strings.Cut(t.Login, ":"); ok && strings.ToLower(at) == host { // docker:HOST, terraform:HOST
		return &Place{OK: true, Text: "The address this login was saved for"}
	}
	if t.APIURL != "" && hostOf(t.APIURL) == host || t.BaseURL != "" && hostOf(t.BaseURL) == host {
		return &Place{OK: true, Text: "The address you set for this key"}
	}
	mine, theirs := find(t.Provider), owner(host)
	if mine != nil && mine.API == "" { // a JWT, or a check of the user's own
		mine = nil
	}
	if theirs == nil { // a cloud's own service, such as oauth2.googleapis.com
		if o := HostOwner(host); o.Known && !o.Resource && (mine == nil || o.Name != mine.Name) {
			theirs = &Provider{Name: o.Name, Label: o.Label}
		}
	}
	switch {
	case mine == nil && theirs == nil:
		return nil
	case mine == nil:
		return &Place{Text: theirs.Label + "'s address"}
	case theirs == nil:
		return &Place{Odd: true, Text: "Not an address Ocluso knows for " + mine.Label}
	case theirs.Name == mine.Name:
		return &Place{OK: true, Text: mine.Label + "'s own address"}
	}
	return &Place{Odd: true, Text: theirs.Label + "'s address, not " + mine.Label + "'s"}
}

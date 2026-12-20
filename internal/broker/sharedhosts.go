package broker

import (
	"fmt"
	"sort"
	"strings"
)

// Shared hosting: names under which anyone can sign up and serve what they
// like. An allowlist entry that reaches one lets an approved key be sent to a
// stranger's site, the very thing the allowlist is for stopping. This is a
// short list of the common ones, not the Public Suffix List: a warning, not a
// guarantee.

// sharedParents are domains with customers' sites or endpoints below them, at
// some depth: a wildcard over one of them reaches other people's.
var sharedParents = []string{
	"amazonaws.com", "cloudfront.net", "awsapprunner.com", "on.aws", "lambda-url.on.aws",
	"googleapis.com", "googleusercontent.com", "appspot.com", "cloudfunctions.net", "run.app", "web.app", "firebaseapp.com", "firebaseio.com",
	"windows.net", "azurewebsites.net", "azureedge.net", "azurestaticapps.net", "cloudapp.net", "azure-api.net",
	"github.io", "githubusercontent.com", "github.dev", "githubpreview.dev",
	"gitlab.io", "bitbucket.io", "pages.dev", "workers.dev", "trycloudflare.com", "r2.dev",
	"vercel.app", "now.sh", "netlify.app", "herokuapp.com", "fly.dev", "onrender.com",
	"railway.app", "up.railway.app", "deno.dev", "ondigitalocean.app", "digitaloceanspaces.com",
	"supabase.co", "supabase.in", "glitch.me", "repl.co", "replit.dev", "replit.app", "surge.sh", "ngrok.io", "ngrok-free.app", "ngrok.app",
	"loca.lt", "serveo.net", "blogspot.com", "wordpress.com", "webflow.io", "framer.app", "carrd.co", "neocities.org",
	"s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net",
}

// sharedByPath are single hosts that serve many people's content, told apart
// by the path: an exact entry for one is still an open door unless "paths"
// narrows it.
var sharedByPath = []string{
	"raw.githubusercontent.com", "gist.githubusercontent.com", "objects.githubusercontent.com",
	"storage.googleapis.com", "s3.amazonaws.com", "dl.dropboxusercontent.com", "cdn.jsdelivr.net", "unpkg.com",
	// These show whoever owns the address every request, headers and all.
	"webhook.site", "requestbin.net", "pipedream.net", "requestcatcher.com", "beeceptor.com",
}

// under reports whether name is d or below it.
func under(name, d string) bool { return name == d || strings.HasSuffix(name, "."+d) }

// Warnings lists the allowlist entries that reach shared hosting, one line
// each, sorted. It does not stop the broker: someone may mean it, and say so
// with "paths". It is printed when the policy is checked and when the broker
// starts.
func (p *Policy) Warnings() []string {
	var out []string
	for name, tp := range p.Tokens {
		for _, h := range tp.Hosts {
			if w := sharedWarning(h, len(tp.Paths) > 0); w != "" {
				out = append(out, fmt.Sprintf("%s: %s", name, w))
			}
		}
	}
	sort.Strings(out)
	return out
}

// sharedWarning says what is wrong with one allowlist entry, or "".
func sharedWarning(entry string, hasPaths bool) string {
	n, _, wild, ok := splitPattern(entry)
	if !ok {
		return ""
	}
	if wild {
		for _, d := range sharedParents {
			// *.vercel.app, *.amazonaws.com, and *.us-east-1.amazonaws.com alike;
			// *.myapp.vercel.app is one customer's, and fine.
			if under(n, d) && !isOneCustomer(n, d) {
				return fmt.Sprintf("%q reaches names under %s, which anyone can sign up for: where a stranger runs code or reads requests there, the key reaches them. Name the exact hosts instead", entry, d)
			}
		}
	}
	for _, h := range sharedByPath {
		if (wild && under(h, n)) || (!wild && n == h) {
			if hasPaths {
				return ""
			}
			return fmt.Sprintf("%q serves many people's content, told apart by the path, so it doesn't pin the key to yours. Limit it with \"paths\"", entry)
		}
	}
	return ""
}

// isOneCustomer reports whether n, a name under the shared domain d, is a
// customer's own name there: one more label than d where d hands out one
// label per customer. For the cloud providers' deep names (region, service)
// it can't tell, so it says no and the warning stands.
func isOneCustomer(n, d string) bool {
	if n == d {
		return false
	}
	perLabel := map[string]bool{"github.io": true, "gitlab.io": true, "bitbucket.io": true, "pages.dev": true, "workers.dev": true,
		"vercel.app": true, "netlify.app": true, "herokuapp.com": true, "fly.dev": true, "onrender.com": true, "deno.dev": true,
		"supabase.co": true, "glitch.me": true, "surge.sh": true, "web.app": true, "firebaseapp.com": true, "up.railway.app": true}
	return perLabel[d] && !strings.Contains(strings.TrimSuffix(n, "."+d), ".")
}

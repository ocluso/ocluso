package commitcheck

import (
	"regexp"
	"strings"
)

// GitHub App installation tokens are a JWT since 2026, signed by GitHub:
// https://github.blog/changelog/2026-04-24-notice-about-upcoming-new-format-for-github-app-installation-tokens/
var ghsJWT = regexp.MustCompile(`^ghs_[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,}$`)

var gemini = regexp.MustCompile(`^AIza[A-Za-z0-9_-]{35}$`)

// Random reports whether all of v is a key that a provider made, with so much
// chance in it that nobody can guess it from its hash. A password isn't, and
// neither is something a person typed after a provider's prefix.
func Random(v string) bool {
	if ghsJWT.MatchString(v) || gemini.MatchString(v) && !placeholder(v[4:], true) {
		return true
	}
	for _, s := range shapes() {
		switch s.kind {
		case "AWS access key", awsSecret, "Slack webhook", "private key", pemBase64, pgpKey, "Gemini key":
			continue // an id, or not a key by itself
		}
		if strings.HasPrefix(v, s.prefix) {
			if start, end, ok := s.match([]byte(v)); ok && start == 0 && end == len(v) {
				return true
			}
		}
	}
	return false
}

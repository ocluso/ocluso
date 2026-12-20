package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/keyring"
)

// Scheme says how a token's value is placed in a request.
type Scheme string

const (
	// Bearer sends Authorization: Bearer <value>. The default.
	Bearer Scheme = "bearer"
	// HeaderScheme sends <Header>: <value> verbatim.
	HeaderScheme Scheme = "header"
)

// TokenPolicy is what one token may be used for through the broker.
type TokenPolicy struct {
	// Hosts is the allowlist. An entry is either an exact host
	// ("api.github.com") or a wildcard ("*.example.com") that matches any
	// subdomain but not the apex. An entry without a port means port 443
	// only; "host:8443" allows exactly that port. This is the protection that
	// stops an approved token from being sent to an attacker's host, or to
	// another service on an allowed one.
	Hosts []string `json:"hosts"`
	// Scheme and Header decide how the value is attached. Default: bearer.
	Scheme Scheme `json:"scheme,omitempty"`
	Header string `json:"header,omitempty"`
	// AgentAllowed lets a caller that looks like an AI agent use this token.
	// Off by default: prod/billing tokens stay human-only, as with
	// --no-agents elsewhere in ocluso.
	AgentAllowed bool `json:"agent_allowed,omitempty"`
	// GitUser is the HTTP Basic username for the git op (the token is the
	// password). Default "x-access-token", which GitHub and GitLab accept.
	GitUser string `json:"git_user,omitempty"`
	// Methods, if set, are the only HTTP methods a request may use, checked on
	// every request: ["GET", "HEAD"] makes a key read-only. On the git
	// gateway a fetch counts as GET and a push as POST (see gitMethod).
	Methods []string `json:"methods,omitempty"`
	// Paths, if set, are the only paths a request may go to, checked on every
	// request. Each one is a prefix of whole segments, where * stands for any
	// one segment: "/repos/OWNER/*" allows /repos/OWNER/x and everything under
	// it, not /repos/OWNER or /repos/OTHER/x. Case counts.
	Paths []string `json:"paths,omitempty"`
	// RequirePresence: a person's Touch ID before each use, whoever asks
	// (see Daemon.askPerson). A daemon that can't ask refuses the key.
	RequirePresence bool `json:"require_presence,omitempty"`
}

// methodsKnown are the methods a policy may name. TRACE, CONNECT and OPTIONS
// are never forwarded, whatever a policy says.
var methodsKnown = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}

// allowRequest says why a request with this method to this path (escaped, as
// sent) may not go through, or "" if it may. Only Methods and Paths are looked
// at: the host was decided when the gateway opened.
func (tp TokenPolicy) allowRequest(method, escPath string) string {
	if len(tp.Methods) > 0 && !slices.Contains(tp.Methods, strings.ToUpper(method)) {
		return fmt.Sprintf("the broker policy allows this key only %s, not %s", strings.Join(tp.Methods, ", "), printableShort(method))
	}
	if len(tp.Paths) == 0 {
		return ""
	}
	segs, ok := pathSegments(escPath)
	if !ok {
		return "the broker policy limits this key to some paths, and this one can't be matched safely (an encoded / or \\, an empty part, . or ..)"
	}
	for _, pat := range tp.Paths {
		if pathMatch(pat, segs) {
			return ""
		}
	}
	return fmt.Sprintf("the broker policy allows this key only under %s, not %s", strings.Join(tp.Paths, ", "), printableShort(escPath))
}

// pathSegments splits an escaped path into its unescaped segments. A segment
// that is empty (except a final slash), . or .., or that holds a / or \ once
// unescaped, is refused: a server could read it as more than one segment, and
// the policy would be matching something else than what it reaches.
func pathSegments(esc string) ([]string, bool) {
	if !strings.HasPrefix(esc, "/") {
		return nil, false
	}
	parts := strings.Split(esc[1:], "/")
	if n := len(parts); n > 1 && parts[n-1] == "" {
		parts = parts[:n-1]
	}
	if len(parts) == 1 && parts[0] == "" {
		return nil, true // "/"
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		u, err := url.PathUnescape(p)
		if err != nil || u == "" || u == "." || u == ".." || strings.ContainsAny(u, "/\\") {
			return nil, false
		}
		out = append(out, u)
	}
	return out, true
}

// pathMatch reports whether a path's segments start with the pattern's.
func pathMatch(pattern string, segs []string) bool {
	want, ok := patternSegments(pattern)
	if !ok || len(want) > len(segs) {
		return false
	}
	for i, w := range want {
		if w != "*" && w != segs[i] {
			return false
		}
	}
	return true
}

// patternSegments splits a paths entry; ok is false for one that is not a
// path: no leading /, an empty part, . or .., a ?, #, % or backslash, or ** (which reads
// as "anything below", and is spelt by ending the prefix instead).
func patternSegments(pattern string) ([]string, bool) {
	if !strings.HasPrefix(pattern, "/") || strings.ContainsAny(pattern, "?#%\\") ||
		strings.ContainsFunc(pattern, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, false
	}
	rest := strings.TrimSuffix(pattern[1:], "/")
	if rest == "" {
		return nil, true // "/": everything
	}
	segs := strings.Split(rest, "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." || (strings.Contains(s, "*") && s != "*") {
			return nil, false
		}
	}
	return segs, true
}

// printableShort quotes what a caller sent, short, for a refusal.
func printableShort(s string) string {
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return strconv.Quote(s)
}

// gitUser is the Basic-auth username for git-over-HTTPS, defaulting to a value
// GitHub and GitLab both accept with the token as the password.
func (tp TokenPolicy) gitUser() string {
	if tp.GitUser != "" {
		return tp.GitUser
	}
	return "x-access-token"
}

// header is the request header this policy's value goes in, in the spelling
// net/http uses (the gateway looks it up by that spelling).
func (tp TokenPolicy) header() string {
	if tp.Scheme == HeaderScheme && tp.Header != "" {
		return textproto.CanonicalMIMEHeaderKey(tp.Header)
	}
	return "Authorization"
}

// scheme is what the gateway really does with the value: Authorization always
// carries "Bearer <value>", any other header the value alone.
func (tp TokenPolicy) scheme() Scheme {
	if tp.header() == "Authorization" {
		return Bearer
	}
	return HeaderScheme
}

// Policy maps token names to what they may do through the broker.
type Policy struct {
	Tokens map[string]TokenPolicy `json:"tokens"`
}

// Load reads a policy file. A missing file is an empty policy, not an error.
// A field the broker does not know is an error: a limit someone wrote down
// and the broker ignored would be a limit that isn't there.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Policy{Tokens: map[string]TokenPolicy{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("broker policy %s: %w", path, err)
	}
	if p.Tokens == nil {
		p.Tokens = map[string]TokenPolicy{}
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("broker policy %s: %w", path, err)
	}
	return &p, nil
}

// notForKeys are headers the gateway or net/http own; a key can't go in them.
var notForKeys = map[string]bool{"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true,
	"Upgrade": true, "Origin": true, "Sec-Fetch-Site": true, "Accept-Encoding": true, "Te": true, "Trailer": true}

var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]+$`)

// validate refuses a policy that would not do what it says.
func (p *Policy) validate() error {
	for name, tp := range p.Tokens {
		if err := ValidateToken(name, tp); err != nil {
			return err
		}
	}
	return nil
}

// ValidateToken refuses one token's policy that would not do what it says,
// as Load does for a file: for a source that keeps policies elsewhere (the
// app's holder keeps each next to its key) and checks one when it is set.
// It spells the methods in capitals in place.
func ValidateToken(name string, tp TokenPolicy) error {
	if err := keyring.ValidateName(name); err != nil {
		return fmt.Errorf("token %q: %w", name, err)
	}
	for _, h := range tp.Hosts {
		if !validPattern(h) {
			return fmt.Errorf("token %q: host %q must be a hostname like api.github.com or *.example.com, with an optional :port", name, h)
		}
	}
	switch tp.Scheme {
	case "", Bearer:
		if tp.Header != "" {
			return fmt.Errorf(`token %q: "header" needs "scheme": "header"`, name)
		}
	case HeaderScheme:
		h := textproto.CanonicalMIMEHeaderKey(tp.Header)
		switch {
		case !headerNameRe.MatchString(tp.Header):
			return fmt.Errorf(`token %q: "scheme": "header" needs a header name in "header"`, name)
		case h == "Authorization":
			return fmt.Errorf(`token %q: Authorization is sent as "Bearer <value>"; use "scheme": "bearer"`, name)
		case notForKeys[h]:
			return fmt.Errorf("token %q: a key can't be sent in the %s header", name, h)
		}
	default:
		return fmt.Errorf(`token %q: unknown scheme %q (bearer or header)`, name, tp.Scheme)
	}
	for i, m := range tp.Methods {
		if !methodsKnown[strings.ToUpper(m)] {
			return fmt.Errorf("token %q: method %q: choose from GET, HEAD, POST, PUT, PATCH, DELETE", name, m)
		}
		tp.Methods[i] = strings.ToUpper(m)
	}
	if tp.Methods != nil && len(tp.Methods) == 0 {
		return fmt.Errorf(`token %q: "methods": [] would allow nothing; leave it out to allow every method`, name)
	}
	for _, pat := range tp.Paths {
		if _, ok := patternSegments(pat); !ok {
			return fmt.Errorf(`token %q: path %q must look like /repos/OWNER/* (a prefix of whole parts, * for any one part, no ?, # or %%)`, name, pat)
		}
	}
	if tp.Paths != nil && len(tp.Paths) == 0 {
		return fmt.Errorf(`token %q: "paths": [] would allow nothing; leave it out to allow every path`, name)
	}
	for _, h := range tp.Hosts {
		if n, _, wild, _ := splitPattern(h); wild && !strings.Contains(n, ".") {
			return fmt.Errorf("token %q: host %q allows every name under .%s; name the service's own domain", name, h, n)
		}
	}
	if strings.ContainsFunc(tp.GitUser, func(r rune) bool { return r <= ' ' || r > '~' || r == ':' }) {
		return fmt.Errorf("token %q: git_user can't contain spaces or a colon", name)
	}
	return nil
}

// allow reports whether token may be used against host, and returns its policy.
func (p *Policy) allow(token, host string) (TokenPolicy, bool) {
	tp, ok := p.Tokens[token]
	if !ok {
		return TokenPolicy{}, false
	}
	for _, pat := range tp.Hosts {
		if hostMatch(pat, host) {
			return tp, true
		}
	}
	return tp, false
}

// httpsPort is what a host or an allowlist entry without a port means.
const httpsPort = "443"

// hostMatch matches an allowlist entry against a host, case-insensitively.
// "*.example.com" matches a subdomain (at any depth) but not the apex; any
// other entry matches only itself. The port must match too: an entry without
// one allows only 443, so an allowed host does not also allow every other
// service that happens to run on it.
func hostMatch(pattern, host string) bool {
	pn, pp, wild, ok := splitPattern(pattern)
	if !ok {
		return false
	}
	hn, hp, ok := splitHost(host)
	if !ok {
		return false
	}
	if pp == "" {
		pp = httpsPort
	}
	if hp == "" {
		hp = httpsPort
	}
	if pp != hp {
		return false
	}
	if wild {
		return strings.HasSuffix(hn, "."+pn)
	}
	return pn == hn
}

// validPattern reports whether an allowlist entry can ever match.
func validPattern(pattern string) bool {
	_, _, _, ok := splitPattern(pattern)
	return ok
}

func splitPattern(pattern string) (name, port string, wild, ok bool) {
	pattern = strings.TrimSpace(pattern)
	if rest, cut := strings.CutPrefix(pattern, "*."); cut {
		wild, pattern = true, rest
	}
	name, port, ok = splitHost(pattern)
	if wild && strings.HasPrefix(name, "[") { // no subdomains of an address
		ok = false
	}
	return name, port, wild, ok
}

var (
	hostRe = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$`)
	ip6Re  = regexp.MustCompile(`^\[[0-9a-f:.]+\]$`)
	portRe = regexp.MustCompile(`^:[0-9]{1,5}$`)
)

// splitHost takes "name", "name:port" or "[v6]:port" apart, lowercased and
// without a trailing dot. Anything else is refused rather than guessed at:
// the result decides where a key is sent.
func splitHost(s string) (name, port string, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	rest := ""
	if strings.HasPrefix(s, "[") {
		i := strings.IndexByte(s, ']')
		if i < 0 {
			return "", "", false
		}
		name, rest = s[:i+1], s[i+1:]
		if !ip6Re.MatchString(name) {
			return "", "", false
		}
	} else {
		name = s
		if i := strings.IndexByte(s, ':'); i >= 0 {
			name, rest = s[:i], s[i:]
		}
		name = strings.TrimSuffix(name, ".")
		if len(name) > 253 || !hostRe.MatchString(name) {
			return "", "", false
		}
	}
	if rest != "" {
		if !portRe.MatchString(rest) {
			return "", "", false
		}
		n, _ := strconv.Atoi(rest[1:])
		if n < 1 || n > 65535 {
			return "", "", false
		}
		port = strconv.Itoa(n)
	}
	return name, port, true
}

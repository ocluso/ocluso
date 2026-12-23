package commitcheck

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strings"
	"unicode/utf8"
)

// k8sSecret follows a Kubernetes Secret in YAML, line by line, to find the
// values under its data:, which are base64. Only lines in the same hunk count:
// a Secret is seen when its kind: and data: are added with its values, as in a
// new file.
type k8sSecret struct {
	secret bool // kind: Secret, in this YAML document
	data   bool // under its data:
}

var (
	k8sKindRe  = regexp.MustCompile(`^kind:\s*["']?Secret["']?\s*(?:#.*)?$`)
	k8sDataRe  = regexp.MustCompile(`^data:\s*(?:#.*)?$`)
	k8sValueRe = regexp.MustCompile(`^\s+["']?([A-Za-z0-9._-]+)["']?:\s*["']?([A-Za-z0-9+/]{8,}={0,2})["']?\s*(?:#.*)?$`)
	// Names of what a Secret holds besides keys: a login's user, where it goes.
	k8sNotSecret = regexp.MustCompile(`(?i)(?:user|username|login|email|host|hostname|server|port|name|namespace|region|zone|bucket|endpoint|address|id|crt|cert|certificate|pub|ca)$`)
)

const k8sValue = "Kubernetes Secret value"

// line reads one added line and returns the span of a secret value in it.
func (k *k8sSecret) line(b []byte) (span, bool) {
	l := strings.TrimRight(string(b), "\r\n")
	switch {
	case l == "---" || strings.HasPrefix(l, "--- "):
		*k = k8sSecret{}
		return span{}, false
	case k8sKindRe.MatchString(l):
		k.secret = true
		return span{}, false
	case k8sDataRe.MatchString(l):
		k.data = k.secret
		return span{}, false
	case l == "" || strings.HasPrefix(strings.TrimSpace(l), "#"):
		return span{}, false
	case l[0] != ' ' && l[0] != '\t':
		k.data = false
		return span{}, false
	}
	if !k.data {
		return span{}, false
	}
	m := k8sValueRe.FindStringSubmatchIndex(l)
	if m == nil || k8sNotSecret.MatchString(strings.NewReplacer("_", "", "-", "", ".", "").Replace(l[m[2]:m[3]])) {
		return span{}, false
	}
	d, err := base64.StdEncoding.DecodeString(l[m[4]:m[5]])
	if err != nil || !secretValue(d) {
		return span{}, false
	}
	return span{start: m[4], end: m[5], kind: k8sValue}, true
}

// secretValue reports whether d, a Secret's value, can be a key or password.
// A certificate or public key is not, nor an address without a password, a
// placeholder, or a plain word.
func secretValue(d []byte) bool {
	if !utf8.Valid(d) {
		return len(d) >= 16 // a keystore, a key in binary
	}
	v := strings.TrimSpace(string(d))
	switch {
	case strings.HasPrefix(v, "-----BEGIN ") && !strings.Contains(v[:min(len(v), 60)], "PRIVATE KEY"):
		return false
	case strings.HasPrefix(v, "-----BEGIN "), strings.HasPrefix(v, "{") && bytes.Contains(d, []byte(`"auth"`)):
		return true // a private key, a registry login
	case strings.Contains(v, "://"):
		return cmdURLRe.MatchString(v) && !strings.ContainsAny(v, "${")
	}
	return !strings.ContainsAny(v, " \n") && typed(v)
}

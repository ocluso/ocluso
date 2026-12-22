package commitcheck

import (
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/redact"
)

var oneLineKey = regexp.MustCompile(`^[A-Za-z0-9+/]{128,}={0,2}$`)

// Lines adds the long lines of keys that have several. Shown with line
// numbers, an indent or diff marks, such a key is no longer one piece of text.
// A private key kept as one line is usually seen in lines of 64.
func Lines(secrets []redact.Secret) []redact.Secret {
	out := append([]redact.Secret{}, secrets...)
	for _, s := range secrets {
		lines := strings.Split(s.Value, "\n")
		if oneLineKey.MatchString(s.Value) {
			for v := s.Value; len(v) >= 40; v = v[min(64, len(v)):] {
				lines = append(lines, v[:min(64, len(v))])
			}
		}
		if len(lines) == 1 {
			continue
		}
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if len(l) >= 40 && l != s.Value && !strings.HasPrefix(l, "-----") && !placeholder(l, true) {
				out = append(out, redact.Secret{Name: s.Name, Value: l})
			}
		}
	}
	return out
}

// Found names the stored tokens in text, and the kinds of other keys in it.
func (f *Finder) Found(text []byte) (tokens, kinds []string) {
	seen := map[string]bool{}
	for _, s := range f.find(text) {
		if seen[s.token+"\x00"+s.kind] {
			continue
		}
		seen[s.token+"\x00"+s.kind] = true
		if s.token != "" {
			tokens = append(tokens, s.token)
		} else {
			kinds = append(kinds, s.kind)
		}
	}
	return tokens, kinds
}

// Keys returns the provider keys in text, for counting distinct ones. The
// caller must not show them.
func (f *Finder) Keys(text []byte) []string {
	var out []string
	for _, s := range f.find(text) {
		out = append(out, string(text[s.start:s.end]))
	}
	return out
}

// Found is a key in a piece of text.
type Found struct {
	Start, End int
	Token      string // a stored token, or
	Kind       string // what the key looks like
	Possible   string // why it is only a possible key; "" if it is sure
}

// Name says what was found.
func (f Found) Name() string {
	if f.Token != "" {
		return f.Token
	}
	return f.Kind
}

// Spans returns where the keys in text are. A known format in the middle of a
// longer word, such as an encoded picture, does not count.
func (f *Finder) Spans(text []byte) []Found {
	var out []Found
	for _, s := range f.find(text) {
		if s.token != "" || !insideWord(text, s.start) {
			out = append(out, Found{Start: s.start, End: s.end, Token: s.token, Kind: s.kind})
		}
	}
	return out
}

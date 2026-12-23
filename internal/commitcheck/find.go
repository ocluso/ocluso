// Package commitcheck finds keys in what is about to be committed, and
// installs the git hook that runs the check. It reports names, files and
// lines, never a value.
package commitcheck

import (
	"bytes"
	"slices"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/decoy"
	"github.com/DeeAjayi/ocluso/internal/keyformat"
	"github.com/DeeAjayi/ocluso/internal/redact"
)

// needle is text to look for: one form of a stored value, or the prefix that
// starts a provider's key.
type needle struct {
	b      []byte
	token  string
	shape  *shape
	format *keyformat.Format // a company's or the user's own format
}

// Finder looks for many needles in one pass over the text.
type Finder struct {
	byStart [1 << 16][]needle // by the first two bytes
	longest int
	// decoys are ocluso's own fake keys. They are never a key found in plain
	// text; ReadDiff reports them on their own, as Hit.Decoy.
	decoys *decoy.Matcher
}

// NewFinder looks for the given stored values, for provider key formats, and
// for the formats a company or the user added (internal/keyformat).
func NewFinder(secrets []redact.Secret) *Finder {
	f := &Finder{longest: maxShape, decoys: decoy.Known()}
	add := func(n needle) {
		k := int(n.b[0])<<8 | int(n.b[1])
		f.byStart[k] = append(f.byStart[k], n)
		f.longest = max(f.longest, len(n.b))
	}
	for _, s := range secrets {
		for _, b := range redact.Forms(s) {
			add(needle{b: b, token: s.Name})
		}
	}
	for _, s := range shapes() {
		add(needle{b: []byte(s.prefix), shape: &s})
	}
	for _, x := range keyformat.Extra() {
		lead, fold := x.Lead()
		if !fold {
			add(needle{b: []byte(lead), format: x})
			continue
		}
		// In any case: under each way of writing its first two letters.
		b := []byte(lead)
		seen := map[string]bool{}
		for _, c0 := range []byte{lower(b[0]), upper(b[0])} {
			for _, c1 := range []byte{lower(b[1]), upper(b[1])} {
				k := string([]byte{c0, c1})
				if !seen[k] {
					seen[k] = true
					add(needle{b: append([]byte{c0, c1}, b[2:]...), format: x})
				}
			}
		}
	}
	return f
}

func lower(c byte) byte { return bytes.ToLower([]byte{c})[0] }
func upper(c byte) byte { return bytes.ToUpper([]byte{c})[0] }

// span is one key found in a piece of text.
type span struct {
	start, end int
	token      string // a stored token, or
	kind       string // what a key looks like
	possible   string // why it is only a possible key; "" if sure
}

func (f *Finder) find(line []byte) []span {
	var stored, shaped []span
	var formats []*keyformat.Format // seen in the line: their regex looks at all of it
	for i := 0; i+1 < len(line); i++ {
		for _, n := range f.byStart[int(line[i])<<8|int(line[i+1])] {
			if n.format != nil {
				if len(line)-i >= len(n.b) && bytes.EqualFold(line[i:i+len(n.b)], n.b) && !slices.Contains(formats, n.format) {
					formats = append(formats, n.format)
				}
				continue
			}
			if !bytes.HasPrefix(line[i:], n.b) {
				continue
			}
			if n.shape == nil {
				stored = append(stored, span{start: i, end: i + len(n.b), token: n.token})
				continue
			}
			if strings.HasPrefix(n.shape.prefix, "sk-") && insideWord(line, i) {
				continue // "task-", "disk-"
			}
			if n.shape.word && (insideWord(line, i) || i > 0 && line[i-1] == '_') {
				continue
			}
			if s, e, ok := n.shape.match(line[i:]); ok && (n.shape.near == nil || n.shape.near.Match(line)) {
				shaped = append(shaped, span{start: i + s, end: i + e, kind: n.shape.kind})
			}
		}
	}
	for _, x := range formats {
		for _, s := range x.Find(line) {
			if sp := (span{start: s.Start, end: s.End, kind: x.Label()}); !overlaps(shaped, sp) { // a format ocluso knows comes first
				shaped = append(shaped, sp)
			}
		}
	}
	// A stored key also has its provider's format: its own name says more.
	out := stored
	for _, s := range shaped {
		if !overlaps(stored, s) && !f.decoys.Contains(line[s.start:s.end]) {
			out = append(out, s)
		}
	}
	return out
}

// insideWord reports whether position i continues a word. The n of a written
// "\n" does not count.
func insideWord(line []byte, i int) bool {
	return i > 0 && strings.IndexByte(alnum, line[i-1]) >= 0 && (i < 2 || line[i-2] != '\\')
}

func overlaps(l []span, s span) bool {
	for _, x := range l {
		if s.start < x.end && x.start < s.end {
			return true
		}
	}
	return false
}

// Mask hides keys in text that is about to be shown, such as a file name.
func (f *Finder) Mask(s string) string {
	found := f.find([]byte(s))
	sort.Slice(found, func(i, j int) bool { return found[i].start < found[j].start })
	var b strings.Builder
	at := 0
	for _, x := range found {
		if x.start >= at {
			b.WriteString(s[at:x.start] + "[REDACTED]")
		}
		at = max(at, x.end)
	}
	return b.String() + s[at:]
}

// Kinds lists the key formats ocluso knows, by name, without the extra ones.
func Kinds() []string {
	var out []string
	for _, s := range shapes() {
		if !slices.Contains(out, s.kind) {
			out = append(out, s.kind)
		}
	}
	return out
}

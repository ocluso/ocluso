// Package outgoing looks for keys in what a program is about to send to an AI
// provider: stored keys in every form redact knows, and well-known key
// formats. A key found is replaced, so that the request stays valid.
package outgoing

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/decoy"
	"github.com/DeeAjayi/ocluso/internal/redact"
)

// Checker looks for keys. It is safe for use by many requests at once.
type Checker struct {
	find  *commitcheck.Finder
	plain map[string]bool // stored keys as text; other forms are base64
	forms [][]byte

	// Printed, if set, finds keys that are known by a fingerprint only.
	Printed func(b []byte) []commitcheck.Found

	// decoys are ocluso's fake keys. One in a request means a program read
	// it: it is replaced like a key, and OnDecoy, if set, is told.
	decoys  *decoy.Matcher
	OnDecoy func([]decoy.Hit)
}

// New looks for these stored keys and for known formats.
func New(secrets []redact.Secret) *Checker {
	c := &Checker{plain: map[string]bool{}, decoys: decoy.Known()}
	secrets = commitcheck.Lines(secrets)
	var all []redact.Secret
	for _, s := range secrets {
		seen := map[string]bool{}
		for _, v := range append([]string{s.Value}, nested(s.Value)...) {
			if seen[v] {
				continue
			}
			seen[v] = true
			all = append(all, redact.Secret{Name: s.Name, Value: v})
			c.plain[v], c.plain[url.QueryEscape(v)], c.plain[strings.ReplaceAll(v, "/", `\/`)] = true, true, true
		}
	}
	for _, s := range all {
		c.forms = append(c.forms, redact.Forms(s)...)
	}
	c.find = commitcheck.NewFinder(all)
	return c
}

// Forms lists every stored form, for streams too large to look at as a whole.
func (c *Checker) Forms() [][]byte { return c.forms }

// nested returns s as it looks inside JSON that is itself inside a string, the
// way the usual encoders write it. Tools' results arrive like that.
func nested(s string) []string {
	html, _ := json.Marshal(s)
	var ascii strings.Builder
	for _, r := range escaped(s) {
		if r < 0x80 {
			ascii.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&ascii, `\u%04x`, u)
		}
	}
	return []string{escaped(s), string(html[1 : len(html)-1]), ascii.String()}
}

func escaped(s string) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(s)
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(b.String()), `"`), `"`)
}

// encoded reports whether a known format is only a chance match in the middle
// of an encoded file.
func encoded(b []byte, f commitcheck.Found) bool {
	in := func(i int) bool {
		x := b[i]
		return x >= 'a' && x <= 'z' || x >= 'A' && x <= 'Z' || x >= '0' && x <= '9' || x == '+' || x == '/'
	}
	from, to := f.Start, f.End
	for from > 0 && in(from-1) && f.Start-from < 200 {
		from--
	}
	for to < len(b) && in(to) && to-f.End < 200 {
		to++
	}
	return f.Start-from+to-f.End >= 120
}

// Text replaces keys in b. names says what was found, one entry per place.
// With keep the length stays the same, for formats that depend on it.
func (c *Checker) Text(b []byte, keep bool) (out []byte, names []string) {
	var found []commitcheck.Found
	for _, f := range c.find.Spans(b) {
		if f.Token != "" || !encoded(b, f) {
			found = append(found, f)
		}
	}
	printed := map[int]bool{}
	if hits := c.decoys.Find(b); len(hits) > 0 {
		for _, h := range hits {
			found = append(found, commitcheck.Found{Start: h.Start, End: h.End, Token: h.Name})
			printed[h.Start] = true
		}
		if c.OnDecoy != nil {
			c.OnDecoy(hits)
		}
	}
	if c.Printed != nil {
		for _, f := range c.Printed(b) {
			found = append(found, f)
			printed[f.Start] = true
		}
	}
	if len(found) == 0 {
		return b, nil
	}
	sort.SliceStable(found, func(i, j int) bool {
		if found[i].Start != found[j].Start {
			return found[i].Start < found[j].Start
		}
		return found[i].End > found[j].End
	})
	at := 0
	for _, f := range found {
		if f.Start < at { // part of the one before
			if f.End <= at {
				continue
			}
			f.Start = at
		} else {
			names = append(names, f.Name())
		}
		out = append(out, b[at:f.Start]...)
		switch {
		case f.Token != "" && !printed[f.Start] && !c.plain[string(b[f.Start:f.End])]:
			// Inside an encoded file. Anything but base64 would break it.
			out = append(out, bytes.Repeat([]byte("A"), f.End-f.Start)...)
		case keep:
			out = append(out, bytes.Repeat([]byte("*"), f.End-f.Start)...)
		default:
			out = append(out, redact.Label(f.Name())...)
		}
		at = f.End
	}
	return append(out, b[at:]...), names
}

// JSON replaces keys inside the strings of a JSON document and leaves every
// other byte alone. ok is false if b is not valid JSON.
func (c *Checker) JSON(b []byte) (out []byte, names []string, ok bool) {
	if !json.Valid(b) {
		return nil, nil, false
	}
	at := 0 // copied up to here
	for i := 0; i < len(b); i++ {
		if b[i] != '"' {
			continue
		}
		start, esc := i, false
		for i++; b[i] != '"'; i++ { // valid JSON, so it ends
			if b[i] == '\\' {
				esc = true
				i++
			}
		}
		text := b[start+1 : i]
		if esc {
			var s string
			if json.Unmarshal(b[start:i+1], &s) != nil {
				continue
			}
			text = []byte(s)
		}
		clean, found := c.Text(text, false)
		if len(found) == 0 {
			continue
		}
		names = append(names, found...)
		out = append(out, b[at:start]...)
		if !esc && utf8.Valid(clean) {
			out = append(append(append(out, '"'), clean...), '"')
		} else {
			out = append(append(append(out, '"'), escaped(string(clean))...), '"')
		}
		at = i + 1
	}
	if at == 0 {
		return b, nil, true
	}
	return append(out, b[at:]...), names, true
}

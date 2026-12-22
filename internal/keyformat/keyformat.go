// Package keyformat holds key formats that a company, or the user, adds to the
// ones ocluso knows. A format has the shape of a Gitleaks rule, so that one can
// be copied from a .gitleaks.toml: id, description, regex, keywords, entropy
// and secretGroup.
//
// Every format needs fixed text that each key starts with, at least 3
// characters: the regex's own start, or prefix. A pattern without one would
// find keys everywhere, and a check that cries wolf gets switched off.
//
// A key in one of these formats counts like one in a format ocluso knows:
// commit-check stops it, report and cleanup find it, and it is masked where
// ocluso masks known formats.
package keyformat

import (
	"fmt"
	"math"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// Where a format came from.
const (
	Company = "company" // the company's policy file
	Yours   = "yours"   // the user's rules.toml
)

// MinPrefix is the shortest fixed text a format's keys may start with.
const MinPrefix = 3

// Format is one key format. The JSON names are Gitleaks' own.
type Format struct {
	ID          string   `json:"id"`
	Description string   `json:"description,omitempty"`
	Name        string   `json:"name,omitempty"` // the same as description
	Regex       string   `json:"regex"`
	Keywords    []string `json:"keywords,omitempty"`    // the line must hold one of these, in any case
	Entropy     float64  `json:"entropy,omitempty"`     // the key must have more Shannon entropy than this
	SecretGroup int      `json:"secretGroup,omitempty"` // the capture group that is the key
	Prefix      string   `json:"prefix,omitempty"`      // fixed text in every key, if the regex doesn't start with it
	Tags        []string `json:"tags,omitempty"`        // Gitleaks' own, not used

	Source  string `json:"-"` // Company or Yours
	From    string `json:"-"` // the file, for messages
	Line    int    `json:"-"` // where it starts in rules.toml
	Problem string `json:"-"` // why it is not used
	Note    string `json:"-"` // something else to know about it

	re   *regexp.Regexp
	lead string // the fixed text
	fold bool   // in any case
	keys []string
}

// Label is what a key in this format is called in findings.
func (f *Format) Label() string {
	switch {
	case strings.TrimSpace(f.Description) != "":
		return strings.TrimSpace(f.Description)
	case strings.TrimSpace(f.Name) != "":
		return strings.TrimSpace(f.Name)
	}
	return f.ID
}

// Lead is the fixed text every key holds, and whether it counts in any case.
func (f *Format) Lead() (string, bool) { return f.lead, f.fold }

// Usable reports whether the format is used.
func (f *Format) Usable() bool { return f.Problem == "" && f.re != nil }

// compile checks the format and makes it ready. A problem is kept in Problem.
func (f *Format) compile() {
	f.re, f.lead, f.fold, f.keys = nil, "", false, nil
	f.Problem = f.check()
}

func (f *Format) check() string {
	switch {
	case strings.TrimSpace(f.ID) == "":
		return "it has no id"
	case f.Regex == "":
		return "it has no regex"
	case f.Description != "" && f.Name != "" && f.Description != f.Name:
		return "description and name are the same thing; give one"
	case f.Entropy < 0 || f.Entropy > 8:
		return "entropy is a number from 0 to 8 (bits for each character)"
	case f.SecretGroup < 0:
		return "secretGroup can't be below 0"
	}
	re, err := regexp.Compile(f.Regex)
	if err != nil {
		return "the regex can't be used: " + strings.TrimPrefix(err.Error(), "error parsing regexp: ")
	}
	if f.SecretGroup > re.NumSubexp() {
		return fmt.Sprintf("secretGroup is %d, but the regex has %d group(s)", f.SecretGroup, re.NumSubexp())
	}
	if re.MatchString("") {
		return "the regex matches empty text"
	}
	lead, fold := f.Prefix, false
	if lead == "" {
		lead, fold = literalPrefix(f.Regex)
	}
	switch {
	case utf8.RuneCountInString(lead) < MinPrefix && f.Prefix != "":
		return fmt.Sprintf("prefix %q is too short: give at least %d characters every key starts with", f.Prefix, MinPrefix)
	case utf8.RuneCountInString(lead) < MinPrefix:
		return fmt.Sprintf("the regex doesn't start with fixed text of at least %d characters, so it would find keys everywhere. Start it with the text every key starts with, or say it in prefix", MinPrefix)
	case strings.ContainsAny(lead, " \t\r\n"):
		return "the fixed text every key starts with can't hold a space"
	case fold && !ascii(lead):
		return "a prefix in any case must be plain ASCII"
	}
	for _, k := range f.Keywords {
		if strings.TrimSpace(k) == "" {
			return "a keyword is empty"
		}
		f.keys = append(f.keys, strings.ToLower(k))
	}
	f.re, f.lead, f.fold = re, lead, fold
	return ""
}

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// literalPrefix is the fixed text that every match of the regex starts with,
// after any ^ or \b, and whether it counts in any case, as after (?i).
func literalPrefix(expr string) (string, bool) {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return "", false
	}
	re = re.Simplify()
	var b strings.Builder
	fold := false
	var walk func(r *syntax.Regexp) bool // false: the fixed text ends here
	walk = func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpLiteral:
			f := r.Flags&syntax.FoldCase != 0
			if b.Len() > 0 && f != fold {
				return false
			}
			fold = f
			for _, c := range r.Rune {
				if f {
					c = []rune(strings.ToLower(string(c)))[0]
				}
				b.WriteRune(c)
			}
			return true
		case syntax.OpCapture:
			return walk(r.Sub[0])
		case syntax.OpConcat:
			for _, s := range r.Sub {
				if !walk(s) {
					return false
				}
			}
			return true
		case syntax.OpBeginLine, syntax.OpBeginText, syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpEmptyMatch:
			return b.Len() == 0
		}
		return false
	}
	walk(re)
	return b.String(), fold
}

// Span is a key found in a line: where it is, and its format.
type Span struct {
	Start, End int
	Format     *Format
}

// Find returns the keys of this format in a line. A match without the fixed
// text, below the entropy, on a line without a keyword, or that looks typed
// by a person, does not count.
func (f *Format) Find(line []byte) []Span {
	if !f.Usable() || !f.holdsLead(line) {
		return nil
	}
	if len(f.keys) > 0 {
		low := strings.ToLower(string(line))
		ok := false
		for _, k := range f.keys {
			ok = ok || strings.Contains(low, k)
		}
		if !ok {
			return nil
		}
	}
	var out []Span
	for _, m := range f.re.FindAllSubmatchIndex(line, -1) {
		if !f.holdsLead(line[m[0]:m[1]]) {
			continue
		}
		start, end := m[0], m[1]
		switch {
		case f.SecretGroup > 0:
			start, end = m[2*f.SecretGroup], m[2*f.SecretGroup+1]
		case len(m) > 2: // the first group that matched something
			for g := 1; 2*g < len(m); g++ {
				if m[2*g] >= 0 && m[2*g+1] > m[2*g] {
					start, end = m[2*g], m[2*g+1]
					break
				}
			}
		}
		if start < 0 || end <= start {
			continue
		}
		key := string(line[start:end])
		if f.Entropy > 0 && Entropy(key) <= f.Entropy {
			continue
		}
		if typed(f.body(key)) {
			continue
		}
		out = append(out, Span{start, end, f})
	}
	return out
}

func (f *Format) holdsLead(b []byte) bool {
	if f.fold {
		return strings.Contains(strings.ToLower(string(b)), f.lead)
	}
	return strings.Contains(string(b), f.lead)
}

// body is the key without the fixed text, which is the same in every key.
func (f *Format) body(key string) string {
	if i := strings.Index(key, f.lead); i >= 0 && !f.fold {
		return key[i+len(f.lead):]
	}
	if i := strings.Index(strings.ToLower(key), f.lead); i >= 0 && f.fold {
		return key[i+len(f.lead):]
	}
	return key
}

var fakeWords = []string{"example", "placeholder", "changeme", "dummy", "fake", "your", "sample", "xxxx", "redacted", "123456", "abcdef", "qwerty"}

// typed reports whether the part of a key after its fixed text was typed by a
// person: a word such as "example" in it, or little variety. ocluso's own
// formats also treat "test" so; here it would hide a company's test keys, so a
// company that marks those with test_ puts it in the prefix instead.
func typed(body string) bool {
	low := strings.ToLower(body)
	for _, w := range fakeWords {
		if strings.Contains(low, w) {
			return true
		}
	}
	seen := map[rune]bool{}
	for _, r := range body {
		seen[r] = true
	}
	few := 9
	if len(body) < 24 {
		few = 7
	}
	return len(seen) < few
}

// Entropy is the Shannon entropy of s, in bits for each character.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	n := map[rune]float64{}
	total := 0.0
	for _, r := range s {
		n[r]++
		total++
	}
	e := 0.0
	for _, c := range n {
		p := c / total
		e -= p * math.Log2(p)
	}
	return e
}

// Prepare checks each format. Of two with one id, the company's counts; the
// user's is not used, and says why. Two with one id from the same file are a
// problem: the second is not used.
func Prepare(list []Format) []Format {
	out := make([]Format, len(list))
	copy(out, list)
	company := map[string]bool{}
	for i := range out {
		if out[i].Source == Company {
			company[out[i].ID] = true
		}
	}
	seen := map[string]*Format{}
	for i := range out {
		f := &out[i]
		f.compile()
		if f.ID == "" {
			continue
		}
		key := f.Source + "\x00" + f.ID
		switch {
		case f.Source != Company && company[f.ID]:
			f.Problem, f.re = "your company's policy has a format with this id; theirs counts", nil
		case seen[key] != nil && seen[key].From == f.From:
			f.Problem, f.re = fmt.Sprintf("the id %q is used twice; ids must be different", f.ID), nil
		}
		if seen[key] == nil {
			seen[key] = f
		}
	}
	return out
}

var (
	mu     sync.Mutex
	loaded bool
	all    []Format
	usable []*Format
	loader func() []Format
)

// SetLoader says how to read the formats: from the company's policy and the
// user's rules.toml. They are read once, the first time a format is needed.
func SetLoader(f func() []Format) {
	mu.Lock()
	defer mu.Unlock()
	loader, loaded = f, false
}

// Use sets the formats directly, as tests do.
func Use(list []Format) {
	mu.Lock()
	defer mu.Unlock()
	set(Prepare(list))
}

func set(list []Format) {
	all, usable, loaded = list, nil, true
	for i := range all {
		if all[i].Usable() {
			usable = append(usable, &all[i])
		}
	}
}

func load() {
	if loaded {
		return
	}
	var list []Format
	if loader != nil {
		list = loader()
	}
	set(Prepare(list))
}

// All returns every format, also those with a problem, for `ocluso formats`.
func All() []Format {
	mu.Lock()
	defer mu.Unlock()
	load()
	return all
}

// Extra returns the formats in use. This is the one place that every check
// gets them from.
func Extra() []*Format {
	mu.Lock()
	defer mu.Unlock()
	load()
	return usable
}

// Spans finds the keys of every extra format in a line, in no set order.
func Spans(line []byte) []Span {
	var out []Span
	for _, f := range Extra() {
		out = append(out, f.Find(line)...)
	}
	return out
}

// Mask replaces each key of an extra format in s.
func Mask(s, with string) string {
	found := Spans([]byte(s))
	if len(found) == 0 {
		return s
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Start < found[j].Start })
	var b strings.Builder
	at := 0
	for _, x := range found {
		if x.Start >= at {
			b.WriteString(s[at:x.Start] + with)
		}
		at = max(at, x.End)
	}
	return b.String() + s[at:]
}

// In returns the extra format of a key in v, or nil.
func In(v string) *Format {
	if sp := Spans([]byte(v)); len(sp) > 0 {
		return sp[0].Format
	}
	return nil
}

// Package conffile finds the values in a configuration file (JSON, YAML, TOML,
// XML, HCL, or plain text such as INI) so that one whole value can be swapped:
//
//	password: ocluso://DB_PASSWORD
//
// It is not a validator. It must only be certain about the values it offers:
// whatever it can't follow has a Problem, and a reference there is an error.
package conffile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/ocluso/ocluso/internal/dotenv"
)

// Formats.
const (
	JSON = "json"
	YAML = "yaml"
	TOML = "toml"
	XML  = "xml"
	HCL  = "hcl"
	Text = "text" // INI, .properties and the like: no escaping that all programs share
	NPM  = "npmrc"
)

const maxRefs = 200 // more would scroll the rest of an approval off the screen

// Value is one string value.
type Value struct {
	Path    string // where it is: database.password, users[].token
	Key     string // the last name in Path
	Line    int    // 1-based
	Text    string // the value as a program reads it; "" if it has a Problem
	Token   string // the token referred to, if it is a reference
	Problem string // why it can't be read or replaced with certainty

	start, end int  // the span that is replaced, quotes included if there are any
	quote      byte // the quote the value is in, or 0
	attr       bool // XML: an attribute
}

// File is a parsed file.
type File struct {
	Format string
	Src    string
	Values []Value

	ends     []int // where lines end
	comments [][2]int
	lost     string // why the rest of the file could not be followed
	// Unread are the lines of {...} and [...] in YAML, which are stepped over.
	Unread []int
	// Attrs holds every HCL attribute and block: path -> the text after "=".
	Attrs map[string]string
}

// FormatOf tells the format from the name, or from the first character of a
// file whose name says nothing.
func FormatOf(path, src string) string {
	if filepath.Base(path) == ".npmrc" {
		return NPM
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json", ".jsonc":
		return JSON
	case ".yml", ".yaml":
		return YAML
	case ".toml":
		return TOML
	case ".xml", ".plist", ".csproj", ".props", ".targets":
		return XML
	case ".hcl", ".tf", ".tofu", ".tfvars":
		return HCL
	case ".ini", ".cfg", ".cnf", ".properties":
		return Text
	}
	s := strings.TrimLeft(strings.TrimPrefix(src, "\ufeff"), " \t\r\n")
	switch {
	case strings.HasPrefix(s, "{"):
		return JSON
	case strings.HasPrefix(s, "<?xml"), strings.HasPrefix(s, "<!--"), strings.HasPrefix(s, "<configuration"):
		return XML
	case strings.HasPrefix(s, "---\n"), strings.HasPrefix(s, "---\r\n"):
		return YAML
	}
	return Text
}

// Parse finds the values in src.
func Parse(format, src string) (*File, error) {
	if !utf8.ValidString(src) || strings.Contains(src, "\x00") {
		return nil, errors.New("it is not UTF-8 text")
	}
	f := &File{Format: format, Src: src, Attrs: map[string]string{}}
	var err error
	switch format {
	case JSON:
		err = f.parseJSON()
	case YAML:
		f.parseYAML()
	case TOML:
		err = f.parseTOML()
	case XML:
		err = f.parseXML()
	case HCL:
		err = f.parseHCL()
	case NPM:
		f.parseNPM()
	default:
		f.parseText()
	}
	if err != nil {
		return nil, err
	}
	for i := range f.Values {
		v := &f.Values[i]
		v.Line = f.line(v.start)
		if v.Problem != "" {
			v.Text = ""
			continue
		}
		if t, ok := dotenv.Ref(v.Text); ok {
			v.Token = t
		}
	}
	f.kubeSecrets()
	return f, nil
}

func (f *File) line(at int) int {
	if f.ends == nil {
		f.ends = []int{}
		for i := 0; i < len(f.Src); i++ {
			if f.Src[i] == '\n' {
				f.ends = append(f.ends, i)
			}
		}
	}
	return 1 + sort.SearchInts(f.ends, at)
}

// Lost says from where on the file could not be followed, or "".
func (f *File) Lost() string { return f.lost }

func (f *File) skip(from, to int) { f.comments = append(f.comments, [2]int{from, to}) }

// kubeSecrets marks the values under data: in a Kubernetes Secret. They are
// base64 there, so a plain key in that place would arrive damaged.
func (f *File) kubeSecrets() {
	if f.Format != YAML && f.Format != JSON {
		return
	}
	secret := map[string]bool{}
	for _, v := range f.Values {
		if at, ok := strings.CutSuffix(v.Path, "kind"); ok && v.Text == "Secret" {
			secret[at] = true
		}
	}
	for i := range f.Values {
		v := &f.Values[i]
		if at, ok := strings.CutSuffix(v.Path, "data."+v.Key); ok && secret[at] {
			v.Token, v.Text, v.Problem = "", "", "it is in a Kubernetes Secret under data:, which wants base64. Put it under stringData: instead, where the key goes as it is"
		}
	}
}

var mentionRe = regexp.MustCompile(`(?i)ocluso://`)

// Refs returns place -> token. A mention of ocluso:// that is not a usable
// reference is an error, because the program would get that text as its key.
// Comments don't count. Errors never repeat the file's text.
func (f *File) Refs() (map[string]string, error) {
	set := map[string][]string{}
	n := 0
	all := mentionRe.FindAllStringIndex(f.Src, -1)
	if len(all) > 5*maxRefs {
		return nil, fmt.Errorf("it mentions ocluso:// more than %d times", 5*maxRefs)
	}
	for _, m := range all {
		v, comment := (*Value)(nil), false
		for i := range f.Values {
			if f.Values[i].start <= m[0] && m[1] <= f.Values[i].end {
				v = &f.Values[i]
			}
		}
		for _, c := range f.comments {
			comment = comment || c[0] <= m[0] && m[1] <= c[1]
		}
		switch {
		case v != nil && v.Token != "":
			set[v.Path] = append(set[v.Path], v.Token)
			n++
		case comment:
		case v != nil && v.Problem != "":
			return nil, fmt.Errorf("line %d: not a usable reference: %s", f.line(m[0]), v.Problem)
		case v == nil && f.lost != "" && !comment:
			return nil, fmt.Errorf("line %d: not a usable reference: %s", f.line(m[0]), f.lost)
		default:
			why := "the whole value must be ocluso://NAME"
			if f.Format == YAML && v == nil {
				why = yamlOwnLine
			}
			return nil, fmt.Errorf("line %d: not a usable reference: %s", f.line(m[0]), why)
		}
	}
	if n > maxRefs {
		return nil, fmt.Errorf("it has more than %d references", maxRefs)
	}
	// Two list items can have the same place. Their order doesn't matter, but
	// one more of them does: it can send the same key somewhere else.
	out := map[string]string{}
	for p, l := range set {
		sort.Strings(l)
		for i, t := range l {
			if i > 0 {
				out[fmt.Sprintf("%s (%d)", p, i+1)] = t
			} else {
				out[p] = t
			}
		}
	}
	return out, nil
}

// Fill returns the file with every reference replaced by its value, written
// so that a program reads exactly that value. forms has each value as written,
// by token, for masking.
func (f *File) Fill(values map[string]string) (text string, forms map[string][]string, err error) {
	put := map[int]string{}
	forms = map[string][]string{}
	for i, v := range f.Values {
		if v.Token == "" {
			continue
		}
		val, ok := values[v.Token]
		if !ok {
			return "", nil, fmt.Errorf("line %d: no value", v.Line)
		}
		s, why := f.write(v, val)
		if why != "" {
			return "", nil, fmt.Errorf("line %d: the key %s %s", v.Line, v.Token, why)
		}
		put[i] = s
		if len(s) > 1 && v.quote != 0 || f.Format == YAML {
			s = s[1 : len(s)-1]
		}
		forms[v.Token] = append(forms[v.Token], s)
	}
	text = f.swap(put)
	if f.Format == Text || f.Format == NPM {
		return text, forms, nil // write let only harmless characters through
	}
	// Read it back: the same values in the same places, with only these changed.
	now, err := Parse(f.Format, text)
	if err == nil && len(now.Values) != len(f.Values) {
		err = errors.New("different")
	}
	for i := 0; err == nil && i < len(f.Values); i++ {
		want := f.Values[i].Text
		if f.Values[i].Token != "" {
			want = values[f.Values[i].Token]
		}
		if now.Values[i].Path != f.Values[i].Path || now.Values[i].Text != want {
			err = errors.New("different")
		}
	}
	if err != nil { // never repeat err: it could be about a value
		return "", nil, errors.New("the keys can't be filled in safely")
	}
	return text, forms, nil
}

// Replace returns the file with the values at the given indexes replaced by
// references. Every other byte stays, quotes included.
func (f *File) Replace(tokens map[int]string) (string, error) {
	put := map[int]string{}
	for i, t := range tokens {
		if f.Values[i].Problem != "" {
			return "", fmt.Errorf("line %d can't be changed safely", f.Values[i].Line)
		}
		put[i] = f.quoted(i, dotenv.Scheme+t)
	}
	out := f.swap(put)
	now, err := Parse(f.Format, out)
	same := err == nil && len(now.Values) == len(f.Values)
	for i := 0; same && i < len(f.Values); i++ {
		if t, ok := tokens[i]; ok {
			same = now.Values[i].Token == t
		} else {
			same = now.Values[i].Text == f.Values[i].Text
		}
		same = same && now.Values[i].Path == f.Values[i].Path
	}
	if !same {
		return "", errors.New("the changed file would not read the same, so nothing was written; edit it by hand")
	}
	return out, nil
}

// SwapText replaces text at the end of values: index -> {old, new}. The new
// text must need no escaping. It is for a program's own ${VAR} form.
func (f *File) SwapText(news map[int][2]string) (string, error) {
	put := map[int]string{}
	for i, n := range news {
		v := f.Values[i]
		raw := f.Src[v.start:v.end]
		body := raw
		if v.quote != 0 {
			body = raw[1 : len(raw)-1]
		}
		if v.Problem != "" || body != v.Text || !strings.HasSuffix(body, n[0]) {
			return "", fmt.Errorf("line %d can't be changed safely", v.Line)
		}
		put[i] = f.quoted(i, strings.TrimSuffix(body, n[0])+n[1])
	}
	out := f.swap(put)
	now, err := Parse(f.Format, out)
	same := err == nil && len(now.Values) == len(f.Values)
	for i := 0; same && i < len(f.Values); i++ {
		want := f.Values[i].Text
		if n, ok := news[i]; ok {
			want = strings.TrimSuffix(want, n[0]) + n[1]
		}
		same = now.Values[i].Text == want && now.Values[i].Path == f.Values[i].Path
	}
	if !same {
		return "", errors.New("the changed file would not read the same, so nothing was written; edit it by hand")
	}
	return out, nil
}

func (f *File) quoted(i int, s string) string {
	if q := f.Values[i].quote; q != 0 {
		return string(q) + s + string(q)
	}
	return s
}

func (f *File) swap(put map[int]string) string {
	var idx []int
	for i := range put {
		idx = append(idx, i)
	}
	sort.Slice(idx, func(a, b int) bool { return f.Values[idx[a]].start < f.Values[idx[b]].start })
	var b strings.Builder
	pos := 0
	for _, i := range idx {
		b.WriteString(f.Src[pos:f.Values[i].start])
		b.WriteString(put[i])
		pos = f.Values[i].end
	}
	b.WriteString(f.Src[pos:])
	return b.String()
}

// textSafe has only characters that no common plain-text format treats as
// special anywhere in a value.
var textSafe = regexp.MustCompile(`^[A-Za-z0-9_./+=~:-]+$`)

// write returns val as it must stand in the file, or why it can't.
func (f *File) write(v Value, val string) (text, problem string) {
	for _, r := range val {
		if r < 0x20 && r != '\t' || r == 0x7f || r == utf8.RuneError {
			return "", "contains control characters"
		}
	}
	switch f.Format {
	case JSON, YAML, TOML, HCL:
		return `"` + escape(f.Format, val) + `"`, ""
	case XML:
		s := xmlEscape(val)
		if v.attr {
			return string(v.quote) + s + string(v.quote), ""
		}
		if strings.TrimSpace(val) != val {
			return "", "starts or ends with a space"
		}
		return s, ""
	}
	if f.Format == NPM && textSafe.MatchString(val) {
		return val, ""
	}
	sep := byte(0)
	if v.quote == 0 && v.start > 0 {
		sep = f.Src[v.start-1]
	}
	next := byte(0)
	if v.end < len(f.Src) {
		next = f.Src[v.end]
	}
	if !textSafe.MatchString(val) || strings.Contains(val, "//") || (next == ':' || sep == ':') && strings.Contains(val, ":") {
		return "", "has characters that programs read differently in a file like this, so it was not filled in. Use a YAML, JSON or TOML file if the program takes one, or a variable: ocluso run -t " + v.Token
	}
	return f.quotedRaw(v, val), ""
}

func (f *File) quotedRaw(v Value, s string) string {
	if v.quote != 0 {
		return string(v.quote) + s + string(v.quote)
	}
	return s
}

// escape writes s for a double-quoted string, in ASCII.
func escape(format, s string) string {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\t':
			b.WriteString(`\t`)
		case format == HCL && (r == '$' || r == '%') && strings.HasPrefix(s[i+1:], "{"):
			b.WriteRune(r) // "$${" is a plain "${"
			b.WriteRune(r)
		case r < 0x7f:
			b.WriteRune(r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		case format == JSON:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	return b.String()
}

func xmlEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&#39;")
		case '\t':
			b.WriteString("&#9;")
		default:
			if r < 0x7f {
				b.WriteRune(r)
			} else {
				fmt.Fprintf(&b, "&#%d;", r)
			}
		}
	}
	return b.String()
}

// join adds a name to a place. One of unreasonable length becomes a hash:
// still the same for the same place, but short.
func join(path, key string) string {
	if path != "" {
		path += "."
	}
	if len(path)+len(key) > 1000 {
		h := sha256.Sum256([]byte(path + key))
		return "long-" + hex.EncodeToString(h[:])
	}
	return path + key
}

// --- .npmrc -------------------------------------------------------------------

var npmVarRe = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\??\}$`)

// parseNPM offers "key=value" lines. Values with quotes or other special
// characters are left alone.
func (f *File) parseNPM() {
	for pos := 0; pos < len(f.Src); {
		start, end := pos, len(f.Src)
		if i := strings.IndexByte(f.Src[pos:], '\n'); i >= 0 {
			end = pos + i
		}
		pos = end + 1
		l := f.Src[start:end]
		t := strings.TrimSpace(strings.TrimPrefix(l, "\ufeff"))
		if t == "" || t[0] == '#' || t[0] == ';' {
			f.skip(start, end)
			continue
		}
		if t[0] == '[' {
			f.lost = "npm's settings file has no [sections]"
			return
		}
		eq := strings.IndexByte(l, '=')
		raw := strings.TrimSpace(l[eq+1:])
		if eq < 0 || raw == "" {
			continue
		}
		at := eq + 1 + strings.Index(l[eq+1:], raw)
		key := strings.TrimSpace(strings.TrimPrefix(l[:eq], "\ufeff"))
		v := Value{Path: key, Key: key[strings.LastIndexByte(key, ':')+1:], Text: raw, start: start + at, end: start + at + len(raw)}
		if !textSafe.MatchString(raw) && !npmVarRe.MatchString(raw) {
			v.Problem = "it has quotes or special characters"
		}
		f.Values = append(f.Values, v)
	}
}

// --- plain text ---------------------------------------------------------------

var (
	textLineRe = regexp.MustCompile(`^[ \t]*([A-Za-z0-9_][A-Za-z0-9_.\-]{0,79})(?:[ \t]*[=:][ \t]*|[ \t]+)`)
	textHeadRe = regexp.MustCompile(`^[ \t]*\[([^\]]{1,80})\][ \t]*$`)
)

// parseText offers "key = value" lines whose value is one plain word, and
// references that stand on their own anywhere else in a line.
func (f *File) parseText() {
	section := ""
	cont := false
	pos := 0
	for pos < len(f.Src) {
		start, end := pos, len(f.Src)
		if i := strings.IndexByte(f.Src[pos:], '\n'); i >= 0 {
			end = pos + i
		}
		pos = end + 1
		l := strings.TrimSuffix(f.Src[start:end], "\r")
		was := cont
		cont = strings.HasSuffix(l, `\`)
		t := strings.TrimLeft(l, " \t\ufeff")
		if !was && (t == "" || t[0] == '#' || t[0] == ';' || t[0] == '!' || strings.HasPrefix(t, "//")) {
			f.skip(start, end)
			cont = false
			continue
		}
		if m := textHeadRe.FindStringSubmatch(l); m != nil && !was {
			section = m[1]
			continue
		}
		key, after := "line", 0
		if m := textLineRe.FindStringSubmatchIndex(l); m != nil {
			key, after = l[m[2]:m[3]], m[1]
		}
		path := join(section, key)
		refs := false
		for _, m := range textRefRe.FindAllStringIndex(l, -1) {
			refs = true
			v := Value{Path: path, Key: key, Text: l[m[0]:m[1]], start: start + m[0], end: start + m[1]}
			before, next := byte(' '), byte(' ')
			if m[0] > 0 {
				before = l[m[0]-1]
			}
			if m[1] < len(l) {
				next = l[m[1]]
			}
			switch {
			case was || cont:
				v.Problem = "the line goes on with a backslash"
			case (before == '"' || before == '\'') && next == before:
				v.start, v.end, v.quote = v.start-1, v.end+1, before
			case strings.IndexByte(" \t=:", before) < 0 || strings.IndexByte(" \t:;,", next) < 0:
				v.Problem = "the whole value must be ocluso://NAME"
			}
			f.Values = append(f.Values, v)
		}
		if refs || after == 0 || was || cont || !strings.ContainsAny(l[:after], "=:") {
			continue
		}
		raw := strings.TrimRight(l[after:], " \t")
		v := Value{Path: path, Key: key, start: start + after, end: start + after + len(raw), Text: raw}
		if len(raw) > 1 && (raw[0] == '"' || raw[0] == '\'') && raw[len(raw)-1] == raw[0] {
			v.quote, v.Text = raw[0], raw[1:len(raw)-1]
		}
		if !textSafe.MatchString(v.Text) || strings.Contains(v.Text, "//") {
			v.Problem = "it has characters that programs read differently in a file like this"
		}
		if raw != "" {
			f.Values = append(f.Values, v)
		}
	}
}

var textRefRe = regexp.MustCompile(`ocluso://[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}`)

// Quoted writes s as a double-quoted string of the format.
func Quoted(format, s string) string { return `"` + escape(format, s) + `"` }

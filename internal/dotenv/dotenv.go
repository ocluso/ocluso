// Package dotenv reads .env files that refer to stored keys:
//
//	GITHUB_TOKEN=ocluso://GITHUB_TOKEN
//
// or say where a key is kept, as 1Password's op run does:
//
//	STRIPE_KEY=op://Engineering/Stripe/test key
//
// It never runs or expands anything. Programs disagree about the finer points
// of these files (escapes, "#" inside a value, quotes that span lines), so a
// value that two of them could read differently has a Problem: it is neither
// a reference nor changed by a move.
package dotenv

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/ocluso/ocluso/internal/project"
)

// Scheme starts every reference.
const Scheme = "ocluso://"

const (
	maxSize = 1 << 20
	maxRefs = 200 // more would scroll the rest of an approval off the screen

	maxAddresses = 50
)

var (
	refRe = regexp.MustCompile(`^ocluso://([A-Za-z0-9_][A-Za-z0-9_.\-]{0,127})$`)
	// Any key, so that a quoted value under "my.key" is still skipped whole.
	assignRe = regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?([^\s=:#'"` + "`" + `]+)(?:[ \t]*=|:[ \t])[ \t]*`)
	varRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// Mentions reports whether s contains a reference, usable or not.
func Mentions(s string) bool { return strings.Contains(strings.ToLower(s), Scheme) }

// IsRef reports whether the value s is, or tries to be, a reference. Such
// text is a name, never a secret.
func IsRef(s string) bool {
	s = strings.TrimLeft(s, " \t\"'")
	if project.LooksLikeAddress(s) {
		return true
	}
	return len(s) >= len(Scheme) && strings.EqualFold(s[:len(Scheme)], Scheme)
}

// Ref returns the token named by s if the whole of s is a reference.
func Ref(s string) (string, bool) {
	m := refRe.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// Entry is one assignment.
type Entry struct {
	Var     string // "" if the key is not a variable name
	Line    int    // 1-based
	Token   string // the token referred to, if it is a reference: its name, or its address
	Value   string // the plain value; "" if it is empty, a reference or has a Problem
	Problem string // why the value can't be read with certainty
	BadRef  bool   // it mentions ocluso:// but is not a usable reference
	BadAddr bool   // it starts like an address but can't be used; other tools may still understand it

	start, end int // where the value is in the file, without its quotes
}

// File is a parsed file.
type File struct {
	Path    string
	Src     string
	Link    bool // reached through a symlink
	Entries []Entry

	isNew  bool     // see New
	before *string  // what the disk has, if Src has more (see With)
	added  []string // names With added
	nl     string
}

// ErrNotFile means the path is a directory, a pipe or the like. Some password
// managers put a pipe at .env; opening it would hang or ask for a fingerprint.
var ErrNotFile = errors.New("is not a regular file")

// Load reads and parses path. It looks through a symlink, but Refs then
// refuses references: the link could borrow another folder's approval.
func Load(path string) (*File, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %w", project.Printable(path), ErrNotFile)
	}
	link := li.Mode()&os.ModeSymlink != 0
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if !link {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err = f.Stat(); err != nil || !fi.Mode().IsRegular() { // swapped since
		return nil, fmt.Errorf("%s %w", project.Printable(path), ErrNotFile)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSize {
		return nil, fmt.Errorf("%s is larger than 1 MB, so it was not read", project.Printable(path))
	}
	return &File{Path: path, Src: string(b), Link: link, Entries: Parse(string(b))}, nil
}

// Refs returns variable -> token name for the file at path.
func Refs(path string) (map[string]string, error) {
	f, err := Load(path)
	if err != nil {
		return nil, err
	}
	return f.Refs()
}

// Refs returns variable -> token name. As for the programs that read these
// files, the last assignment of a variable counts, so a plain one cancels a
// reference above it. Errors give a line number and never repeat the file's
// text: they are shown on terminals and to agents.
func (f *File) Refs() (map[string]string, error) {
	out := map[string]string{}
	for _, e := range f.Entries {
		switch {
		case e.BadRef:
			return nil, fmt.Errorf("%s:%d: not a usable reference: %s", project.Printable(f.Path), e.Line, e.Problem)
		case e.Token != "":
			out[e.Var] = e.Token
		default:
			delete(out, e.Var)
		}
	}
	if len(out) > 0 && f.Link {
		return nil, fmt.Errorf("%s is a symlink, and ocluso:// references only count in a regular file; use the real one with: ocluso run --env-file FILE", project.Printable(f.Path))
	}
	n := 0
	for _, t := range out {
		if project.IsAddress(t) {
			n++
		}
	}
	if n > maxAddresses {
		return nil, fmt.Errorf("%s has more than %d addresses", project.Printable(f.Path), maxAddresses)
	}
	if len(out) > maxRefs {
		return nil, fmt.Errorf("%s has more than %d references", project.Printable(f.Path), maxRefs)
	}
	return out, nil
}

// Sets returns the variables the file assigns, in any way.
func (f *File) Sets() map[string]bool {
	out := map[string]bool{}
	for _, e := range f.Entries {
		if e.Var != "" {
			out[e.Var] = true
		}
	}
	return out
}

const (
	inside = "inside a value that spans several lines"
	joined = `the line above it ends in a backslash`
	spans  = "spans several lines"
	dollar = "uses a $, which many programs replace"
	colon  = "is written with a colon"
)

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// refText writes a reference. An address with a space or # gets quotes, since
// other programs would cut it off there.
func refText(t string, quoted bool) string {
	switch {
	case !project.IsAddress(t):
		return Scheme + t
	case !quoted && strings.ContainsAny(t, " #"):
		return `"` + t + `"`
	}
	return t
}

// Line writes an assignment of a reference.
func Line(variable, token string) string { return variable + "=" + refText(token, false) }

// Parse finds the assignments in src.
func Parse(src string) []Entry {
	var out []Entry
	pos := 0
	if strings.HasPrefix(src, "\ufeff") {
		pos = 3
	}
	until := 0 // a quoted value that began above ends here
	cont := false
	for line := 1; pos < len(src); line++ {
		start, end := pos, len(src)
		if i := strings.IndexByte(src[pos:], '\n'); i >= 0 {
			end = pos + i
		}
		pos = end + 1
		l := strings.TrimSuffix(src[start:end], "\r")
		outer := ""
		if start <= until && until > 0 {
			outer = inside
		} else if cont {
			outer = joined
		}
		cont = false
		if outer != inside && strings.HasPrefix(strings.TrimLeft(l, " \t"), "#") {
			continue
		}
		cont = strings.HasSuffix(l, `\`)
		m := assignRe.FindStringSubmatchIndex(l)
		if m == nil {
			if Mentions(l) {
				out = append(out, Entry{Line: line, Problem: "write it as NAME=ocluso://NAME", BadRef: true})
			}
			continue
		}
		e := Entry{Var: l[m[2]:m[3]], Line: line}
		if !varRe.MatchString(e.Var) {
			e.Var = ""
		}
		raw := l[m[1]:]
		close := 0
		e.start, e.end, close, e.Problem = value(src, start+m[1], raw)
		if outer != inside {
			until = close
		}
		v := src[e.start:e.end]
		switch {
		case outer != "":
			e.Problem = outer
		case e.Problem != "":
		case strings.Contains(l[m[3]:m[1]], ":"):
			e.Problem = colon
		case !plainText(v):
			e.Problem = "contains unusual characters"
		}
		token, ref := Ref(v)
		if outer == "" && raw != "" && project.LooksLikeAddress(v) {
			// Spaces and # are part of an address, with or without quotes.
			quoted := raw[0] == '"' || raw[0] == '\''
			err := project.CheckAddress(v)
			switch {
			case err == nil && (e.Problem == "" || !quoted && e.Problem != colon) && e.Var != "" && !project.UnsafeVar(e.Var):
				e.Token, e.Problem = v, ""
			case err != nil:
				e.BadAddr, e.Problem = true, err.Error()
			default:
				e.BadAddr, e.Problem = true, firstOf(e.Problem, "can't be filled with a key")
			}
			out = append(out, e)
			continue
		}
		switch {
		case e.Problem == "" && ref && e.Var != "" && !project.UnsafeVar(e.Var):
			e.Token = token
		case e.Problem == "" && !Mentions(v):
			e.Value = v
		case Mentions(raw):
			e.BadRef = true
			switch {
			case outer == inside:
				e.Problem = "it is " + inside
			case outer == joined:
				e.Problem = joined
			case ref && e.Var == "":
				e.Problem = "the name before it is not a variable name"
			case ref && project.UnsafeVar(e.Var):
				e.Problem = "$" + e.Var + " controls how programs run, so it can't be filled with a key"
			default:
				e.Problem = "the whole value must be ocluso://NAME"
			}
		}
		out = append(out, e)
	}
	return out
}

// value locates the value that starts at src[at:]; raw is the rest of its
// line. close is where a quoted value ends, which can be lines further down.
func value(src string, at int, raw string) (start, end, close int, problem string) {
	if raw == "" || raw[0] == '#' && (src[at-1] == ' ' || src[at-1] == '\t') {
		for src[at-1] == ' ' || src[at-1] == '\t' { // a value written here goes next to the =
			at--
		}
		return at, at, 0, ""
	}
	q := raw[0]
	if q != '"' && q != '\'' && q != '`' {
		v := raw
		for i := 0; i < len(v); i++ {
			if v[i] == '#' && i > 0 && (v[i-1] == ' ' || v[i-1] == '\t') {
				v = v[:i]
				break
			}
		}
		v = strings.TrimRight(v, " \t")
		switch {
		case strings.Contains(v, "#"):
			problem = "contains a #, which programs read differently"
		case strings.Contains(v, "$"):
			problem = dollar
		case strings.ContainsAny(v, "\\`\"' \t"):
			problem = "contains quotes, spaces or a backslash"
		}
		return at, at + len(v), 0, problem
	}
	// Some programs take \" as an escaped quote and some as a backslash before
	// the closing one. Skip to whichever end is further down.
	plain, escaped := -1, -1
	for i := at + 1; i < len(src) && escaped < 0; i++ {
		switch {
		case src[i] == q:
			escaped = i
			if plain < 0 {
				plain = i
			}
		case src[i] == '\\':
			i++
			if i < len(src) && src[i] == q && plain < 0 {
				plain = i
			}
		}
	}
	lineEnd := at + len(raw)
	switch {
	case plain < 0:
		return at, lineEnd, 0, "has a quote that is never closed"
	case plain >= lineEnd:
		return at, lineEnd, max(plain, escaped), spans
	}
	v, rest := src[at+1:plain], strings.TrimSpace(src[plain+1:lineEnd])
	switch {
	case strings.Contains(v, `\`):
		problem = "uses a backslash, which programs read differently"
	case q == '`':
		problem = "uses backquotes, which only some programs understand"
	case rest != "" && rest[0] != '#':
		problem = "has text after the closing quote"
	case strings.Contains(v, "$"):
		problem = dollar
	}
	return at + 1, plain, max(plain, escaped), problem
}

func plainText(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return utf8.ValidString(s)
}

// Replace returns the file with the values of the given entries, by index,
// replaced by references: to a token by name, or an address. The old value may
// be plain, empty or a reference. Every other byte stays as it is.
func (f *File) Replace(tokens map[int]string) (string, error) {
	var idx []int
	for i, t := range tokens {
		if e := f.Entries[i]; e.BadRef || e.Problem != "" || e.Var == "" || project.UnsafeVar(e.Var) {
			return "", fmt.Errorf("line %d can't be changed safely", e.Line)
		}
		if _, ok := Ref(Scheme + t); !ok && (!project.LooksLikeAddress(t) || project.CheckAddress(t) != nil) {
			return "", errors.New("not a usable token name or address")
		}
		idx = append(idx, i)
	}
	sort.Ints(idx)
	var b strings.Builder
	pos := 0
	for _, i := range idx {
		e := f.Entries[i]
		b.WriteString(f.Src[pos:e.start] + refText(tokens[i], e.end < len(f.Src) && e.start > 0 && strings.IndexByte("\"'", f.Src[e.start-1]) >= 0 && f.Src[e.end] == f.Src[e.start-1]))
		pos = e.end
	}
	b.WriteString(f.Src[pos:])
	// Read it back: the same assignments, with only these changed.
	now := Parse(b.String())
	same := len(now) == len(f.Entries)
	for i := 0; same && i < len(now); i++ {
		want := f.Entries[i]
		if t, ok := tokens[i]; ok {
			want.Token, want.Value = t, ""
		}
		want.start, want.end = now[i].start, now[i].end
		same = now[i] == want
	}
	if !same {
		return "", errors.New("the changed file would not read the same, so nothing was written; edit it by hand")
	}
	return b.String(), nil
}

// Package project reads .ocluso.toml: the token NAMES a repository needs.
// The file never contains values and is meant to be committed.
//
//	# .ocluso.toml
//	tokens   = ["GITHUB_TOKEN", "OPENAI_API_KEY"]
//	commands = ["tofu", "terraform"]   # optional: limit shim injection to these
//
//	[env]                              # optional: extra env var aliases
//	GH_TOKEN = "GITHUB_TOKEN"
//
//	[from]                             # optional: where the team keeps a key
//	STRIPE_KEY = "op://Engineering/Stripe/test key"
//
// Only this TOML subset is supported (strings, string arrays, two tables),
// which keeps ocluso dependency-free.
package project

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// FileName is the per-repository declaration file.
const FileName = ".ocluso.toml"

// Project is a parsed declaration.
type Project struct {
	Path     string            `json:"path"`
	Tokens   []string          `json:"tokens"`
	Commands []string          `json:"commands,omitempty"`
	Env      map[string]string `json:"env,omitempty"`  // env var -> token name
	From     map[string]string `json:"from,omitempty"` // token name -> address in a secret manager
}

// AppliesTo reports whether shim injection applies to command cmd.
func (p *Project) AppliesTo(cmd string) bool {
	if len(p.Commands) == 0 {
		return true
	}
	for _, c := range p.Commands {
		if c == cmd {
			return true
		}
	}
	return false
}

// Find walks up from dir looking for FileName. Returns nil, nil if none.
// It walks the physical directory tree (symlinks in dir are resolved first),
// so the file found is the one that really contains the working directory.
func Find(dir string) (*Project, error) {
	dir, _ = filepath.Abs(dir)
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	for {
		p := filepath.Join(dir, FileName)
		if _, err := os.Lstat(p); err == nil {
			return Load(p)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil, nil
		}
		dir = parent
	}
}

// Load parses path. The file must be a regular file: a symlink could point at
// another repository's declaration and borrow the approval the user gave that
// one, so it is refused.
func Load(path string) (*Project, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file, not a symlink or special file; it is ignored", Printable(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	p := &Project{Path: path, Env: map[string]string{}, From: map[string]string{}}
	path = Printable(path) // for error messages below
	table := ""
	sc := bufio.NewScanner(f)
	ln := 0
	for sc.Scan() {
		ln++
		line := strings.TrimSpace(stripComment(sc.Text()))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				return nil, fmt.Errorf("%s:%d: bad table header", path, ln)
			}
			table = strings.TrimSpace(line[1 : len(line)-1])
			if table != "env" && table != "from" {
				return nil, fmt.Errorf("%s:%d: unknown table (only [env] and [from] are supported)", path, ln)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: expected key = value", path, ln)
		}
		k = unquoteKey(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch {
		case table != "":
			s, err := parseString(v)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %v", path, ln, err)
			}
			if table == "env" {
				p.Env[k] = s
			} else if _, twice := p.From[k]; twice {
				return nil, fmt.Errorf("%s:%d: the same name twice in [from]", path, ln)
			} else {
				p.From[k] = s
			}
		case k == "tokens" || k == "commands":
			arr, err := parseArray(v)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %v", path, ln, err)
			}
			if k == "tokens" {
				p.Tokens = arr
			} else {
				p.Commands = arr
			}
		default:
			return nil, fmt.Errorf("%s:%d: unknown key (only tokens, commands and the tables [env] and [from] are supported)", path, ln)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return p, nil
}

var (
	nameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}$`) // same shape as a token name
	cmdRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+\-]{0,62}$`)
	envRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// Validate rejects anything that is not a plain name. The file is written by
// someone else, so its strings must be safe to show and to compare. The
// errors say where the problem is but never repeat the offending text: they
// are shown on terminals and to agents.
func (p *Project) Validate() error {
	if err := p.checkFrom(); err != nil {
		return err
	}
	const shape = "use letters, digits, '_', '.', '-'"
	for i, t := range p.Tokens {
		if !nameRe.MatchString(t) {
			return fmt.Errorf("entry %d of tokens is not a plain token name (%s)", i+1, shape)
		}
	}
	for i, c := range p.Commands {
		if !cmdRe.MatchString(c) {
			return fmt.Errorf("entry %d of commands is not a program name (no paths, spaces or options)", i+1)
		}
	}
	for k, v := range p.Env {
		if !envRe.MatchString(k) {
			return errors.New("[env] has a key that is not a valid environment variable name")
		}
		if UnsafeVar(k) {
			return fmt.Errorf("[env] may not set $%s: it controls how programs run", k)
		}
		if !nameRe.MatchString(v) {
			return fmt.Errorf("[env] maps $%s to something that is not a plain token name (%s)", k, shape)
		}
	}
	return nil
}

// Quote renders an untrusted string for display: ASCII only, escaped, short.
func Quote(s string) string {
	if len(s) > 40 {
		s = strings.ToValidUTF8(s[:40], "") + "…"
	}
	return strconv.QuoteToASCII(s)
}

// Printable returns s unchanged if it is safe to print (a path, usually), and
// quoted otherwise: control, format (bidi) and other non-graphic characters
// could rewrite what the terminal shows.
func Printable(s string) string {
	for _, r := range s {
		if !unicode.IsGraphic(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return strconv.QuoteToASCII(s)
		}
	}
	return s
}

// TokenNames returns all tokens referenced (tokens, alias targets and [from]).
func (p *Project) TokenNames() []string {
	set := map[string]bool{}
	for _, t := range p.Tokens {
		set[t] = true
	}
	for _, t := range p.Env {
		set[t] = true
	}
	for t := range p.From {
		set[t] = true
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Render produces file content for the given token names.
func Render(tokens, commands []string) string {
	var b strings.Builder
	b.WriteString("# Tokens this repository needs. NAMES ONLY - values live in each\n")
	b.WriteString("# developer's OS keychain via ocluso. Safe to commit.\n")
	b.WriteString("# New here? Install ocluso (https://github.com/DeeAjayi/ocluso), then type this in this folder:\n")
	b.WriteString("#   ocluso                   # asks before anything here gets a key, and takes the missing ones\n")
	b.WriteString("#   ocluso project check     # is everything there?\n")
	b.WriteString("tokens = " + renderArray(tokens) + "\n")
	if len(commands) > 0 {
		b.WriteString("commands = " + renderArray(commands) + "\n")
	} else {
		b.WriteString("# commands = [\"tofu\", \"terraform\"]   # limit automatic injection to these commands\n")
	}
	b.WriteString("\n# [env]\n# GH_TOKEN = \"GITHUB_TOKEN\"   # expose a token under another variable name\n")
	return b.String()
}

func renderArray(a []string) string {
	q := make([]string, len(a))
	for i, s := range a {
		q[i] = strconv.Quote(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func stripComment(s string) string {
	inStr := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if inStr {
				i++
			}
		case '"':
			inStr = !inStr
		case '#':
			if !inStr {
				return s[:i]
			}
		}
	}
	return s
}

func unquoteKey(k string) string {
	if s, err := parseString(k); err == nil {
		return s
	}
	return k
}

func parseString(v string) (string, error) {
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1], nil
	}
	if len(v) >= 2 && v[0] == '"' {
		return strconv.Unquote(v)
	}
	return "", errors.New("expected a quoted string")
}

func parseArray(v string) ([]string, error) {
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return nil, errors.New("expected an array like [\"A\", \"B\"] on one line")
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	var out []string
	for inner != "" {
		var item string
		if inner[0] == '\'' {
			end := strings.IndexByte(inner[1:], '\'')
			if end < 0 {
				return nil, errors.New("unterminated string")
			}
			item, inner = inner[1:end+1], inner[end+2:]
		} else if inner[0] == '"' {
			end := 1
			for end < len(inner) && inner[end] != '"' {
				if inner[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(inner) {
				return nil, errors.New("unterminated string")
			}
			s, err := strconv.Unquote(inner[:end+1])
			if err != nil {
				return nil, err
			}
			item, inner = s, inner[end+1:]
		} else {
			return nil, errors.New("array items must be quoted strings")
		}
		out = append(out, item)
		inner = strings.TrimSpace(inner)
		inner = strings.TrimSpace(strings.TrimPrefix(inner, ","))
	}
	return out, nil
}

// Package fileview shows settings files, and what a change did to them, with
// every key blanked out. It rather hides too much: a setting that is hidden
// for no reason costs a look in the editor, a key that is shown costs the key.
package fileview

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
)

// Dots stand for a hidden value. Their number says nothing about its length.
const Dots = "••••••••"

// Kind says how a file is written, which decides what is hidden.
type Kind string

const (
	Env    Kind = "env"    // every value is hidden unless it is clearly harmless
	Shell  Kind = "shell"  // a shell's startup file
	Config Kind = "config" // JSON, TOML or YAML
)

// KindOf returns the kind of a file from its name; "" for a file that this
// package doesn't know how to blank, which must then not be shown.
func KindOf(path string) Kind {
	b := strings.ToLower(filepath.Base(path))
	switch {
	case b == ".env", strings.HasPrefix(b, ".env."), strings.HasSuffix(b, ".env"), b == ".envrc", b == ".dev.vars":
		return Env
	case b == ".npmrc":
		return Config
	}
	if strings.HasPrefix(b, ".") {
		switch strings.TrimPrefix(b, ".") {
		case "zshrc", "zshenv", "zprofile", "zlogin", "bashrc", "bash_profile", "bash_login", "profile", "bash_aliases", "aliases", "exports", "zsh_aliases":
			return Shell
		}
	}
	switch filepath.Ext(b) {
	case ".sh", ".zsh", ".bash", ".fish":
		return Shell
	case ".json", ".jsonc", ".toml", ".yaml", ".yml":
		return Config
	}
	return ""
}

type span struct{ start, end int }

// reference is a placeholder for a key, not a key. ${A:-default} isn't one: the
// default would be shown.
const reference = `\$\{(?:env:)?[A-Za-z_][\w.]*\}|\$\{input:[\w.\-]+\}|\{env:[A-Za-z_]\w*\}|\{\{ocluso:[A-Za-z0-9_.\-]+\}\}`

var (
	// NAME= , "name": , name = , up to where the value starts
	headRe     = regexp.MustCompile(`(["']?)([A-Za-z_][\w.\-/:@]*)["']?[ \t]*[=:][ \t]*`)
	fishSetRe  = regexp.MustCompile(`(?m)\b()set[ \t]+(?:-\S+[ \t]+)*([A-Za-z_]\w*)[ \t]+`)
	quotedRe   = regexp.MustCompile(`"(?:[^"\\]|\\(?s:.))*"|'(?:[^'\\]|\\(?s:.))*'`)
	flagRe     = regexp.MustCompile(`(?:^|[^\w.~+/-])--?([A-Za-z][\w\-]*)(?:=|["']\s*,\s*["']|["']\s*\n\s*-\s*["']?|\s+)["']?([^\s"',\]]+)`) // starts a word: "-…Pw…" in a key is no --password
	userPassRe = regexp.MustCompile(`(?:^|[\s"'])(?:-u|--user)(?:=|["']\s*,\s*["']|\s+["']?)[^\s"':]*:([^\s"',\]]+)`)
	schemeRe   = regexp.MustCompile(`(?i)\b(?:bearer|basic|token|digest)\s+([A-Za-z0-9._~+/=\-]{6,})`)
	urlPassRe  = regexp.MustCompile(`://[^/\s"'@:]*:([^/\s"'@]+(?:@[^/\s"'@]+)*)@`)
	urlUserRe  = regexp.MustCompile(`://([^/\s"'@:]{10,})@`)
	queryRe    = regexp.MustCompile(`[?&;]([\w.\-]+)=([^&\s"'#;]+)`)
	hookRe     = regexp.MustCompile(`(?i)(?:hooks\.slack\.com/(?:services|workflows|triggers)|discord(?:app)?\.com/api/webhooks|webhook\.office\.com|api\.telegram\.org)/([^\s"']+)`)
	pemRe      = regexp.MustCompile(`-----BEGIN [^-\n]+-----((?s:.*?))(?:-----END|\z)`)
	wordRe     = regexp.MustCompile(`[A-Za-z0-9+_\-.~]{16,}={0,2}`)

	regionRe     = regexp.MustCompile(`(?i)["']?\b(?:env|envs|environment|env_vars|headers|http_headers|requestinit)["']?\s*[:=]\s*[{\[]`)
	tomlRegionRe = regexp.MustCompile(`(?im)^[ \t]*\[[^\]\n]*\b(?:env|headers|http_headers)\][^\n]*$`)
	tomlHeadRe   = regexp.MustCompile(`(?m)^[ \t]*\[`)
	yamlRegionRe = regexp.MustCompile(`(?m)^([ \t]*)(?:-[ \t]+)?["']?([\w.\-]+)["']?[ \t]*:[ \t]*[|>]?[+\-]?[ \t]*(?:#[^\n]*)?$`)
	yamlEnvRe    = regexp.MustCompile(`(?i)^(?:env|envs|environment|headers)$`)
	yamlItemRe   = regexp.MustCompile(`(?m)^[ \t]*(?:-[ \t]+)?([^\s"'\-#{\[][^\n]*?)[ \t,]*$`)
	varNameRe    = regexp.MustCompile(`^[A-Z]{2,20}(?:_(?:[A-Z]{1,20}|\d{1,3}|[A-Z]\d))+$`)

	harmlessRe = regexp.MustCompile(`^(?:[A-Za-z]?[a-z]{1,11}(?:[ ._\-/][a-z]{1,12}){0,5}|[A-Z]{1,12}|[Tt]rue|[Ff]alse|[Yy]es|[Nn]o|[Nn]ull|[Nn]one|-?\d{1,6}(?:\.\d{1,4})?|v?\d{1,4}(?:\.\d{1,5}){1,3}|[a-z][a-z0-9.\-]{0,40}:\d{2,5})$`)
	boolRe     = regexp.MustCompile(`(?i)^(?:true|false|yes|no|on|off|null|none|0|1)$`)
	refRe      = regexp.MustCompile(`^(?:\$[A-Za-z_]\w*|` + reference + `)$`)
	placeRe    = regexp.MustCompile(reference + `|ocluso://[\w.\-]+`)
	envNameRe  = regexp.MustCompile(`^\s*(?:#|$|(?:export\s+|set\s+-\S+\s+)?[A-Za-z_][\w.\-]*\s*[=:]|#|\[|source\s|\.\s|dotenv)`)
)

// Blank returns src with every key in it replaced by dots. The lines stay the
// same in number, also where a value had several. known are values that are
// keys for certain, whatever they look like.
func Blank(kind Kind, src string, known []string) string {
	src = strings.ToValidUTF8(src, "�")
	var hide []span
	add := func(s, e int) {
		if s < e {
			hide = append(hide, span{s, e})
		}
	}
	for _, v := range known {
		for _, form := range forms(v) {
			for at := 0; ; {
				i := strings.Index(src[at:], form)
				if i < 0 {
					break
				}
				add(at+i, at+i+len(form))
				at += i + len(form)
			}
		}
	}
	for _, f := range commitcheck.NewFinder(nil).Spans([]byte(src)) {
		add(f.Start, f.End)
	}
	group := func(re *regexp.Regexp, n int, keep func(v string) bool) {
		for _, m := range re.FindAllStringSubmatchIndex(src, -1) {
			if s, e := m[2*n], m[2*n+1]; s >= 0 && !keep(src[s:e]) {
				add(s, e)
			}
		}
	}
	never := func(string) bool { return false }
	group(pemRe, 1, never)
	group(schemeRe, 1, func(v string) bool { return isRef(v) || harmlessRe.MatchString(v) })
	group(urlPassRe, 1, isRef)
	group(urlUserRe, 1, isRef)
	group(hookRe, 1, never)
	group(userPassRe, 1, isRef)
	for _, re := range []*regexp.Regexp{flagRe, queryRe} {
		for _, m := range re.FindAllStringSubmatchIndex(src, -1) {
			if hidden(src[m[2]:m[3]], src[m[4]:m[5]], false) {
				add(m[4], m[5])
			}
		}
	}
	for _, m := range wordRe.FindAllStringIndex(src, -1) {
		if opaque(src[m[0]:m[1]]) {
			add(m[0], m[1])
		}
	}

	strict := regions(kind, src)
	inside := func(at int) bool {
		i := sort.Search(len(strict), func(i int) bool { return strict[i].end > at })
		return i < len(strict) && strict[i].start <= at
	}
	v := &values{src: src, kind: kind, left: 4<<20 + 50*len(src)}
	pairs := func(re *regexp.Regexp) {
		done := 0
		for _, m := range re.FindAllStringSubmatchIndex(src, -1) {
			if m[4] < done {
				continue
			}
			s, e := v.at(m[1])
			if v.left -= e - s; v.left < 0 {
				return
			}
			s2, e2 := unquote(src, s, e)
			if hidden(src[m[4]:m[5]], src[s2:e2], inside(s)) {
				if bad, ok := pieces(src[s2:e2]); ok && !secretName(src[m[4]:m[5]]) {
					for _, b := range bad {
						add(s2+b.start, s2+b.end)
					}
					continue // and judge the settings inside it by their names
				}
				add(s2, e2)
				done = e
			} // else look inside too: an alias or a command can set something
		}
	}
	switch kind {
	case Env:
		pairs(headRe)
		at := 0
		for _, l := range strings.SplitAfter(src, "\n") { // the rest of a value that has several lines
			if !envNameRe.MatchString(l) {
				add(at, at+len(strings.TrimRight(l, "\r\n")))
			}
			at += len(l)
		}
	case Shell:
		pairs(headRe)
		pairs(fishSetRe)
	default:
		pairs(headRe)
		// A value in YAML, TOML or an .npmrc can go on to the end of its line.
		at := 0
		for _, l := range strings.SplitAfter(src, "\n") {
			if m := headRe.FindStringSubmatchIndex(l); m != nil && m[1] < len(l) && !strings.ContainsAny(l[m[1]:m[1]+1], "\"'{[") {
				v := strings.TrimRight(l[m[1]:], " \t\r\n,")
				if i := strings.Index(v, " #"); i >= 0 {
					v = v[:i]
				}
				if hidden(l[m[4]:m[5]], v, inside(at+m[1])) {
					add(at+m[1], at+m[1]+len(v))
				}
			}
			at += len(l)
		}
		lists(src, strict, add)
	}
	if v.left < 0 { // written to be slow, or like nothing we know: show none of it
		hide = []span{{0, len(src)}}
	}
	refs := placeRe.FindAllStringIndex(src, -1)
	kept := hide[:0]
	for _, h := range hide { // the name in a placeholder may well look like a key
		i := sort.Search(len(refs), func(i int) bool { return refs[i][1] >= h.end })
		if i == len(refs) || refs[i][0] > h.start {
			kept = append(kept, h)
		}
	}
	return replace(src, kept)
}

// values finds where a value that starts somewhere ends. It remembers which
// quotes nothing ends any more, so that a file takes one pass, not many.
type values struct {
	src  string
	kind Kind
	open map[string]int // the quote -> from here on none is closed
	left int            // how much may still be read; a file is read several times over at most
}

func (v *values) at(s int) (int, int) {
	if s >= len(v.src) {
		return s, s
	}
	e := s
	for _, q := range []string{`"""`, `'''`, `"`, `'`} {
		if strings.HasPrefix(v.src[s:], q) {
			e = v.close(s, q)
			break
		}
	}
	line := func(at int) int {
		if n := strings.IndexAny(v.src[at:], "\r\n"); n >= 0 {
			return at + n
		}
		return len(v.src)
	}
	if e < 0 { // nothing ends it: all of its line
		return s, line(s)
	}
	switch v.kind {
	case Env:
		l := line(e)
		if rest := strings.TrimSpace(v.src[e:l]); e > s && (rest == "" || strings.HasPrefix(rest, "#")) {
			return s, e
		}
		return s, s + len(strings.TrimRight(v.src[s:l], " \t"))
	case Shell: // one word, which can have several quoted parts
		for e < len(v.src) && !strings.ContainsRune(" \t\r\n;", rune(v.src[e])) {
			if c := v.src[e]; c == '"' || c == '\'' {
				if n := v.close(e, string(c)); n > 0 {
					e = n
					continue
				}
				return s, line(s)
			}
			e++
		}
		return s, e
	}
	if e > s || v.src[s] == '[' || v.src[s] == '{' { // a list is judged piece by piece, see regions
		return s, e
	}
	for e < len(v.src) && !strings.ContainsRune(" \t\r\n,}]\"'", rune(v.src[e])) {
		e++
	}
	return s, e
}

// close returns where the text in quotes that starts at s ends; -1 if it doesn't.
func (v *values) close(s int, q string) int {
	if from, ok := v.open[q]; ok && s >= from {
		return -1
	}
	for i := s + len(q); i < len(v.src) && v.left >= 0; i++ {
		v.left--
		if v.src[i] == '\\' {
			i++
		} else if strings.HasPrefix(v.src[i:], q) {
			return i + len(q)
		}
	}
	if v.open == nil {
		v.open = map[string]int{}
	}
	v.open[q] = s
	return -1
}

// forms are the ways a value can be written down in a file.
func forms(v string) []string {
	if len(v) < 4 {
		return nil
	}
	out := []string{v}
	if b, err := json.Marshal(v); err == nil {
		if s := string(b[1 : len(b)-1]); s != v {
			out = append(out, s)
		}
	}
	for _, l := range strings.Split(v, "\n") { // a value over several lines, perhaps indented
		if l = strings.TrimSpace(l); l != v && len(l) >= 8 {
			out = append(out, l)
		}
	}
	return out
}

// lists hides what stands in a list inside a region without a name of its own,
// as in headers: ["X-Key: abc"], and lets the pairs in it to the others.
func lists(src string, strict []span, add func(s, e int)) {
	for _, r := range strict {
		for _, m := range quotedRe.FindAllStringIndex(src[r.start:r.end], -1) {
			s, e := unquote(src, r.start+m[0], r.start+m[1])
			after := strings.TrimLeft(src[min(r.start+m[1], len(src)):], " \t")
			if strings.HasPrefix(after, ":") || strings.HasPrefix(after, "=") {
				continue // a name
			}
			if bad, ok := pieces(src[s:e]); ok {
				for _, b := range bad {
					add(s+b.start, s+b.end)
				}
				continue
			}
			if n, v, ok := strings.Cut(src[s:e], ":"); ok && !strings.HasPrefix(v, "//") { // "Name: value"
				if hidden(strings.TrimSpace(n), strings.TrimSpace(v), true) {
					add(e-len(v), e)
				}
			} else if !harmless(src[s:e]) {
				add(s, e)
			}
		}
		for _, m := range yamlItemRe.FindAllStringSubmatchIndex(src[r.start:r.end], -1) { // - value, or a block of text
			s, e := r.start+m[2], r.start+m[3]
			if l := src[s:e]; !headRe.MatchString(l) && !strings.ContainsAny(l, "\"'") && !harmless(strings.TrimRight(l, "]}, ")) {
				add(s, e)
			}
		}
	}
}

// regions are the parts of a file where any value may be a key, whatever its
// name: the environment and the headers given to an MCP server.
func regions(kind Kind, src string) (out []span) {
	if kind == Env {
		return []span{{0, len(src)}}
	}
	if kind != Config {
		return nil
	}
	last := 0
	for _, m := range regionRe.FindAllStringIndex(src, -1) {
		if m[1] > last { // not one inside the one before
			last = closing(src, m[1])
			out = append(out, span{m[1], last})
		}
	}
	last = 0
	for _, m := range headRe.FindAllStringSubmatchIndex(src, -1) { // api_keys = ["…", "…"]
		if at := m[1]; at > last && at < len(src) && (src[at] == '[' || src[at] == '{') && secretName(src[m[4]:m[5]]) {
			last = closing(src, at+1)
			out = append(out, span{at + 1, last})
		}
	}
	for _, m := range tomlRegionRe.FindAllStringIndex(src, -1) {
		end := len(src)
		if n := tomlHeadRe.FindStringIndex(src[m[1]:]); n != nil {
			end = m[1] + n[0]
		}
		out = append(out, span{m[1], end})
	}
	last = 0
	for _, m := range yamlRegionRe.FindAllStringSubmatchIndex(src, -1) {
		if name := src[m[4]:m[5]]; m[1] < last || !yamlEnvRe.MatchString(name) && !secretName(name) {
			continue
		}
		indent := m[3] - m[2]
		last = m[1]
		for last < len(src) {
			end := len(src)
			if n := strings.IndexByte(src[last:], '\n'); n >= 0 {
				end = last + n + 1
			}
			l := src[last:end]
			t := strings.TrimLeft(l, " \t")
			if last > m[1] && strings.TrimSpace(t) != "" && len(l)-len(t) <= indent && !strings.HasPrefix(t, "-") {
				break
			}
			last = end
		}
		out = append(out, span{m[1], last})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	merged := out[:0]
	for _, r := range out {
		if n := len(merged); n > 0 && r.start <= merged[n-1].end {
			merged[n-1].end = max(merged[n-1].end, r.end)
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

// closing returns where the bracket opened just before at ends.
func closing(src string, at int) int {
	depth := 1
	for i := at; i < len(src); i++ {
		switch c := src[i]; c {
		case '"', '\'':
			for i++; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		case '{', '[':
			depth++
		case '}', ']':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return len(src)
}

func unquote(src string, s, e int) (int, int) {
	for _, q := range []string{`"""`, `'''`, `"`, `'`} {
		if e-s >= 2*len(q) && strings.HasPrefix(src[s:e], q) && strings.HasSuffix(src[s:e], q) {
			return s + len(q), e - len(q)
		}
	}
	return s, e
}

func isRef(v string) bool { return refRe.MatchString(v) || dotenv.IsRef(v) }

// hidden decides about one value. strict is for places where any value may be
// a key, so only what is clearly something else is shown.
func hidden(name, v string, strict bool) bool {
	v = strings.TrimSpace(v)
	if v == "" || isRef(v) {
		return false
	}
	if placeRe.MatchString(v) && harmless(v) {
		return false
	}
	if secretName(name) {
		return !boolRe.MatchString(v)
	}
	return strict && !harmless(v)
}

// maxWords is how many plain words in a list are shown: twelve can be a wallet's
// recovery phrase.
const maxWords = 9

var (
	plainWordRe = regexp.MustCompile(`^[A-Za-z]?[a-z]{1,11}$`)
	jsonNameRe  = regexp.MustCompile(`^[a-z]{1,11}(?:[A-Z][a-z]{1,11}|[_.\-][a-z]{1,11}){0,5}$`) // trustedServices, trusted_services
)

// pieces judges JSON inside a value part by part, and returns the parts to
// hide. ok is false for what isn't JSON, or can't be judged that way: then all
// of it is to be hidden. The names in it are for the caller to judge.
func pieces(v string) (bad []span, ok bool) {
	t := strings.TrimSpace(v)
	if len(t) < 2 || t[0] != '[' && t[0] != '{' || strings.Contains(v, "\\") || !json.Valid([]byte(t)) {
		return nil, false
	}
	words := 0
	for at := 0; at < len(v); {
		if strings.IndexByte("[]{},:\" \t\r\n", v[at]) >= 0 {
			if v[at] != '"' {
				at++
				continue
			}
			end := at + 1 + strings.IndexByte(v[at+1:], '"') // nothing is escaped in it
			s := v[at+1 : end]
			if after := strings.TrimLeft(v[end+1:], " \t\r\n"); strings.HasPrefix(after, ":") {
				if !harmless(s) && (opaque(s) || !jsonNameRe.MatchString(s)) {
					bad = append(bad, span{at + 1, end}) // a key used as a name
				}
			} else {
				if plainWordRe.MatchString(s) {
					words++
				}
				if secretName(s) { // ["password", "…"]
					return nil, false
				}
				if !harmless(s) {
					bad = append(bad, span{at + 1, end})
				}
			}
			at = end + 1
			continue
		}
		end := at
		for end < len(v) && strings.IndexByte("[]{},:\" \t\r\n", v[end]) < 0 {
			end++
		}
		if !harmless(v[at:end]) {
			bad = append(bad, span{at, end})
		}
		at = end
	}
	return bad, words <= maxWords
}

// harmless reports a value that is plainly not a key.
func harmless(v string) bool {
	if v == "" || isRef(v) || harmlessRe.MatchString(v) || varNameRe.MatchString(v) {
		return true
	}
	if strings.ContainsAny(v, "\n\r") || len(v) > 300 {
		return false
	}
	if rest := strings.TrimSpace(placeRe.ReplaceAllString(v, "")); rest != v { // "Bearer {{ocluso:NAME}}"
		return harmless(rest)
	}
	for _, w := range wordRe.FindAllString(v, -1) {
		if opaque(w) {
			return false
		}
	}
	if list := strings.Split(v, ","); len(list) > 1 { // chrome,firefox
		for _, x := range list {
			if x = strings.TrimSpace(x); strings.Contains(x, " ") || secretName(x) || x != "" && !harmless(x) {
				return false
			}
		}
		return len(list) <= maxWords
	}
	switch {
	case strings.HasPrefix(v, "/"), strings.HasPrefix(v, "~/"), strings.HasPrefix(v, "./"), strings.HasPrefix(v, "../"):
		return true
	case strings.HasPrefix(v, "http://"), strings.HasPrefix(v, "https://"):
		return !strings.ContainsAny(v, "@?#") && !hookRe.MatchString(v)
	}
	return false
}

var (
	secretWord = regexp.MustCompile(`(?:token|secret|password|passwd|passphrase|apikey|accesskey|secretkey|privatekey|authkey|credentials?|webhook)s?$`)
	exactWord  = map[string]bool{"key": true, "keys": true, "pass": true, "pwd": true, "pw": true, "pat": true, "auth": true, "bearer": true, "cookie": true, "cookies": true, "dsn": true, "authorization": true, "signature": true, "passcode": true, "pin": true, "otp": true, "seed": true, "mnemonic": true, "private": true, "jwt": true, "sas": true}
	plainLast  = map[string]bool{"limit": true, "path": true, "file": true, "dir": true, "name": true, "type": true, "mode": true, "count": true, "store": true, "helper": true, "enabled": true, "usage": true, "format": true, "version": true, "env": true, "var": true, "timeout": true}
)

// secretName reports whether a setting of that name holds a key.
func secretName(name string) bool {
	ws := words(name)
	if len(ws) == 0 || plainLast[ws[len(ws)-1]] {
		return false
	}
	if ws[0] == "max" || ws[0] == "public" || ws[0] == "num" || ws[0] == "total" {
		return false
	}
	for _, w := range ws {
		if exactWord[w] || secretWord.MatchString(w) {
			return true
		}
	}
	return false
}

// words splits apiKey, API_KEY and x-api-key alike.
func words(s string) []string {
	var b strings.Builder
	rs := []rune(s)
	for i, r := range rs {
		if i > 0 && unicode.IsUpper(r) && (unicode.IsLower(rs[i-1]) || i+1 < len(rs) && unicode.IsLower(rs[i+1]) && unicode.IsUpper(rs[i-1])) {
			b.WriteByte(' ')
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			r = ' '
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.Fields(b.String())
}

// opaque reports a word that nobody typed: letters and digits mixed at length.
func opaque(w string) bool {
	longest := ""
	for _, p := range strings.FieldsFunc(w, func(r rune) bool { return strings.ContainsRune("-_.=~+", r) }) {
		if len(p) > len(longest) {
			longest = p
		}
	}
	mix := func(s string) (digits, lower, upper int) {
		for _, r := range s {
			switch {
			case r >= '0' && r <= '9':
				digits++
			case r >= 'a' && r <= 'z':
				lower++
			case r >= 'A' && r <= 'Z':
				upper++
			}
		}
		return
	}
	d, l, u := mix(longest)
	if len(longest) >= 16 && d >= 2 && l+u >= 4 {
		return true
	}
	d, l, u = mix(w)
	return len(w) >= 24 && d >= 2 && l >= 4 && u >= 4 || len(longest) >= 24 && l >= 6 && u >= 6
}

// replace puts dots where hide says, one set for each stretch, and keeps the
// line breaks inside it.
func replace(src string, hide []span) string {
	sort.Slice(hide, func(i, j int) bool { return hide[i].start < hide[j].start })
	var b strings.Builder
	at := 0
	for i := 0; i < len(hide); {
		s, e := hide[i].start, hide[i].end
		for i++; i < len(hide) && hide[i].start <= e; i++ {
			e = max(e, hide[i].end)
		}
		for s > at && !utf8.RuneStart(src[s]) {
			s--
		}
		for e < len(src) && !utf8.RuneStart(src[e]) {
			e++
		}
		b.WriteString(src[at:s])
		for n, part := range strings.Split(src[s:e], "\n") {
			if n > 0 {
				b.WriteByte('\n')
			}
			if strings.TrimSpace(part) != "" {
				b.WriteString(Dots)
			}
		}
		at = e
	}
	return b.String() + src[at:]
}

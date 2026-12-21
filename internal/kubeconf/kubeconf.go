// Package kubeconf changes the login of one user in a kubeconfig and leaves
// every other byte as it is.
//
// It is not a YAML parser. It handles the layout kubectl and the usual tools
// write, and gives up on anything else. The caller has kubectl read the file
// before and after, so a wrong guess is noticed and never saved.
package kubeconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrLayout means the file is written in a way this package does not edit.
var ErrLayout = errors.New("this entry is not laid out the way kubectl writes it")

// Exec is the part of a user that runs ocluso.
type Exec struct {
	Command string
	Args    []string
	Env     [][2]string
	Replace bool // the user has an exec entry already, which goes
}

type line struct {
	text string // without the line ending
	end  string
}

func split(s string) []line {
	var out []line
	for len(s) > 0 {
		t, rest, nl := strings.Cut(s, "\n")
		l := line{text: t}
		if nl {
			l.end = "\n"
		}
		if strings.HasSuffix(l.text, "\r") {
			l.text, l.end = strings.TrimSuffix(l.text, "\r"), "\r"+l.end
		}
		out = append(out, l)
		s = rest
	}
	return out
}

func join(ls []line) string {
	var b strings.Builder
	for _, l := range ls {
		b.WriteString(l.text + l.end)
	}
	return b.String()
}

func indent(s string) int { return len(s) - len(strings.TrimLeft(s, " ")) }

func blank(s string) bool {
	s = strings.TrimSpace(s)
	return s == "" || s[0] == '#'
}

// scalar reads a value that stands on one line.
func scalar(s string) (string, bool) {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "", false
	case s[0] == '"':
		var v string
		err := json.Unmarshal([]byte(s), &v)
		return v, err == nil && v != ""
	case s[0] == '\'':
		if len(s) < 2 || s[len(s)-1] != '\'' || strings.Contains(strings.ReplaceAll(s[1:len(s)-1], "''", ""), "'") {
			return "", false
		}
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), true
	case strings.ContainsRune("&*!|>{}[]%@`,?#-", rune(s[0])), strings.Contains(s, " #"), strings.Contains(s, ": "), strings.HasSuffix(s, ":"):
		return "", false
	}
	return s, true
}

// field is one key in a user's map: lines [from, to).
type field struct {
	key, value string // value is "" for a nested one
	from, to   int
}

// user is where one user's fields are.
type user struct {
	indent int
	fields []field
}

// list finds the entries of a list at the top of the file, such as users:
// where each one starts, where the last one ends, and how deep the "- " is.
func list(ls []line, key string) (starts []int, end, depth int, err error) {
	start := -1
	for i, l := range ls {
		if strings.Contains(l.text, "\t") && !blank(l.text) {
			return nil, 0, 0, ErrLayout
		}
		if strings.TrimRight(l.text, " ") == key+":" {
			if start >= 0 {
				return nil, 0, 0, ErrLayout
			}
			start = i + 1
		}
		if strings.HasPrefix(l.text, "---") && i > 0 {
			return nil, 0, 0, ErrLayout
		}
	}
	if start < 0 {
		return nil, 0, 0, ErrLayout
	}
	end = len(ls)
	for i := start; i < len(ls); i++ {
		if !blank(ls[i].text) && indent(ls[i].text) == 0 && ls[i].text[0] != '-' {
			end = i
			break
		}
	}
	// Each "- " at the first one's depth starts an entry.
	depth = -1
	for i := start; i < end; i++ {
		t := ls[i].text
		if blank(t) {
			continue
		}
		if depth < 0 {
			depth = indent(t)
		}
		if indent(t) == depth {
			if !strings.HasPrefix(t[depth:], "- ") {
				return nil, 0, 0, ErrLayout
			}
			starts = append(starts, i)
		}
	}
	return starts, end, depth, nil
}

// find returns the fields of the named user.
func find(ls []line, name string) (*user, error) {
	starts, end, depth, err := list(ls, "users")
	if err != nil {
		return nil, err
	}
	var found *user
	for k, from := range starts {
		to := end
		if k+1 < len(starts) {
			to = starts[k+1]
		}
		u, n, err := readUser(ls, from, to, depth)
		if n != name {
			continue
		}
		if err != nil || found != nil {
			return nil, ErrLayout
		}
		found = u
	}
	if found == nil {
		return nil, ErrLayout
	}
	return found, nil
}

// Remove takes the named entries out of a list at the top of the file:
// clusters, contexts or users. Every other line stays as it is.
func Remove(text, key string, names []string) (string, error) {
	ls := split(text)
	starts, end, depth, err := list(ls, key)
	if err != nil {
		return "", err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	gone := map[int]bool{}
	found := map[string]bool{}
	for k, from := range starts {
		to := end
		if k+1 < len(starts) {
			to = starts[k+1]
		}
		n, ok := entryName(ls, from, to, depth)
		if !ok || !want[n] {
			continue
		}
		if found[n] {
			return "", ErrLayout
		}
		found[n] = true
		for i := from; i < to; i++ {
			gone[i] = true
		}
	}
	if len(found) != len(want) {
		return "", ErrLayout
	}
	var out []line
	for i, l := range ls {
		if !gone[i] {
			out = append(out, l)
		}
	}
	return join(out), nil
}

// entryName reads the name of the entry in lines [from, to). Only the keys
// right below the "- " count; a deeper name belongs to something else.
func entryName(ls []line, from, to, depth int) (string, bool) {
	name, n := "", 0
	for i := from; i < to; i++ {
		t := ls[i].text
		if i == from {
			t = t[:depth] + " " + t[depth+1:]
		}
		if blank(t) || indent(t) != depth+2 {
			continue
		}
		if k, v, ok := strings.Cut(t[depth+2:], ":"); ok && k == "name" && (v == "" || v[0] == ' ') {
			name, ok = scalar(v)
			if !ok {
				return "", false
			}
			n++
		}
	}
	return name, n == 1
}

func readUser(ls []line, from, to, depth int) (*user, string, error) {
	text := func(i int) string {
		if i == from { // "- name: x" counts as "  name: x"
			return ls[i].text[:depth] + " " + ls[i].text[depth+1:]
		}
		return ls[i].text
	}
	top, err := fields(text, from, to, indent(text(from)))
	name := ""
	var body *field
	for i := range top {
		switch top[i].key {
		case "name":
			name = top[i].value
		case "user":
			body = &top[i]
		default:
			err = ErrLayout
		}
	}
	if err != nil || body == nil || body.value != "" {
		return nil, name, ErrLayout
	}
	for i := body.from + 1; i < body.to; i++ {
		if !blank(text(i)) {
			d := indent(text(i))
			fs, err := fields(text, i, body.to, d)
			return &user{d, fs}, name, err
		}
	}
	return nil, name, ErrLayout
}

// fields reads the keys at exactly depth. Deeper lines belong to the key
// before them.
func fields(text func(int) string, from, to, depth int) ([]field, error) {
	var out []field
	seen := map[string]bool{}
	for i := from; i < to; i++ {
		t := text(i)
		switch {
		case blank(t):
			continue
		case indent(t) < depth:
			return out, ErrLayout
		case indent(t) > depth || strings.HasPrefix(t[depth:], "- "):
			if len(out) == 0 || out[len(out)-1].value != "" {
				return out, ErrLayout
			}
			out[len(out)-1].to = i + 1
			continue
		}
		k, v, ok := strings.Cut(t[depth:], ":")
		if !ok || v != "" && v[0] != ' ' || k == "" || strings.ContainsAny(k, " \"'&*{[") || seen[k] {
			return out, ErrLayout
		}
		seen[k] = true
		f := field{key: k, from: i, to: i + 1}
		if strings.TrimSpace(v) != "" {
			if f.value, ok = scalar(v); !ok {
				return out, ErrLayout
			}
		}
		out = append(out, f)
	}
	return out, nil
}

// replace swaps the given fields of u for new lines, where the first one was.
func replace(ls []line, u *user, drop map[string]bool, with []string) (string, error) {
	end := "\n"
	at := -1
	gone := map[int]bool{}
	for _, f := range u.fields {
		if !drop[f.key] {
			continue
		}
		if at < 0 {
			at = f.from
			if strings.HasPrefix(ls[at].end, "\r") {
				end = "\r\n"
			}
		}
		for i := f.from; i < f.to; i++ {
			gone[i] = true
		}
	}
	if at < 0 {
		return "", ErrLayout
	}
	var out []line
	for i, l := range ls {
		if i == at {
			for _, w := range with {
				out = append(out, line{strings.Repeat(" ", u.indent) + w, end})
			}
		}
		if gone[i] {
			if l.end == "" && len(out) > 0 { // the file's last line had no line ending
				out[len(out)-1].end = ""
			}
			continue
		}
		out = append(out, l)
	}
	return join(out), nil
}

func quoted(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// Secrets are the fields that hold a login.
var Secrets = map[string]bool{"token": true, "client-certificate-data": true, "client-key-data": true}

// SetExec replaces the login of a user by a command. want holds the values
// expected in the file; the user may have no other fields.
func SetExec(text, name string, want map[string]string, e Exec) (string, error) {
	ls := split(text)
	u, err := find(ls, name)
	if err != nil {
		return "", err
	}
	n := 0
	drop := map[string]bool{"exec": e.Replace}
	for _, f := range u.fields {
		if f.key == "exec" && e.Replace {
			continue
		}
		if !Secrets[f.key] || f.value != want[f.key] {
			return "", ErrLayout
		}
		drop[f.key] = true
		n++
	}
	if n != len(want) {
		return "", ErrLayout
	}
	with := []string{"exec:", "  apiVersion: client.authentication.k8s.io/v1", "  command: " + quoted(e.Command), "  args:"}
	for _, a := range e.Args {
		with = append(with, "  - "+quoted(a))
	}
	if len(e.Env) > 0 {
		with = append(with, "  env:")
		for _, kv := range e.Env {
			with = append(with, "  - name: "+kv[0], "    value: "+quoted(kv[1]))
		}
	}
	with = append(with, "  installHint: "+quoted("This login is kept by ocluso: https://github.com/DeeAjayi/ocluso"), "  interactiveMode: Never", "  provideClusterInfo: true")
	return replace(ls, u, drop, with)
}

// SetSecrets puts a login back in place of the command.
func SetSecrets(text, name string, values [][2]string) (string, error) {
	ls := split(text)
	u, err := find(ls, name)
	if err != nil {
		return "", err
	}
	if len(u.fields) != 1 || u.fields[0].key != "exec" {
		return "", fmt.Errorf("%w: the user has other settings now", ErrLayout)
	}
	var with []string
	for _, kv := range values {
		with = append(with, kv[0]+": "+quoted(kv[1]))
	}
	return replace(ls, u, map[string]bool{"exec": true}, with)
}

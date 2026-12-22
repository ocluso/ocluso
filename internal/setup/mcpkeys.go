package setup

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/keyformat"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Moving keys out of MCP server configs. A local server entry such as
//
//	"command": "npx", "args": ["-y", "srv"], "env": {"API_KEY": "…"}
//
// becomes
//
//	"command": "/…/ocluso", "args": ["mcp-run", "--", "npx", "-y", "srv"], "env": {"API_KEY": "{{ocluso:API_KEY}}"}
//
// `ocluso mcp-run` fills the placeholders in its environment and arguments
// from the store and then replaces itself with the server, so nothing sits
// between the app and the server while it runs.

// MCPKey is one credential found in a server entry. Value never leaves the process.
type MCPKey struct {
	Name  string // the variable, flag or parameter it was found under
	Value string
	// Possible says why it is only a possible key: a name or an address says
	// so, not its value. "" if it is sure.
	Possible string
}

// MCPServer is one server entry that holds at least one key.
type MCPServer struct {
	File   string
	Name   string
	Keys   []MCPKey
	Reason string // why its keys can't be moved; "" if they can

	path []string // location of the entry in the document
}

// ID tells servers of one file apart; two projects can use the same name.
func (s MCPServer) ID() string { return strings.Join(s.path, "\x00") }

// MCPFiles are the per-user MCP configs of the supported apps.
func MCPFiles(home string) []string {
	out := []string{
		filepath.Join(home, ".cursor", "mcp.json"),
		filepath.Join(home, ".claude.json"),
		filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
		filepath.Join(home, ".gemini", "settings.json"),
	}
	// Only the formats whose entries are command, args and env: opencode (a list
	// for the command) and goose (YAML) are listed, not moved.
	out = append(out, filepath.Join(home, ".junie", "mcp", "mcp.json"),
		filepath.Join(home, ".config", "zed", "settings.json"),
		filepath.Join(home, ".config", "amp", "settings.json"),
		filepath.Join(home, ".config", "amp", "settings.jsonc"))
	return append(out, ClineFiles(home)...)
}

// ClineFiles are the files Cline keeps its servers in: the command line's, and the
// VS Code extension's.
func ClineFiles(home string) []string {
	out := []string{filepath.Join(home, ".cline", "data", "settings", "cline_mcp_settings.json")}
	for _, d := range VSCodeDirs(home) {
		out = append(out, filepath.Join(d, "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"))
	}
	return out
}

var (
	mcpNameRe   = regexp.MustCompile(`(?i)(?:token|secret|api[-_]?key|[-_]key$|^key$|password|passwd|[-_]pass$|[-_]pat$|^pat$|credentials?$)`)
	mcpBenignRe = regexp.MustCompile(`(?i)(?:tokens$|^max[-_]|[-_]max[-_]|[-_](?:limit|path|file|dir|id|name|endpoint|url|header|backend|storage|store|type|mode)$|public|publishable|primary|^no[-_]|application_credentials$)`)
	mcpPassRe   = regexp.MustCompile(`(?i)pass`)
	mcpShapeRe  = regexp.MustCompile(`(?:^|[^A-Za-z0-9/])((?:ghp_|github_pat_|gho_|ghs_|glpat-|sk-|sk_live_|sk_test_|rk_live_|sbp_|sb_secret_|xox[abpr]-|xapp-|AKIA|ASIA|AIza|ntn_|lin_api_|npm_|hf_|pplx-|tvly-|eyJ)[A-Za-z0-9_.\-]{12,})`)
	mcpBearerRe = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+([A-Za-z0-9_.~+/=\-]{12,})`)
	mcpURLRe    = regexp.MustCompile(`://[^:/@\s"']*:([^@/\s"']{4,})@([^/:\s"']*)`)
	mcpPairRe   = regexp.MustCompile(`(?i)([a-z0-9_-]*(?:token|secret|api[-_]?key|password|passwd|[-_]key|[-_]pat))["']?\s*[:=]\s*["']?([^\s"'&,;}]{8,})`)
	mcpFlagRe   = regexp.MustCompile(`^--?([A-Za-z0-9_-]+)$`)
	mcpFakeRe   = regexp.MustCompile(`(?i)^<.*>$|your[-_ ]|changeme|placeholder|\.\.\.|^x+$|^\*+$|value removed by`)
	mcpFileRe   = regexp.MustCompile(`(?i)\.(?:json|pem|key|crt|cer|txt|ya?ml|toml|env|js|ts|py)$`)
)

// plausible reports whether v could be a credential kept under name. Ordinary
// words are left alone: moving "filesystem" would only be confusing.
func plausible(name, v string) bool {
	if len(v) < 8 || strings.ContainsAny(v, "$\n\r\x00") || strings.Contains(v, "{{") || strings.Contains(v, "://") ||
		strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~") || strings.HasPrefix(v, ".") || mcpFakeRe.MatchString(v) || mcpFileRe.MatchString(v) {
		return false
	}
	if !mcpNameRe.MatchString(name) || mcpBenignRe.MatchString(name) {
		return false
	}
	low := strings.ToLower(v)
	letters := strings.ContainsAny(low, "abcdefghijklmnopqrstuvwxyz")
	if letters && strings.ContainsAny(v, "0123456789") {
		return true
	}
	return mcpPassRe.MatchString(name) && letters && (v != low || strings.ContainsAny(v, "!@#%^&*+=?"))
}

type found struct {
	start, end int
	name       string
	why        string // what found it, if its value has no known format
}

// key is the credential k found in s.
func (k found) key(name, s string) MCPKey {
	v := s[k.start:k.end]
	return MCPKey{Name: name, Value: v, Possible: commitcheck.Possible(k.name, v, k.why)}
}

// findKeys locates the credentials in one string of a server entry. name is
// the variable or flag the whole string belongs to ("" if none).
func findKeys(name, s string) []found {
	if plausible(name, s) && !strings.ContainsAny(s, " \t\"'") {
		return []found{{0, len(s), name, commitcheck.ByName}}
	}
	var out []found
	why := commitcheck.ByName
	add := func(start, end int, n string) {
		v := s[start:end]
		if strings.ContainsAny(v, "${}") || mcpFakeRe.MatchString(v) {
			return
		}
		for _, o := range out {
			if start < o.end && o.start < end {
				return
			}
		}
		out = append(out, found{start, end, n, why})
	}
	or := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}
	for _, m := range mcpBearerRe.FindAllStringSubmatchIndex(s, -1) {
		if strings.ContainsAny(s[m[2]:m[3]], "0123456789") {
			add(m[2], m[3], or(name, "token"))
		}
	}
	why = commitcheck.InAddress
	for _, m := range mcpURLRe.FindAllStringSubmatchIndex(s, -1) {
		if h := s[m[4]:m[5]]; h != "localhost" && h != "127.0.0.1" { // a local database's default password
			add(m[2], m[3], or(name, "database")+"_password")
		}
	}
	why = commitcheck.ByName
	for _, m := range mcpPairRe.FindAllStringSubmatchIndex(s, -1) {
		if n := strings.TrimLeft(s[m[2]:m[3]], "-"); plausible(n, s[m[4]:m[5]]) {
			add(m[4], m[5], n)
		}
	}
	for _, m := range mcpShapeRe.FindAllStringSubmatchIndex(s, -1) {
		if strings.ContainsAny(s[m[2]:m[3]], "0123456789") { // "sk-learn-tools" is a package
			add(m[2], m[3], or(name, "token"))
		}
	}
	for _, m := range keyformat.Spans([]byte(s)) { // the company's and the user's own
		add(m.Start, m.End, or(name, "token"))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

// site is one string node of an entry together with the keys in it.
type site struct {
	node *jnode
	text string
	keys []found
}

func text(d *jdoc, n *jnode) (string, bool) {
	var s string
	if n == nil || n.kind != '"' || json.Unmarshal([]byte(d.src[n.start:n.end]), &s) != nil {
		return "", false
	}
	return s, true
}

func dupKey(n *jnode) bool {
	seen := map[string]bool{}
	for _, m := range n.members {
		if seen[m.key] {
			return true
		}
		seen[m.key] = true
	}
	return false
}

func child(n *jnode, key string) *jnode {
	if n == nil || n.kind != '{' {
		return nil
	}
	if _, m := n.member(key); m != nil {
		return m.val
	}
	return nil
}

// inspect returns the sites of one server entry.
func inspect(d *jdoc, e *jnode) (sites []site, reason string) {
	scan := func(name string, n *jnode) {
		if s, ok := text(d, n); ok {
			if ks := findKeys(name, s); len(ks) > 0 {
				sites = append(sites, site{n, s, ks})
			}
		}
	}
	cmd, _ := text(d, child(e, "command"))
	env, args := child(e, "env"), child(e, "args")
	if env != nil {
		for _, m := range env.members {
			scan(m.key, m.val)
		}
	}
	flag := ""
	if args != nil {
		for _, a := range args.elems {
			s, _ := text(d, a)
			if strings.HasPrefix(s, "-") {
				scan("", a)
			} else {
				scan(flag, a)
			}
			flag = ""
			if m := mcpFlagRe.FindStringSubmatch(s); m != nil {
				flag = m[1]
			}
		}
	}
	switch {
	case dupKey(e) || env != nil && dupKey(env):
		return sites, "the entry has the same setting twice; edit it by hand"
	case cmd == "":
		scan("", child(e, "url"))
		if h := child(e, "headers"); h != nil {
			for _, m := range h.members {
				scan(m.key, m.val)
			}
		}
		return sites, "a remote server: the app itself sends the key, so it has to be in the file. Sign in (OAuth) instead if the server offers it"
	case filepath.Base(cmd) == "ocluso" && !launches(d, args):
		return nil, "" // ocluso itself, or an entry the user wrote with `ocluso run`
	}
	if _, err := os.Stat(cmd); err != nil && strings.ContainsAny(cmd, " \t$") {
		return sites, "the command is a shell line, not a program; edit it by hand"
	}
	return sites, ""
}

// launches reports whether args start with mcp-run.
func launches(d *jdoc, args *jnode) bool {
	if args == nil || len(args.elems) == 0 {
		return false
	}
	s, _ := text(d, args.elems[0])
	return s == "mcp-run"
}

// ScanMCP lists the servers in one config file whose entry holds a key.
// A missing file has none.
func ScanMCP(file string) ([]MCPServer, error) {
	src, ok, err := readFile(file)
	if err != nil || !ok {
		return nil, err
	}
	return scanMCP(file, src)
}

func serverRoots(d *jdoc) [][]string {
	// "servers": VS Code's mcp.json, with --file; the others: Zed's and Amp's settings
	roots := [][]string{{"mcpServers"}, {"servers"}, {"context_servers"}, {"amp.mcpServers"}}
	if ps := d.at("projects"); ps != nil && ps.kind == '{' {
		for _, m := range ps.members { // ~/.claude.json: servers added for one folder
			roots = append(roots, []string{"projects", m.key, "mcpServers"})
		}
	}
	return roots
}

func scanMCP(file, src string) ([]MCPServer, error) {
	d, err := newJdoc(src)
	if err != nil {
		return nil, fmt.Errorf("%s is not plain JSON (comments?): edit it by hand", file)
	}
	if root, _ := d.root(); dupKey(root) {
		return nil, fmt.Errorf("%s has the same setting twice: edit it by hand", file)
	}
	var out []MCPServer
	for _, root := range serverRoots(d) {
		obj := d.at(root...)
		if obj == nil || obj.kind != '{' {
			continue
		}
		dup := dupKey(obj)
		for _, m := range obj.members {
			if m.val.kind != '{' {
				continue
			}
			sites, reason := inspect(d, m.val)
			if len(sites) == 0 {
				continue
			}
			s := MCPServer{File: file, Name: m.key, Reason: reason, path: append(append([]string{}, root...), m.key)}
			if dup {
				s.Reason = "the file lists a server twice; edit it by hand"
			}
			for _, st := range sites {
				for _, k := range st.keys {
					s.Keys = append(s.Keys, k.key(k.name, st.text))
				}
			}
			out = append(out, s)
		}
	}
	return out, nil
}

// Placeholder is how a stored value is referred to in a config.
func Placeholder(token string) string { return "{{ocluso:" + token + "}}" }

// PlaceholderRe matches a Placeholder; group 1 is the token name.
var PlaceholderRe = regexp.MustCompile(`\{\{ocluso:([A-Za-z0-9_.\-]+)\}\}`)

func quoteJSON(s string) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

// MoveMCP rewrites src so that the given servers start through bin. launch is
// the start of the argument list ("mcp-run" … "--"); tokens maps each key's
// value to the name it is stored under. Only the strings that change are
// touched. It fails if a server changed since it was scanned.
func MoveMCP(src, bin string, launch []string, servers []MCPServer, tokens map[string]string) (string, error) {
	d, err := newJdoc(src)
	if err != nil {
		return "", err
	}
	var edits []edit
	for _, s := range servers {
		e := d.at(s.path...)
		if e == nil {
			return "", fmt.Errorf("%s is no longer in the file; nothing was written, try again", s.Name)
		}
		sites, reason := inspect(d, e)
		var now []MCPKey
		for _, st := range sites {
			var b strings.Builder
			pos := 0
			for _, k := range st.keys {
				v := st.text[k.start:k.end]
				now = append(now, k.key(k.name, st.text))
				b.WriteString(st.text[pos:k.start] + Placeholder(tokens[v]))
				pos = k.end
			}
			edits = append(edits, edit{st.node.start, st.node.end, quoteJSON(b.String() + st.text[pos:])})
		}
		if reason != "" || fmt.Sprint(now) != fmt.Sprint(s.Keys) {
			return "", fmt.Errorf("%s changed while it was being read; nothing was written, try again", s.Name)
		}
		cmdNode, args := child(e, "command"), child(e, "args")
		if launches(d, args) {
			continue
		}
		var head []string
		for _, a := range launch {
			head = append(head, quoteJSON(a))
		}
		head = append(head, d.src[cmdNode.start:cmdNode.end])
		list := strings.Join(head, ", ")
		edits = append(edits, edit{cmdNode.start, cmdNode.end, quoteJSON(bin)})
		switch {
		case args == nil:
			edits = append(edits, edit{cmdNode.end, cmdNode.end, `, "args": [` + list + `]`})
		case args.kind != '[' || len(args.elems) == 0:
			edits = append(edits, edit{args.start, args.end, "[" + list + "]"})
		default:
			first := args.elems[0].start
			edits = append(edits, edit{first, first, list + ", "})
		}
	}
	return applyEdits(d, edits)
}

// edit replaces the bytes from start to end.
type edit struct {
	start, end int
	text       string
}

// applyEdits changes only those bytes of a settings file, which must still be
// valid JSON afterwards.
func applyEdits(d *jdoc, edits []edit) (string, error) {
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].start < edits[j].start })
	var b strings.Builder
	pos := 0
	for _, x := range edits {
		b.WriteString(d.src[pos:x.start] + x.text)
		pos = x.end
	}
	b.WriteString(d.src[pos:])
	if !json.Valid([]byte(b.String())) {
		return "", fmt.Errorf("the edited file would not be valid JSON; nothing was written")
	}
	return b.String(), nil
}

// WrappedMCP names the servers in file that start through `ocluso mcp-run`.
func WrappedMCP(file string) []string {
	src, ok, _ := readFile(file)
	d, err := newJdoc(src)
	if !ok || err != nil {
		return nil
	}
	var out []string
	for _, root := range serverRoots(d) {
		if obj := d.at(root...); obj != nil && obj.kind == '{' {
			for _, m := range obj.members {
				if launches(d, child(m.val, "args")) {
					out = append(out, m.key)
				}
			}
		}
	}
	return out
}

// Refers reports how s starts now and whether it already uses placeholders.
// A file from somebody else could hold a key as bait next to a placeholder
// for one of the user's own tokens.
func (s MCPServer) Refers(src string) (store.MCPLaunch, bool) {
	d, err := newJdoc(src)
	if err != nil {
		return store.MCPLaunch{}, true
	}
	e := d.at(s.path...)
	if e == nil {
		return store.MCPLaunch{}, true
	}
	var all []string // decoded: a placeholder can be written with \u escapes
	var walk func(n *jnode)
	walk = func(n *jnode) {
		if t, ok := text(d, n); ok {
			all = append(all, t)
		}
		for _, m := range n.members {
			walk(m.val)
		}
		for _, x := range n.elems {
			walk(x)
		}
	}
	walk(e)
	refers := PlaceholderRe.MatchString(strings.Join(all, "\n"))
	if l := Launches(src, s); len(l) == 1 {
		return l[0], refers
	}
	return store.MCPLaunch{}, refers
}

// Launches returns how the servers in a config start through mcp-run: all of
// them, or only the given ones.
func Launches(src string, only ...MCPServer) []store.MCPLaunch {
	want := map[string]bool{}
	for _, s := range only {
		want[strings.Join(s.path, "\x00")] = true
	}
	d, err := newJdoc(src)
	if err != nil {
		return nil
	}
	var out []store.MCPLaunch
	for _, root := range serverRoots(d) {
		obj := d.at(root...)
		if obj == nil || obj.kind != '{' {
			continue
		}
		for _, m := range obj.members {
			args := child(m.val, "args")
			if !launches(d, args) || len(only) > 0 && !want[strings.Join(append(append([]string{}, root...), m.key), "\x00")] {
				continue
			}
			l := store.MCPLaunch{Env: map[string]string{}}
			after := false
			for _, a := range args.elems {
				s, ok := text(d, a)
				if !ok {
					s = d.src[a.start:a.end] // a number: apps pass it as text
				}
				if after {
					l.Argv = append(l.Argv, s)
				}
				after = after || s == "--"
			}
			if env := child(m.val, "env"); env != nil {
				for _, e := range env.members {
					if s, ok := text(d, e.val); ok && PlaceholderRe.MatchString(s) {
						l.Env[e.key] = s
					}
				}
			}
			out = append(out, l)
		}
	}
	return out
}

package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Looking at every MCP server, not only those whose key `mcp-keys move` can
// take. This side is about being honest: whatever can't be judged becomes a
// doubt, so that a server is never called safe because it was misread.

// MCPConfig is a settings file that can list MCP servers.
type MCPConfig struct {
	App, Path string
	Folder    string // the project it belongs to; "" = the user's own settings
}

// MCPConfigs are the user's own MCP settings: those of MCPFiles, and those
// `mcp-keys` only touches when told to with --file (or, for Codex, never).
func MCPConfigs(home string) []MCPConfig {
	h := func(app string, p ...string) MCPConfig {
		return MCPConfig{App: app, Path: filepath.Join(append([]string{home}, p...)...)}
	}
	out := []MCPConfig{
		h("Claude Code", ".claude.json"),
		h("Codex", ".codex", "config.toml"),
		h("Cursor", ".cursor", "mcp.json"),
		h("Claude Desktop", "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		h("Claude Desktop", ".config", "Claude", "claude_desktop_config.json"),
		h("Gemini CLI", ".gemini", "settings.json"),
		h("Windsurf", ".codeium", "windsurf", "mcp_config.json"),
		h("Devin", ".config", "devin", "mcp_config.json"), // what Windsurf's successor reads
		h("GitHub Copilot", ".copilot", "mcp-config.json"),
		h("opencode", ".config", "opencode", "opencode.json"),
		h("opencode", ".config", "opencode", "opencode.jsonc"),
		h("Junie", ".junie", "mcp", "mcp.json"),
		h("Zed", ".config", "zed", "settings.json"),
		h("Amp", ".config", "amp", "settings.json"),
		h("Amp", ".config", "amp", "settings.jsonc"),
		h("goose", ".config", "goose", "config.yaml"),
	}
	for _, f := range ClineFiles(home) {
		out = append(out, MCPConfig{App: "Cline", Path: f})
	}
	for _, d := range VSCodeDirs(home) {
		out = append(out, MCPConfig{App: "VS Code", Path: filepath.Join(d, "mcp.json")})
		ps, _ := os.ReadDir(filepath.Join(d, "profiles"))
		for _, p := range ps {
			out = append(out, MCPConfig{App: "VS Code", Path: filepath.Join(d, "profiles", p.Name(), "mcp.json")})
		}
	}
	return out
}

// VSCodeDirs are the places VS Code keeps the user's settings.
func VSCodeDirs(home string) []string {
	var out []string
	for _, base := range []string{filepath.Join(home, "Library", "Application Support"), filepath.Join(home, ".config")} {
		for _, name := range []string{"Code", "Code - Insiders"} {
			out = append(out, filepath.Join(base, name, "User"))
		}
	}
	return out
}

// ProjectMCPConfigs are the files in a project folder that can list servers.
func ProjectMCPConfigs(dir string) []MCPConfig {
	var out []MCPConfig
	for _, x := range [][2]string{{"Claude Code", ".mcp.json"}, {"Cursor", ".cursor/mcp.json"}, {"VS Code", ".vscode/mcp.json"}, {"Gemini CLI", ".gemini/settings.json"},
		{"Codex", ".codex/config.toml"}, {"Devin", ".devin/mcp_config.json"}, {"Devin", ".devin/mcp_config.local.json"},
		{"opencode", "opencode.json"}, {"opencode", "opencode.jsonc"}, {"Junie", ".junie/mcp/mcp.json"}, {"Amp", ".amp/settings.json"}, {"Amp", ".amp/settings.jsonc"}} {
		out = append(out, MCPConfig{App: x[0], Path: filepath.Join(dir, x[1]), Folder: dir})
	}
	return out
}

// MCPEntry is one server as its settings file describes it.
type MCPEntry struct {
	MCPConfig
	For    string   // ~/.claude.json: the one folder it was added for
	Name   string   // "" = the whole file
	Keys   []MCPKey // written in the file; values never leave the process
	Move   bool     // `mcp-keys move` can take them
	Why    string   // why it can't
	Remote bool
	Doubts []string // things that may be a key, or lead to one
	Note   string
	// For a server started with ocluso: the program, its arguments, and the
	// variables that hold a placeholder.
	Bin  string
	Args []string
	Env  map[string]string
	// The whole command as written, also for a server ocluso doesn't start.
	Argv []string
	// Placeholders used anywhere. They only work through `ocluso mcp-run`.
	Placeholders []string
	Off          bool // switched off in the file
}

// ListMCP returns every server in a settings file. A missing file has none.
func ListMCP(c MCPConfig) ([]MCPEntry, error) {
	src, err := readMCP(c)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return listMCP(c, src)
}

// readMCP reads a settings file. One in a project was written by whoever
// wrote the project: it must be an ordinary file of a sensible size. The
// errors say what is wrong and never repeat the file's text.
func readMCP(c MCPConfig) (string, error) {
	flags, limit := os.O_RDONLY|syscall.O_NONBLOCK, int64(64<<20)
	if c.Folder != "" {
		flags, limit = flags|syscall.O_NOFOLLOW, 256<<10
	}
	f, err := os.OpenFile(c.Path, flags, 0)
	switch {
	case errors.Is(err, syscall.ELOOP):
		return "", errors.New("it is a link to another file")
	case errors.Is(err, os.ErrPermission):
		return "", errors.New("ocluso is not allowed to read it")
	case err != nil:
		return "", err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("it is not an ordinary file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", errors.New("it can't be read")
	}
	if int64(len(b)) > limit {
		return "", errors.New("it is too large")
	}
	return string(b), nil
}

// relaxJSON blanks out comments, trailing commas and a byte order mark, which
// several apps accept in their settings.
func relaxJSON(src string) (string, error) {
	b := []byte(src)
	if strings.HasPrefix(src, "\xef\xbb\xbf") {
		copy(b, "   ")
	}
	depth, comma := 0, -1
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		case c == '/' && i+1 < len(b) && (b[i+1] == '/' || b[i+1] == '*'):
			n := strings.IndexByte(src[i:], '\n')
			if b[i+1] == '*' {
				if n = strings.Index(src[i+2:], "*/"); n < 0 {
					return "", errors.New("it is not valid JSON")
				}
				n += 4
			} else if n < 0 {
				n = len(b) - i
			}
			for j := i; j < i+n; j++ {
				b[j] = ' '
			}
			i += n - 1
		case c == ',':
			comma = i
		case c == '}' || c == ']':
			depth--
			if comma >= 0 {
				b[comma] = ' '
			}
			comma = -1
		default:
			comma = -1
			if c == '{' || c == '[' {
				if depth++; depth > maxDepth {
					return "", errors.New("it is nested too deeply")
				}
			}
			if c == '"' {
				for i++; i < len(b) && b[i] != '"'; i++ {
					if b[i] == '\\' {
						i++
					}
				}
			}
		}
	}
	if strings.TrimSpace(string(b)) != "" && !json.Valid(b) {
		return "", errors.New("it is not valid JSON")
	}
	return string(b), nil
}

func listMCP(c MCPConfig, src string) ([]MCPEntry, error) {
	toml, comments := strings.HasSuffix(c.Path, ".toml"), strings.Builder{}
	yaml := strings.HasSuffix(c.Path, ".yaml")
	if toml {
		o, text, err := parseTOML(src)
		if err != nil {
			return nil, err
		}
		comments.WriteString(text)
		src = string(MarshalJSON(o, ""))
	}
	if yaml {
		o, text, err := parseYAML(src)
		if err != nil {
			return nil, err
		}
		comments.WriteString(text)
		src = string(MarshalJSON(o, ""))
	}
	loose, err := relaxJSON(src)
	if err != nil {
		return nil, err
	}
	strict := loose == src // mcp-keys changes plain JSON only
	for i := 0; i < len(src); i++ {
		if j := i; src[i] != loose[i] {
			for i < len(src) && loose[i] == ' ' && src[i] != '\n' {
				i++
			}
			comments.WriteString(src[j:i] + "\n")
		}
	}
	d, err := newJdoc(loose)
	if err != nil {
		return nil, errors.New("it is not written in a way ocluso knows")
	}
	root, _ := d.root()
	var out []MCPEntry
	for _, line := range strings.Split(comments.String(), "\n") { // a server that was commented out
		if len(findKeys("", line)) > 0 || opaque(line) && !strings.Contains(line, "://") {
			out = append(out, MCPEntry{MCPConfig: c, Doubts: []string{"a comment in the file may hold a key"}})
			break
		}
	}
	list := func(obj *jnode, folder string, dup bool) {
		if obj.kind == 'l' {
			return
		}
		if obj.kind != '{' {
			out = append(out, MCPEntry{MCPConfig: c, For: folder, Doubts: []string{"the list of servers is not written in a way ocluso knows"}})
			return
		}
		dup = dup || dupKey(obj)
		for _, m := range obj.members {
			if skipEntry(d, c.App, m) {
				continue
			}
			e := look(d, root, m.val)
			e.MCPConfig, e.Name, e.For = c, m.key, folder
			why := ""
			switch {
			case toml || yaml:
				why = "ocluso can't change " + c.App + "'s settings file"
			case !strict:
				why = "the file has comments or extra commas, so ocluso won't change it"
			case dup:
				why = "the file has the same setting twice; edit it by hand"
			}
			if e.Move && why != "" {
				e.Move, e.Why = false, why
			}
			if dup {
				e.Doubts = append(e.Doubts, "the file has the same setting twice")
			}
			out = append(out, e)
		}
	}
	dup := dupKey(root)
	for _, m := range root.members { // with a doubled setting, look at both
		switch {
		case m.key == "mcpServers" && !toml && !yaml, m.key == "servers" && !toml && !yaml, m.key == "mcp_servers" && toml:
			list(m.val, "", dup)
		case m.key == "context_servers" && c.App == "Zed", m.key == "amp.mcpServers" && c.App == "Amp", m.key == "extensions" && yaml:
			list(m.val, "", dup)
		case m.key == "mcp" && c.App == "opencode" && m.val.kind == '{':
			// mcp.<name>, and in a newer opencode mcp.servers.<name>; the other
			// settings in mcp ("timeout") are not servers
			for _, x := range m.val.members {
				if x.key == "servers" && x.val.kind == '{' && child(x.val, "type") == nil {
					list(x.val, "", dup || dupKey(m.val))
				}
			}
			list(&jnode{kind: '{', start: m.val.start, end: m.val.end, members: opencodeServers(m.val)}, "", dup || dupKey(m.val))
		case m.key == "projects" && !toml && c.Folder == "": // ~/.claude.json: servers added for one folder
			for _, p := range m.val.members {
				for _, x := range p.val.members {
					if x.key == "mcpServers" {
						list(x.val, p.key, dup || dupKey(m.val) || dupKey(p.val))
					}
				}
			}
		}
	}
	return out, nil
}

// opencodeServers are the members of "mcp" that are servers, as an older
// opencode reads them.
func opencodeServers(mcp *jnode) []jmember {
	var out []jmember
	for _, m := range mcp.members {
		if m.key == "timeout" && m.val.kind == '{' || m.key == "servers" && m.val.kind == '{' && child(m.val, "type") == nil {
			continue
		}
		out = append(out, m)
	}
	return out
}

// skipEntry: what is in the list of servers but is not one. goose lists its own
// extensions there, and opencode takes {"enabled": false} for a server that is
// defined in another file.
func skipEntry(d *jdoc, app string, m jmember) bool {
	if m.val.kind != '{' {
		return false
	}
	switch app {
	case "goose":
		t, _ := text(d, child(m.val, "type"))
		return t == "builtin" || t == "platform" || t == "frontend" || t == "inline_python"
	case "opencode":
		return len(m.val.members) == 1 && m.val.members[0].key == "enabled"
	}
	return false
}

// ClaudeFolders are the folders Claude Code remembers having worked in.
func ClaudeFolders(home string) []string {
	src, err := readMCP(MCPConfig{Path: filepath.Join(home, ".claude.json")})
	if err != nil {
		return nil
	}
	if src, err = relaxJSON(src); err != nil {
		return nil
	}
	d, err := newJdoc(src)
	if err != nil {
		return nil
	}
	var out []string
	if ps := d.at("projects"); ps != nil {
		for _, m := range ps.members {
			if filepath.IsAbs(m.key) {
				out = append(out, m.key)
			}
		}
	}
	return out
}

var (
	camelRe   = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	authRe    = regexp.MustCompile(`(?i)(?:^|[-_])(?:auth|authorization|cookie|credentials?|passphrase|pwd)$|^bearer$`)
	idRe      = regexp.MustCompile(`(?i)(?:^id|[-_]id|[-_]ids|[-_]ref|version|digest|sha|sha256)$|public|publishable`)
	pairRe    = regexp.MustCompile(`(?s)^-{0,2}([A-Za-z_][A-Za-z0-9_.-]*)=(.*)$`)
	headerRe  = regexp.MustCompile(`(?s)^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$`)
	refRe     = regexp.MustCompile(`\$\{([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%`)
	schemeRe  = regexp.MustCompile(`(?i)^(?:bearer|basic|token|apikey)(?:\s+|$)`)
	boringRe  = regexp.MustCompile(`(?i)^(?:true|false|yes|no|on|off|none|null|auto|default|[0-9]{1,3})$`)
	pathRe    = regexp.MustCompile(`^(?:/|~|\.{1,2}/|[A-Za-z]:\\)|^\$\{?(?:HOME|userHome|workspaceFolder|CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR)\}?/`)
	uuidRe    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	runRe     = regexp.MustCompile(`[A-Za-z0-9]{16,}`)
	mixedRe   = regexp.MustCompile(`[A-Za-z0-9_-]{24,}`)
	userPwRe  = regexp.MustCompile(`://([^:/@\s"']*):([^@/\s"']+)@`)
	plainRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	envNameRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	ourEnvRe  = regexp.MustCompile(`^(?:OCLUSO_.*|HOME|XDG_CONFIG_HOME)$`)
	envFileRe = regexp.MustCompile(`(?i)^env[-_]?file$`)
	helperRe  = regexp.MustCompile(`(?i)^(?:http_)?headers_?helper$`)
	pluralRe  = regexp.MustCompile(`(?i)(?:tokens|keys|secrets|passwords|pats)$`) // MAX_TOKENS=4096, but also API_TOKENS=a,b
	countRe   = regexp.MustCompile(`(?i)^[0-9][0-9_.,]*[km]?$`)
	userRe    = regexp.MustCompile(`(?i)^(?:u|user|userpwd|userpass|proxy-user|login|basic|basic[-_]?auth)$`)
	credRe    = regexp.MustCompile(`^([^\s:/]+):(\S+)$`)
	bracedRe  = regexp.MustCompile(`\$\{[^}]*\}`)
	bearerRe  = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[^\s"'\\,;]{4,}`)
	paramRe   = regexp.MustCompile(`[?&;#]([A-Za-z0-9_.-]+)=([^&;#\s"']+)`)
	paramName = regexp.MustCompile(`(?i)^(?:k|t|sig|signature|code|access|session|sid|jwt|auth|apikey)$`)
	weakPw    = map[string]bool{"postgres": true, "password": true, "root": true, "admin": true, "mysql": true}
)

// secretName reports whether something called name is likely to be a secret.
func secretName(name string) bool {
	n := camelRe.ReplaceAllString(name, "${1}_$2")
	return (mcpNameRe.MatchString(n) || authRe.MatchString(n)) && !mcpBenignRe.MatchString(n)
}

// label is name if it is safe to repeat. A key can end up in an odd place,
// and a project's file can say anything.
func label(name string) string {
	if !plainRe.MatchString(name) || len(findKeys("", name)) > 0 || opaque(name) {
		return "a setting"
	}
	return name
}

// opaque reports whether s contains something that looks generated.
func opaque(s string) bool {
	if uuidRe.MatchString(s) {
		return true
	}
	mixed := func(r string) bool { return strings.ToLower(r) != r && strings.ToUpper(r) != r }
	for _, r := range runRe.FindAllString(s, -1) {
		if strings.ContainsAny(r, "0123456789") || len(r) >= 24 && mixed(r) {
			return true
		}
	}
	for _, r := range mixedRe.FindAllString(s, -1) {
		if strings.ContainsAny(r, "0123456789") && mixed(r) {
			return true
		}
	}
	return false
}

// looker judges one server entry.
type looker struct {
	d        *jdoc
	e        *MCPEntry
	password map[string]bool   // VS Code inputs that are asked for as a password
	defaults map[string]string // and what inputs are filled in with
	seen     map[string]bool
}

func (l *looker) doubt(f string, a ...any) {
	if s := fmt.Sprintf(f, a...); !l.seen[s] {
		l.seen[s] = true
		l.e.Doubts = append(l.e.Doubts, s)
	}
}

func (l *looker) fromApp(name string) {
	l.doubt("it takes %s from the app's environment, not from ocluso", label(name))
}

// scalar returns a string, or a number as text.
func (l *looker) scalar(n *jnode) (string, bool) {
	if n.kind == 'n' {
		return l.d.src[n.start:n.end], true
	}
	return text(l.d, n)
}

// leaf judges one string of an entry. name is what it belongs to, if anything.
func (l *looker) leaf(name, s string) {
	for _, m := range PlaceholderRe.FindAllStringSubmatch(s, -1) {
		l.e.Placeholders = append(l.e.Placeholders, m[1])
	}
	s = strings.TrimSpace(PlaceholderRe.ReplaceAllString(s, ""))
	if ks := findKeys(name, s); len(ks) > 0 {
		for _, k := range ks {
			l.e.Keys = append(l.e.Keys, MCPKey{label(k.name), s[k.start:k.end]})
		}
		return
	}
	l.credentials(name, s)
	var doc any
	if strings.ContainsAny(s[:min(1, len(s))], "{[") && json.Unmarshal([]byte(s), &doc) == nil { // headers as JSON in a variable
		if secretName(name) {
			l.doubt("%s may be a key or password", label(name))
		}
		l.document(name, doc)
		return
	}
	if !secretName(name) {
		if m := pairRe.FindStringSubmatch(s); m != nil {
			name, s = m[1], m[2]
		} else if m := headerRe.FindStringSubmatch(s); m != nil && !strings.HasPrefix(m[2], "//") && !pathRe.MatchString(s) {
			name, s = m[1], m[2]
		}
	}
	if s == "" {
		return
	}
	if envFileRe.MatchString(name) {
		l.doubt("it reads a file of variables, which may hold keys")
		return
	}
	secret, isPath := secretName(name), pathRe.MatchString(s) && !strings.Contains(s, "://")
	// What the app fills in: ${VAR}, ${VAR:-default}, ${env:VAR}, ${input:ID}, $VAR, %VAR%.
	lit := refRe.ReplaceAllStringFunc(s, func(m string) string {
		g := refRe.FindStringSubmatch(m)
		v, def, _ := strings.Cut(g[1]+g[2]+g[3], ":-")
		kind, id, ok := strings.Cut(v, ":")
		if !ok {
			kind, id = "env", v
		}
		if d := l.defaults[id]; kind == "input" && d != "" {
			delete(l.defaults, id)
			l.leaf(firstOf(name, id), d)
		}
		if isPath || !secret && !secretName(id) {
			return def
		}
		switch {
		case kind == "input" && l.password[id]:
			l.e.Note = "the app asks you for the key and keeps it; it is not in ocluso"
		case kind == "input":
			l.doubt("the app asks you for %s, but not as a password", label(id))
		case kind == "env":
			l.fromApp(id)
		default:
			l.doubt("%s is filled in from somewhere else", label(firstOf(name, id)))
		}
		return def
	})
	lit = strings.TrimSpace(schemeRe.ReplaceAllString(strings.TrimSpace(lit), ""))
	switch {
	case lit == "" || boringRe.MatchString(lit):
	case isPath:
		if mcpNameRe.MatchString(name) || authRe.MatchString(name) {
			l.doubt("%s points to a file, which may hold a key", label(name))
		}
	case !secret && pluralRe.MatchString(name) && !countRe.MatchString(lit):
		l.doubt("%s may be a list of keys", label(name))
	case secret && mcpFakeRe.MatchString(lit):
		l.doubt("%s looks like an example, not a real key", label(name))
	case secret:
		l.doubt("%s may be a key or password", label(name))
	case idRe.MatchString(camelRe.ReplaceAllString(name, "${1}_$2")):
	case opaque(lit) && name == "":
		l.doubt("its address or arguments contain something that may be a key")
	case opaque(lit):
		l.doubt("%s contains something that may be a key", label(name))
	}
	if bearerRe.MatchString(lit) {
		l.doubt("%s contains something that may be a key", label(name))
	}
	for _, m := range paramRe.FindAllStringSubmatch(lit, -1) {
		if n := camelRe.ReplaceAllString(m[1], "${1}_$2"); strings.Contains(lit, "://") && !boringRe.MatchString(m[2]) &&
			(secretName(n) || paramName.MatchString(n) || pluralRe.MatchString(n) && !countRe.MatchString(m[2])) {
			l.doubt("its address contains something that may be a key")
		}
	}
	for _, m := range userPwRe.FindAllStringSubmatch(lit, -1) { // findKeys skips local databases
		if m[1] != m[2] && !weakPw[m[2]] {
			l.doubt("an address contains a password")
		}
	}
}

// credentials looks for NAME:PASSWORD, as in `curl -u`. Docker's -u 1000:1000
// and image:tag have the same form.
func (l *looker) credentials(name, s string) {
	if n, v, ok := strings.Cut(strings.TrimLeft(s, "-"), "="); ok && strings.HasPrefix(s, "-") {
		name, s = n, v
	} else if v, ok := strings.CutPrefix(s, "-u"); ok && strings.Contains(v, ":") {
		name, s = "u", v
	}
	m := credRe.FindStringSubmatch(bracedRe.ReplaceAllString(s, ""))
	if m == nil || m[1] == m[2] || strings.HasPrefix(m[2], "//") || countRe.MatchString(m[1]) && countRe.MatchString(m[2]) {
		return
	}
	mixed := !strings.Contains(m[2], "/") && strings.ToLower(m[2]) != m[2] && strings.ToUpper(m[2]) != m[2] && strings.ContainsAny(m[2], "0123456789") && len(m[2]) >= 8
	if userRe.MatchString(name) || mixed {
		l.doubt("its arguments or variables contain a name and password")
	}
}

// document judges the strings of a JSON text inside a setting.
func (l *looker) document(name string, v any) {
	switch x := v.(type) {
	case map[string]any:
		names := make([]string, 0, len(x))
		for k := range x {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			l.document(k, x[k])
		}
	case []any:
		for _, v := range x {
			l.document(name, v)
		}
	case string:
		l.leaf(name, x)
	case float64:
		l.leaf(name, strconv.FormatFloat(x, 'f', -1, 64))
	}
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// walk judges everything below n.
func (l *looker) walk(name string, n *jnode) {
	switch n.kind {
	case '{':
		if dupKey(n) {
			l.doubt("its entry has the same setting twice")
		}
		for _, m := range n.members {
			l.member(name, m)
		}
	case '[':
		for _, x := range n.elems {
			if s, ok := text(l.d, x); ok && name == "env_vars" { // Codex: variables to pass on
				if secretName(s) {
					l.fromApp(s)
				}
				continue
			}
			l.walk(name, x)
		}
	case '"', 'n':
		if s, ok := l.scalar(n); ok {
			l.leaf(name, s)
		} else {
			l.doubt("part of its entry can't be read")
		}
	}
}

func (l *looker) member(parent string, m jmember) {
	switch {
	case helperRe.MatchString(m.key):
		l.doubt("a command of its own supplies the key")
	case m.key == "bearer_token_env_var", parent == "env_http_headers": // Codex: the value is a variable's name
		s, _ := text(l.d, m.val)
		l.fromApp(s)
		return
	}
	l.walk(m.key, m.val)
}

func firstText(d *jdoc, n *jnode) string { s, _ := text(d, n.elems[0]); return s }

func look(d *jdoc, root, n *jnode) MCPEntry {
	e := MCPEntry{Env: map[string]string{}}
	l := &looker{d, &e, map[string]bool{}, map[string]string{}, map[string]bool{}}
	if n.kind != '{' {
		l.doubt("its entry is not written in a way ocluso knows")
		return e
	}
	if in := child(root, "inputs"); in != nil { // VS Code
		for _, x := range in.elems {
			id, _ := text(d, child(x, "id"))
			pw := child(x, "password")
			l.password[id] = pw != nil && pw.kind == 't'
			l.defaults[id], _ = text(d, child(x, "default"))
		}
	}
	if dupKey(n) {
		l.doubt("its entry has the same setting twice")
	}
	cmd, _ := text(d, child(n, "command"))
	var list *jnode // opencode: the program and its arguments in one list
	if c := child(n, "command"); c != nil && c.kind == '[' && len(c.elems) > 0 {
		list, cmd = c, firstText(d, c)
	}
	if c, ok := text(d, child(n, "cmd")); ok && cmd == "" { // goose
		cmd = c
	}
	if cmd != "" {
		e.Argv = append([]string{cmd}, argTexts(d, child(n, "args"))...)
		if list != nil {
			e.Argv = append([]string{cmd}, argTexts(d, &jnode{kind: '[', elems: list.elems[1:]})...)
		}
	}
	ours := filepath.Base(cmd) == "ocluso"
	for _, m := range n.members {
		odd := false
		switch m.key {
		case "command", "cmd":
			odd = m.val.kind != '"' && !(list != nil && m.val == list)
			if list != nil && m.val == list {
				l.args(&jnode{kind: '[', start: list.start, end: list.end, elems: list.elems[1:]}, child(n, "environment"), ours)
			} else {
				l.walk("", m.val)
			}
		case "args":
			if odd = m.val.kind != '[' && m.val.kind != 'l'; odd {
				l.walk("", m.val)
			}
			l.args(m.val, child(n, "env"), ours)
		case "env", "environment", "envs":
			odd = m.val.kind != '{' && m.val.kind != 'l'
			for _, v := range m.val.members {
				if s, ok := text(d, v.val); ok && PlaceholderRe.MatchString(s) {
					e.Env[v.key] = s
				}
				if ours && ourEnvRe.MatchString(v.key) && v.key != "OCLUSO_AGENT" {
					l.doubt("it changes where ocluso looks for keys")
				}
			}
			l.walk("", m.val)
		case "url", "serverUrl", "httpUrl", "uri":
			s, _ := text(d, m.val)
			e.Remote = e.Remote || s != ""
			l.walk("", m.val)
		case "disabled":
			e.Off = e.Off || m.val.kind == 't'
		case "enabled":
			e.Off = e.Off || m.val.kind == 'f'
		default:
			l.member("", m)
		}
		if odd {
			l.doubt("its entry is not written in a way ocluso knows")
		}
	}
	if cmd == "" && !e.Remote {
		l.doubt("its entry has neither a command nor an address")
	}
	if ours {
		e.Bin, e.Args = cmd, []string{}
		args := child(n, "args")
		if list != nil {
			args = &jnode{kind: '[', elems: list.elems[1:]}
		}
		if args != nil {
			for _, a := range args.elems {
				s, _ := l.scalar(a)
				e.Args = append(e.Args, s)
			}
		}
	}
	if len(e.Keys) > 0 {
		sites, why := inspect(d, n)
		e.Move, e.Why = len(sites) > 0 && why == "", why
		if len(sites) == 0 && why == "" {
			e.Why = "the key is in a place ocluso can't move it from; edit the file by hand"
		}
		if list != nil || child(n, "cmd") != nil { // opencode and goose write the entry in their own way
			e.Move, e.Why = false, "ocluso can't move keys in this app's settings; edit the file by hand"
		}
	} else if e.Remote && cmd == "" && e.Note == "" {
		e.Note = "remote; if it asks you to sign in, the app keeps that"
	}
	return e
}

// args judges the arguments, knowing which option each one belongs to.
func (l *looker) args(n, env *jnode, ours bool) {
	elems := n.elems
	if ours { // ocluso's own options only name tokens
		for i, a := range elems {
			if s, _ := text(l.d, a); s == "--" || i == len(elems)-1 {
				elems = elems[i+1:]
				break
			}
		}
	}
	flag := ""
	for _, a := range elems {
		s, ok := l.scalar(a)
		if !ok {
			l.doubt("its entry is not written in a way ocluso knows")
			l.walk("", a)
			continue
		}
		switch {
		case strings.HasPrefix(s, "-"):
			l.leaf("", s)
		case (flag == "e" || flag == "env") && envNameRe.MatchString(s):
			if secretName(s) && child(env, s) == nil { // docker run -e NAME
				l.fromApp(s)
			}
		default:
			l.leaf(flag, s)
		}
		flag = ""
		if m := mcpFlagRe.FindStringSubmatch(s); m != nil {
			flag = m[1]
		}
	}
}

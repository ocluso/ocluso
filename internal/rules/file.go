package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// FileName is the user's rules file in ocluso's config folder.
const FileName = "rules.toml"

// Example is what `ocluso rules init` writes.
const Example = `# What keys may do. ocluso rules test -- gh secret set X shows what would happen.
# Classes: read, write, admin (secrets, releases, workflows, permissions,
# deletes), unknown (what ocluso can't sort). Decisions: allow, notify,
# touch-id, touch-id 15m, touch-id each, approve, deny. The strictest wins.

# Record what would happen and change nothing. This version only watches.
watch = true

[key.GITHUB_TOKEN]
read    = "allow"
write   = "touch-id 15m"
admin   = "touch-id each"
unknown = "touch-id each"

[key.GITHUB_TOKEN.agents]     # stricter for AI agents
write = "deny"

[key.GITHUB_TOKEN.ssh]        # stricter over SSH
read = "touch-id each"

# [[key.GITHUB_TOKEN.rule]]
# command = "gh release *"
# do      = "deny"
`

// Parse reads a rules file. Anything it doesn't know is an error, with its
// line: a limit someone wrote down and ocluso skipped would be a limit that
// isn't there.
func Parse(src, source, home string) (*Set, error) {
	p := &parser{set: &Set{Source: source, Watch: true}, home: home, byLabel: map[string]*KeyRules{}, seen: map[string]bool{}}
	for i, raw := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		if err := p.line(raw); err != nil {
			return nil, fmt.Errorf("%s, line %d: %w", source, i+1, err)
		}
	}
	if err := p.endRule(); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return p.set, nil
}

// Load reads the file at path. A missing file is no rules: nil, nil.
func Load(path, home string) (*Set, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) > 1<<20 {
		return nil, fmt.Errorf("%s is larger than 1 MB", path)
	}
	return Parse(string(b), filepath.Base(path), home)
}

type parser struct {
	set     *Set
	home    string
	table   []string  // the current [table]
	key     *KeyRules // its key
	part    string    // "", "agents", "ssh" or "rule"
	rule    *Rule
	ruleAt  string
	byLabel map[string]*KeyRules
	seen    map[string]bool // keys set in the current table
}

func (p *parser) line(raw string) error {
	s := strings.TrimSpace(stripComment(raw))
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, "[") {
		return p.header(s)
	}
	k, v, ok := strings.Cut(s, "=")
	if !ok {
		return fmt.Errorf("expected name = value or a [table]")
	}
	name, err := unquote(strings.TrimSpace(k))
	if err != nil {
		return err
	}
	if p.seen[name] {
		return fmt.Errorf("%s is set twice", name)
	}
	p.seen[name] = true
	return p.assign(name, strings.TrimSpace(v))
}

func (p *parser) header(s string) error {
	list := strings.HasPrefix(s, "[[")
	inner := strings.TrimPrefix(s, "[")
	if list {
		inner = strings.TrimPrefix(inner, "[")
		if !strings.HasSuffix(inner, "]]") {
			return fmt.Errorf("a [[table]] ends with ]]")
		}
		inner = strings.TrimSuffix(inner, "]]")
	} else {
		if !strings.HasSuffix(inner, "]") {
			return fmt.Errorf("a [table] ends with ]")
		}
		inner = strings.TrimSuffix(inner, "]")
	}
	parts, err := splitKey(inner)
	if err != nil {
		return err
	}
	if err := p.endRule(); err != nil {
		return err
	}
	p.seen = map[string]bool{}
	if len(parts) < 2 || parts[0] != "key" && parts[0] != "provider" {
		return fmt.Errorf("unknown table [%s]: tables are [key.NAME] or [provider.NAME], with .agents, .ssh or [[….rule]]", inner)
	}
	kr := p.keyRules(parts[0] == "provider", parts[1])
	p.key, p.table, p.part = kr, parts, ""
	switch {
	case len(parts) == 2 && !list:
		if kr.Class != nil && p.byLabel[kr.Label()+"#own"] != nil {
			return fmt.Errorf("[%s] appears twice", inner)
		}
		p.byLabel[kr.Label()+"#own"] = kr
		if kr.Class == nil {
			kr.Class = map[Class]Decision{}
		}
	case len(parts) == 3 && !list && (parts[2] == "agents" || parts[2] == "ssh"):
		p.part = parts[2]
		if p.part == "agents" && kr.Agents != nil || p.part == "ssh" && kr.Remote != nil {
			return fmt.Errorf("[%s] appears twice", inner)
		}
		if p.part == "agents" {
			kr.Agents = map[Class]Decision{}
		} else {
			kr.Remote = map[Class]Decision{}
		}
	case len(parts) == 3 && list && parts[2] == "rule":
		p.part, p.rule, p.ruleAt = "rule", &Rule{}, "[["+inner+"]]"
	case len(parts) == 3 && parts[2] == "rule":
		return fmt.Errorf("rules are [[%s]], with two brackets: there can be several", inner)
	default:
		return fmt.Errorf("unknown table [%s]: under a key there are .agents, .ssh and [[….rule]]", inner)
	}
	return nil
}

func (p *parser) keyRules(provider bool, name string) *KeyRules {
	k := &KeyRules{Pattern: name, IsProvider: provider}
	if old := p.byLabel[k.Label()]; old != nil {
		return old
	}
	p.byLabel[k.Label()] = k
	p.set.Keys = append(p.set.Keys, k)
	return k
}

func (p *parser) assign(name, v string) error {
	if p.key == nil { // top level
		switch name {
		case "watch":
			b, err := parseBool(v)
			p.set.Watch = b
			return err
		case "version":
			if v != "1" {
				return fmt.Errorf("version %s: this ocluso knows version 1 only; update ocluso", v)
			}
			return nil
		}
		return fmt.Errorf("unknown setting %q at the top: watch and version are known", name)
	}
	s, err := parseString(v)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if p.part == "rule" {
		switch name {
		case "command":
			if len(strings.Fields(s)) == 0 {
				return fmt.Errorf("command is empty")
			}
			p.rule.Command = s
		case "do":
			d, err := ParseDecision(s)
			if err != nil {
				return err
			}
			p.rule.Do, p.seen["#do"] = d, true
		case "who":
			if s != "agents" && s != "people" && s != "ssh" {
				return fmt.Errorf("who = %q: say agents, people or ssh, or leave it out", s)
			}
			p.rule.Who = s
		case "folder":
			if strings.HasPrefix(s, "~/") && p.home != "" {
				s = filepath.Join(p.home, s[2:])
			}
			if !filepath.IsAbs(s) {
				return fmt.Errorf("folder %q: give a full path, or one starting with ~/", s)
			}
			p.rule.Folder = filepath.Clean(s)
		case "request":
			return fmt.Errorf("request rules are checked by ocluso's gateway, which this version doesn't have yet. Use command for now")
		default:
			return fmt.Errorf("unknown setting %q in a rule: command, do, who and folder are known", name)
		}
		return nil
	}
	c, ok := ParseClass(name)
	if !ok {
		return fmt.Errorf("unknown setting %q: read, write, admin and unknown are known", name)
	}
	d, err := ParseDecision(s)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	switch p.part {
	case "agents":
		p.key.Agents[c] = d
	case "ssh":
		p.key.Remote[c] = d
	default:
		p.key.Class[c] = d
	}
	return nil
}

func (p *parser) endRule() error {
	if p.rule == nil {
		return nil
	}
	r := p.rule
	p.rule = nil
	if r.Command == "" || !p.seen["#do"] {
		return fmt.Errorf("%s needs both command and do", p.ruleAt)
	}
	p.key.Rules = append(p.key.Rules, *r)
	return nil
}

// stripComment drops a # comment that isn't inside quotes.
func stripComment(s string) string {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0 && c == '\\' && q == '"':
			i++
		case q != 0 && c == q:
			q = 0
		case q == 0 && (c == '"' || c == '\''):
			q = c
		case q == 0 && c == '#':
			return s[:i]
		}
	}
	return s
}

// splitKey splits a.b."c.d" into its parts.
func splitKey(s string) ([]string, error) {
	var parts []string
	s = strings.TrimSpace(s)
	for s != "" {
		var part string
		if s[0] == '"' || s[0] == '\'' {
			end := strings.IndexByte(s[1:], s[0])
			if end < 0 {
				return nil, fmt.Errorf("a quote isn't closed")
			}
			part, s = s[1:end+1], strings.TrimSpace(s[end+2:])
		} else {
			end := strings.IndexByte(s, '.')
			if end < 0 {
				end = len(s)
			}
			part, s = strings.TrimSpace(s[:end]), s[end:]
			if !bare(part) {
				return nil, fmt.Errorf("%q needs quotes", part)
			}
		}
		if part == "" {
			return nil, fmt.Errorf("an empty name")
		}
		parts = append(parts, part)
		if s != "" {
			if s[0] != '.' {
				return nil, fmt.Errorf("names are separated by dots")
			}
			s = strings.TrimSpace(s[1:])
			if s == "" {
				return nil, fmt.Errorf("a name ends with a dot")
			}
		}
	}
	return parts, nil
}

func bare(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func unquote(k string) (string, error) {
	parts, err := splitKey(k)
	if err != nil {
		return "", err
	}
	if len(parts) != 1 {
		return "", fmt.Errorf("%s: dotted names aren't used here; write a [table]", k)
	}
	return parts[0], nil
}

func parseString(v string) (string, error) {
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1], nil
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		s, err := strconv.Unquote(v)
		if err != nil {
			return "", fmt.Errorf("can't read %s", v)
		}
		return s, nil
	}
	return "", fmt.Errorf("expected a value in quotes, like \"allow\"")
}

func parseBool(v string) (bool, error) {
	switch v {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("expected true or false")
}

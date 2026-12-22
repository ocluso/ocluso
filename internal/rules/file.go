package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/keyformat"
)

// FileName is the user's rules file in ocluso's config folder.
const FileName = "rules.toml"

// Example is what `ocluso rules init` writes.
const Example = `# What keys may do. ocluso rules test -- gh secret set X shows what would happen.
# Classes: read, write, admin (secrets, releases, workflows, permissions,
# deletes), unknown (what ocluso can't sort). Decisions: allow, notify,
# touch-id, touch-id 15m, touch-id each, approve, deny. The strictest wins.

# Record what would happen and change nothing. Set false to act on the rules,
# then sign them: ocluso rules apply.
watch = true

# An AI agent's conversation that reaches the keys of another project than the
# one it started in: "ask" (Touch ID, the default), "refuse" or "off".
# project = "ask"

[key.GITHUB_TOKEN]
read    = "allow"
write   = "touch-id 15m"
admin   = "touch-id each"
unknown = "touch-id each"

[key.GITHUB_TOKEN.agents]     # stricter for AI agents
write = "deny"

[key.GITHUB_TOKEN.ssh]        # stricter over SSH
read = "touch-id each"

# [key.GITHUB_TOKEN.agents.codex]  # stricter still for one of them
# read = "touch-id 15m"

# [key.GITHUB_TOKEN.nobody]     # cron, launchd: no terminal and no app behind it
# write = "deny"

# [[key.GITHUB_TOKEN.rule]]
# command = "gh release *"
# do      = "deny"

# [[rule]]                     # at set times, in this Mac's time zone
# keys     = ["GITHUB_TOKEN"]
# class    = "admin"
# when     = "2026-12-22..2027-01-04"
# decision = "deny"

# A rule or a table with enabled = false is off: it stays here and counts for
# nothing.

# [[rule]]                     # an agent that clones many repos at once
# who      = "agents"
# action   = "clone"
# rate     = "5 repos / 10m"
# decision = "deny"
# then     = "pause"

# Key formats of your own, found and masked like the ones ocluso knows (by
# commit-check, report, cleanup and in what ocluso logs). The shape of a
# Gitleaks rule, which can be copied in. Every key must start with fixed text
# of at least 3 characters: the regex's start, or prefix. They only add, so
# they count without ocluso rules apply. Try them: ocluso formats test FILE
# [[format]]
# id          = "acme-deploy"
# description = "Acme deploy token"
# regex       = '''acme_dep_[A-Za-z0-9]{32}'''
# keywords    = ["acme_dep_"]   # optional: the line must hold one
# entropy     = 3.5             # optional: the key must be more random than this
# Also optional: secretGroup, the regex group that is the key, and prefix.
`

// agentsKnown says which names of agents a rule can have. Any other would be a
// rule that never holds.
const agentsKnown = "Agents are claude-code, codex, cursor, gemini-cli, copilot and the others ocluso recognises, or mcp:NAME for a program that only gives its name over MCP, as ocluso log shows it"

// Parse reads a rules file. Anything it doesn't know is an error, with its
// line: a limit someone wrote down and ocluso skipped would be a limit that
// isn't there.
func Parse(src, source, home string) (*Set, error) {
	p := &parser{set: &Set{Source: source, Watch: true}, home: home, seen: map[string]bool{}}
	for i, raw := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		p.at = i + 1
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
	set    *Set
	home   string
	at     int       // the line being read
	key    *KeyRules // the current table's key, nil at the top and in a [[rule]] there
	table  *Table    // the current table of decisions, or
	rule   *Rule     // the current rule
	ruleAt string
	entry  *Entry          // the current table's place in the file
	seen   map[string]bool // keys set in the current table
	format *keyformat.Format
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
	if p.entry != nil {
		p.entry.End = p.at
	}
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
	p.key, p.table, p.rule, p.format = nil, nil, nil, nil
	if len(parts) == 1 && (parts[0] == "format" || parts[0] == "formats" || parts[0] == "rules") {
		if !list || parts[0] != "format" {
			return fmt.Errorf("key formats are [[format]], with two brackets: there can be several (Gitleaks calls them [[rules]])")
		}
		p.entry = nil
		p.set.Formats = append(p.set.Formats, keyformat.Format{Source: keyformat.Yours, From: p.set.Source, Line: p.at})
		p.format = &p.set.Formats[len(p.set.Formats)-1]
		return nil
	}
	if len(parts) > 1 && (parts[0] == "format" || parts[0] == "rules") {
		return fmt.Errorf("[%s]: Gitleaks' allowlists and other tables under a rule aren't used here; a [[format]] has id, description, regex, keywords, entropy, secretGroup and prefix", inner)
	}
	p.entry = &Entry{Name: strings.Join(quoteAll(parts), "."), Line: p.at, End: p.at}
	if len(parts) == 1 && parts[0] == "rule" {
		if !list {
			return fmt.Errorf("rules are [[rule]], with two brackets: there can be several")
		}
		p.rule, p.ruleAt = &Rule{Top: true, Index: len(p.set.Rules) + 1}, "[[rule]] number "+fmt.Sprint(len(p.set.Rules)+1)
		p.set.Entries = append(p.set.Entries, p.entry)
		return nil
	}
	if len(parts) < 2 || parts[0] != "key" && parts[0] != "provider" {
		return fmt.Errorf("unknown table [%s]: tables are [[rule]], [[format]], [key.NAME] or [provider.NAME], with .agents, .agents.NAME, .ssh, .nobody or [[….rule]]", inner)
	}
	kr := p.keyRules(parts[0] == "provider", parts[1])
	p.key, p.entry.Key = kr, kr
	who, decisions := "", len(parts) == 2 && !list
	switch {
	case list || len(parts) < 3:
	case len(parts) == 3 && (parts[2] == "agents" || parts[2] == "ssh" || parts[2] == "nobody"):
		who, decisions = parts[2], true
	case len(parts) == 4 && parts[2] == "agents":
		name, ok := agent.Canonical(parts[3])
		if !ok {
			return fmt.Errorf("[%s]: %q isn't an agent ocluso knows: %s", inner, parts[3], agentsKnown)
		}
		who, decisions = name, true
	}
	switch {
	case decisions:
		if kr.Table(who) != nil {
			return fmt.Errorf("[%s] appears twice", inner)
		}
		p.table = &Table{Who: who, Class: map[Class]Decision{}}
		p.entry.Table = p.table
		kr.Tables = append(kr.Tables, p.table)
	case len(parts) == 3 && list && parts[2] == "rule":
		p.rule, p.ruleAt = &Rule{Index: len(kr.Rules) + 1}, "[["+inner+"]]"
	case len(parts) == 3 && parts[2] == "rule":
		return fmt.Errorf("rules are [[%s]], with two brackets: there can be several", inner)
	default:
		return fmt.Errorf("unknown table [%s]: under a key there are .agents, .agents.NAME, .ssh, .nobody and [[….rule]]", inner)
	}
	p.set.Entries = append(p.set.Entries, p.entry)
	return nil
}

func (p *parser) keyRules(provider bool, name string) *KeyRules {
	k := &KeyRules{Pattern: name, IsProvider: provider}
	for _, old := range p.set.Keys {
		if old.Label() == k.Label() {
			return old
		}
	}
	p.set.Keys = append(p.set.Keys, k)
	return k
}

func (p *parser) assign(name, v string) error {
	if p.format != nil {
		return p.formatSetting(name, v)
	}
	if p.entry != nil && name == "enabled" {
		on, err := parseBool(v)
		if err != nil {
			return fmt.Errorf("enabled: %w", err)
		}
		p.entry.Switch = p.at
		if p.rule != nil {
			p.rule.Off = !on
		} else {
			p.table.Off = !on
		}
		return nil
	}
	if p.rule != nil {
		return p.ruleSetting(name, v)
	}
	if p.table == nil { // top level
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
		case "project":
			x, err := parseString(v)
			if err != nil {
				return fmt.Errorf("project: %w", err)
			}
			if _, ok := projectModes[x]; !ok {
				return fmt.Errorf("project = %q: say ask, refuse or off", x)
			}
			p.set.Project = x
			return nil
		}
		return fmt.Errorf("unknown setting %q at the top: watch, project and version are known", name)
	}
	s, err := parseString(v)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	c, ok := ParseClass(name)
	if !ok {
		return fmt.Errorf("unknown setting %q: read, write, admin, unknown and enabled are known", name)
	}
	d, err := ParseDecision(s)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	p.table.Class[c] = d
	return nil
}

func (p *parser) ruleSetting(name, v string) error {
	r := p.rule
	if name == "keys" || name == "class" || name == "when" {
		list, err := parseStrings(v)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		switch name {
		case "keys":
			if !r.Top {
				return fmt.Errorf("keys goes in a [[rule]] at the top; this table is about %s already", p.key.Label())
			}
			for _, k := range list {
				if strings.TrimSpace(k) == "" {
					return fmt.Errorf("keys: an empty name")
				}
			}
			r.Keys = list
		case "class":
			for _, c := range list {
				x, ok := ParseClass(c)
				if !ok {
					return fmt.Errorf("class %q: say read, write, admin or unknown", c)
				}
				r.Classes = append(r.Classes, x)
			}
		case "when":
			w, err := ParseWhen(list)
			if err != nil {
				return err
			}
			r.When = w
		}
		return nil
	}
	s, err := parseString(v)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	switch name {
	case "command":
		if len(strings.Fields(s)) == 0 {
			return fmt.Errorf("command is empty")
		}
		r.Command = s
	case "do", "decision":
		if p.seen["#do"] {
			return fmt.Errorf("do and decision are the same; give one")
		}
		d, err := ParseDecision(s)
		if err != nil {
			return err
		}
		r.Do, p.seen["#do"] = d, true
	case "who":
		who, ok := ParseWho(s)
		if !ok {
			return fmt.Errorf("who = %q: say agents, people, ssh, nobody or one agent's name, or leave it out. %s", s, agentsKnown)
		}
		r.Who = who
	case "folder":
		if strings.HasPrefix(s, "~/") && p.home != "" {
			s = filepath.Join(p.home, s[2:])
		}
		if !filepath.IsAbs(s) {
			return fmt.Errorf("folder %q: give a full path, or one starting with ~/", s)
		}
		r.Folder = filepath.Clean(s)
	case "provider":
		if !r.Top {
			return fmt.Errorf("provider goes in a [[rule]] at the top")
		}
		r.Provider = strings.ToLower(s)
	case "action":
		if !slices.Contains(actionNames, s) {
			return errNoAction
		}
		r.Action = s
	case "tz":
		z, err := NamedZone(s)
		if err != nil {
			return err
		}
		r.TZ = &z
	case "rate":
		x, err := ParseRate(s)
		if err != nil {
			return err
		}
		r.Rate = x
	case "then":
		if s != "pause" && s != "notify" {
			return fmt.Errorf("then = %q: say pause or notify", s)
		}
		r.Then = s
	case "request":
		return fmt.Errorf("request rules are checked by ocluso's gateway, which this version doesn't have yet. Use command for now")
	default:
		known := "command, class, action, who, folder, when, tz, rate, decision, then and enabled are known"
		if r.Top {
			known = "keys, provider, " + known
		}
		return fmt.Errorf("unknown setting %q in a rule: %s", name, known)
	}
	return nil
}

// formatSetting reads a line of a [[format]]. The names are Gitleaks' own, so
// that a rule can be copied from a .gitleaks.toml.
func (p *parser) formatSetting(name, v string) error {
	f := p.format
	var err error
	switch name {
	case "id", "description", "name", "regex", "prefix":
		var s string
		if s, err = parseString(v); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		*map[string]*string{"id": &f.ID, "description": &f.Description, "name": &f.Name, "regex": &f.Regex, "prefix": &f.Prefix}[name] = s
	case "keywords", "tags":
		var l []string
		if l, err = parseStrings(v); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if name == "keywords" {
			f.Keywords = l
		} else {
			f.Tags = l
		}
	case "entropy":
		if f.Entropy, err = strconv.ParseFloat(v, 64); err != nil {
			return fmt.Errorf("entropy: expected a number, like 3.5")
		}
	case "secretGroup":
		if f.SecretGroup, err = strconv.Atoi(v); err != nil {
			return fmt.Errorf("secretGroup: expected a whole number, like 1")
		}
	case "path", "allowlist", "allowlists", "skipReport":
		return fmt.Errorf("%s: this Gitleaks setting isn't used here; take it out. A [[format]] has id, description, regex, keywords, entropy, secretGroup and prefix", name)
	default:
		return fmt.Errorf("unknown setting %q in a [[format]]: id, description, regex, keywords, entropy, secretGroup and prefix are known", name)
	}
	return nil
}

func (p *parser) endRule() error {
	if p.rule == nil {
		return nil
	}
	r := p.rule
	p.rule = nil
	switch {
	case !p.seen["#do"]:
		return fmt.Errorf("%s needs a decision (do = \"deny\", or decision = …)", p.ruleAt)
	case r.Command == "" && len(r.Classes) == 0 && r.Action == "" && r.When == nil && r.Rate == nil && (r.Top || r.Who == "" && r.Folder == ""):
		return fmt.Errorf("%s needs a condition: command, class, action, when or rate", p.ruleAt)
	case r.Top && len(r.Keys) == 0 && r.Provider == "" && r.Who == "" && r.Folder == "" && r.Action == "" && r.Rate == nil && r.Command == "":
		return fmt.Errorf("%s would hold for every key, for everyone: say keys, provider, who or folder", p.ruleAt)
	case r.TZ != nil && r.When == nil:
		return fmt.Errorf("%s: tz goes with when", p.ruleAt)
	case r.Then == "pause" && !r.AgentsOnly():
		return fmt.Errorf("%s: then = \"pause\" pauses an AI agent's conversation, so it needs who = \"agents\" or one agent's name", p.ruleAt)
	case r.Rate != nil && r.Rate.Repos && r.Action != "clone":
		return fmt.Errorf("%s: a rate of repos counts clones and fetches, so it needs action = \"clone\"", p.ruleAt)
	}
	p.entry.Rule = r
	if r.Top {
		p.set.Rules = append(p.set.Rules, *r)
	} else {
		p.key.Rules = append(p.key.Rules, *r)
	}
	return nil
}

// stripComment drops a # comment that isn't inside quotes.
func stripComment(s string) string {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if q == 0 && strings.HasPrefix(s[i:], "'''") { // a regex, as Gitleaks writes it
			end := strings.Index(s[i+3:], "'''")
			if end < 0 {
				return s
			}
			i += end + 5
			continue
		}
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

func quoteAll(parts []string) []string {
	out := make([]string, len(parts))
	for i, s := range parts {
		out[i] = quoteKey(s)
	}
	return out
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
	if strings.HasPrefix(v, "'''") || strings.HasPrefix(v, `"""`) {
		q := v[:3]
		if len(v) < 6 || !strings.HasSuffix(v, q) || strings.Contains(v[3:len(v)-3], q) {
			return "", fmt.Errorf("a %s string starts and ends on the same line here", q)
		}
		if q == `"""` {
			return "", fmt.Errorf(`use '''…''' for text with quotes in it, as Gitleaks does`)
		}
		return v[3 : len(v)-3], nil
	}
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

// parseStrings reads a string, or a list of them on one line: ["a", "b"].
func parseStrings(v string) ([]string, error) {
	if !strings.HasPrefix(v, "[") {
		s, err := parseString(v)
		if err != nil {
			return nil, err
		}
		return []string{s}, nil
	}
	if !strings.HasSuffix(v, "]") {
		return nil, fmt.Errorf("a list ends with ] on the same line")
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	var out []string
	for inner != "" {
		if inner[0] != '"' && inner[0] != '\'' {
			return nil, fmt.Errorf("expected values in quotes, like [\"a\", \"b\"]")
		}
		end := strings.IndexByte(inner[1:], inner[0])
		if end < 0 {
			return nil, fmt.Errorf("a quote isn't closed")
		}
		s, err := parseString(inner[:end+2])
		if err != nil {
			return nil, err
		}
		out = append(out, s)
		inner = strings.TrimSpace(inner[end+2:])
		if inner != "" {
			if inner[0] != ',' {
				return nil, fmt.Errorf("values in a list are separated by commas")
			}
			inner = strings.TrimSpace(inner[1:])
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the list is empty")
	}
	return out, nil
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

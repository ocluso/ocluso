// Package rules decides what a key may do: `gh pr list` goes through, `gh
// secret set` asks for Touch ID, an AI agent may read but not push.
//
// A command is first sorted into a class (read, write, admin, or unknown when
// ocluso can't tell), then the user's rules for the key and that class give a
// decision. Several rules can match; the strictest wins. A key without rules
// behaves as it always did.
//
// Classifying a command line is a guess. A program can do with a key whatever
// the key allows, whatever its command line said. The rules are one layer of
// four (RULES.md in the plan): later layers hand out a key cut down to the
// class and check every request at a gateway, so that a wrong guess fails
// closed.
package rules

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// Class is how much power an action needs.
type Class int

const (
	// None: the command doesn't use the key at all (gh version, git status).
	None Class = iota
	Read
	Write
	Admin
	// Unknown: ocluso can't tell. It gets the key's "unknown" setting.
	Unknown
)

var classNames = map[Class]string{None: "none", Read: "read", Write: "write", Admin: "admin", Unknown: "unknown"}

func (c Class) String() string { return classNames[c] }

// ParseClass reads read, write, admin or unknown.
func ParseClass(s string) (Class, bool) {
	for c, n := range classNames {
		if n == s && c != None {
			return c, true
		}
	}
	return None, false
}

// Kind is what happens, from the weakest to the strictest.
type Kind int

const (
	Allow Kind = iota
	// Notify allows, and tells the user in an alert.
	Notify
	// TouchID asks once for a while (Decision.Window).
	TouchID
	// TouchIDEach asks every time.
	TouchIDEach
	// Approve asks the company's approval server (docs/APPROVALS.md).
	Approve
	Deny
)

var kindNames = []string{"allow", "notify", "touch-id", "touch-id each", "approve", "deny"}

// The window of a "touch-id" decision without one, and its bounds. Like
// `ocluso lock`'s, but shorter by default: a rule is about power, not a folder.
const (
	DefaultWindow = 15 * time.Minute
	MinWindow     = time.Minute
	MaxWindow     = 12 * time.Hour
)

// Decision is what a rule says.
type Decision struct {
	Kind   Kind
	Window time.Duration // for TouchID only
}

func (d Decision) String() string {
	if d.Kind == TouchID {
		return "touch-id " + shortDur(d.Window)
	}
	return kindNames[d.Kind]
}

func shortDur(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	return fmt.Sprintf("%dm", d/time.Minute)
}

// Stricter reports whether d gives less than e. A shorter Touch ID window is
// stricter than a longer one.
func (d Decision) Stricter(e Decision) bool {
	if d.Kind != e.Kind {
		return d.Kind > e.Kind
	}
	return d.Kind == TouchID && d.Window < e.Window
}

// Asks reports whether a person must say yes first.
func (d Decision) Asks() bool { return d.Kind >= TouchID && d.Kind <= Approve }

// ParseDecision reads allow, notify, touch-id, touch-id 15m, touch-id each,
// approve or deny.
func ParseDecision(s string) (Decision, error) {
	f := strings.Fields(strings.ToLower(s))
	if len(f) == 0 {
		return Decision{}, fmt.Errorf("empty decision")
	}
	switch {
	case len(f) == 1 && f[0] == "allow":
		return Decision{Kind: Allow}, nil
	case len(f) == 1 && f[0] == "notify":
		return Decision{Kind: Notify}, nil
	case len(f) == 1 && f[0] == "approve":
		return Decision{Kind: Approve}, nil
	case len(f) == 1 && f[0] == "deny":
		return Decision{Kind: Deny}, nil
	case f[0] == "touch-id" && len(f) == 1:
		return Decision{Kind: TouchID, Window: DefaultWindow}, nil
	case f[0] == "touch-id" && len(f) == 2 && f[1] == "each":
		return Decision{Kind: TouchIDEach}, nil
	case f[0] == "touch-id" && len(f) == 2:
		w, err := time.ParseDuration(f[1])
		if err != nil || w < MinWindow || w > MaxWindow {
			return Decision{}, fmt.Errorf("%q: the time after touch-id is like 15m or 1h, from %s to %s, or \"each\"", s, shortDur(MinWindow), shortDur(MaxWindow))
		}
		if w%time.Minute != 0 {
			return Decision{}, fmt.Errorf("%q: whole minutes only", s)
		}
		return Decision{Kind: TouchID, Window: w}, nil
	}
	return Decision{}, fmt.Errorf("%q: say allow, notify, touch-id, touch-id 15m, touch-id each, approve or deny", s)
}

// Who is asking.
type Who struct {
	// Agent is the AI agent's name (claude-code, codex…), "" for a person.
	Agent string
	// Remote: over SSH, or with nobody at the Mac. Touch ID can't be asked
	// there, so a decision that asks becomes a refusal.
	Remote bool
}

func (w Who) String() string {
	var p []string
	if w.Agent != "" {
		p = append(p, "AI agent "+w.Agent)
	} else {
		p = append(p, "a person")
	}
	if w.Remote {
		p = append(p, "over SSH")
	}
	return strings.Join(p, ", ")
}

// Use is one use of a key: which key, for what, by whom, where.
type Use struct {
	Key      string
	Provider string
	Action   Action
	Who      Who
	Folder   string // the folder the command runs in
}

// Result is the decision for a Use, with the rules that made it.
type Result struct {
	Decision Decision
	// Ruled: at least one table of rules covers the key. Without, nothing
	// changes for it.
	Ruled bool
	// Because names the rules that gave Decision, as "rules.toml: key.GITHUB_TOKEN.admin".
	Because []string
	// Watch: only record the decision; don't ask or refuse.
	Watch bool
	// RemoteRefused: the decision asks, and nobody can be asked.
	RemoteRefused bool
}

// Decide works out the decision for u from every set of rules. Sets from the
// company come first in sets; all of them count, and the strictest decision
// wins, so a user's file can't loosen a company's.
func Decide(sets []*Set, u Use) Result {
	r := Result{Watch: true}
	var best *Decision
	consider := func(d Decision, why string) {
		switch {
		case best == nil || d.Stricter(*best):
			dd := d
			best, r.Because = &dd, []string{why}
		case !best.Stricter(d) && !d.Stricter(*best):
			r.Because = append(r.Because, why)
		}
	}
	for _, s := range sets {
		if s == nil {
			continue
		}
		if !s.Watch {
			r.Watch = false
		}
		for _, k := range s.Keys {
			if !k.Covers(u.Key, u.Provider) {
				continue
			}
			r.Ruled = true
			src := s.Source + ": " + k.Label()
			c := u.Action.Class
			if c == None {
				continue
			}
			if d, ok := k.Class[c]; ok {
				consider(d, src+"."+c.String())
			}
			if u.Who.Agent != "" {
				if d, ok := k.Agents[c]; ok {
					consider(d, src+".agents."+c.String())
				}
			}
			if u.Who.Remote {
				if d, ok := k.Remote[c]; ok {
					consider(d, src+".ssh."+c.String())
				}
			}
			for i, x := range k.Rules {
				if x.Matches(u) {
					consider(x.Do, fmt.Sprintf("%s.rule[%d] (%s)", src, i+1, x.Command))
				}
			}
			// What no pack recognises asks every time, unless the user said otherwise.
			if c == Unknown {
				if _, set := k.Class[Unknown]; !set {
					consider(Decision{Kind: TouchIDEach}, src+" (unknown actions ask every time unless \"unknown\" says otherwise)")
				}
			}
		}
	}
	switch {
	case !r.Ruled || u.Action.Class == None:
		r.Decision = Decision{Kind: Allow}
	case best == nil:
		r.Decision = Decision{Kind: Allow}
		r.Because = []string{"no rule for " + u.Action.Class.String() + " actions"}
	default:
		r.Decision = *best
	}
	if r.Decision.Asks() && u.Who.Remote {
		r.RemoteRefused = true
	}
	return r
}

// Set is one file of rules: the user's, or the company's.
type Set struct {
	Source string // where it came from, for messages
	// Watch: record what would happen, change nothing.
	Watch bool
	Keys  []*KeyRules
}

// KeyRules are the rules of one table: [key.NAME] or [provider.NAME].
type KeyRules struct {
	Pattern    string // a key name with * as wildcard
	IsProvider bool   // Pattern names a provider (github), not a key
	Class      map[Class]Decision
	Agents     map[Class]Decision // stricter settings for AI agents
	Remote     map[Class]Decision // stricter settings over SSH
	Rules      []Rule
}

// Label is the table's name as written.
func (k *KeyRules) Label() string {
	if k.IsProvider {
		return "provider." + k.Pattern
	}
	return "key." + quoteKey(k.Pattern)
}

// Covers reports whether the table is about the key.
func (k *KeyRules) Covers(name, provider string) bool {
	if k.IsProvider {
		return provider != "" && strings.EqualFold(k.Pattern, provider)
	}
	ok, _ := path.Match(strings.ToLower(k.Pattern), strings.ToLower(name))
	return ok
}

// Rule is one [[key.NAME.rule]]: a command pattern and what to do.
type Rule struct {
	Command string   // words, * matching a word or (last) the rest: "gh release *"
	Do      Decision // what to do
	Who     string   // "" for anyone, or "agents", "people", "ssh"
	Folder  string   // "" for anywhere, or a folder and what is under it
}

// Matches reports whether the rule is about u.
func (x Rule) Matches(u Use) bool {
	switch x.Who {
	case "agents":
		if u.Who.Agent == "" {
			return false
		}
	case "people":
		if u.Who.Agent != "" {
			return false
		}
	case "ssh":
		if !u.Who.Remote {
			return false
		}
	}
	if x.Folder != "" && !under(u.Folder, x.Folder) {
		return false
	}
	return MatchCommand(x.Command, u.Action.Program, u.Action.Args)
}

func under(dir, top string) bool {
	dir, top = path.Clean(dir), path.Clean(top)
	return dir == top || strings.HasPrefix(dir, strings.TrimSuffix(top, "/")+"/")
}

// MatchCommand matches a pattern of words against a command. Each word of the
// pattern matches one word of the command (with * and ? as in file names);
// a last "*" alone matches all the words left, or none. Flags in the command
// are skipped, so "gh secret set" matches "gh -R o/r secret set X".
func MatchCommand(pattern, program string, args []string) bool {
	pw := strings.Fields(pattern)
	if len(pw) == 0 {
		return false
	}
	words := append([]string{program}, positional(program, args)...)
	for i, p := range pw {
		if p == "*" && i == len(pw)-1 {
			return true
		}
		if i >= len(words) {
			return false
		}
		if ok, _ := path.Match(p, words[i]); !ok {
			return false
		}
	}
	return len(words) == len(pw)
}

// positional drops flags. A flag's value can't be told from a word without
// knowing the program, so "-R o/r" stays as "o/r": that is why patterns end in
// "*" and packs classify by program.
func positional(program string, args []string) []string {
	vf := valueFlags[program]
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return append(out, args[i+1:]...)
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			if !strings.Contains(a, "=") && vf[a] && i+1 < len(args) {
				i++
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

// valueFlags lists, per program, the flags that take the next word as their
// value, so that it isn't read as a command word. "-f" is a field in gh and
// force in git.
var valueFlags = map[string]map[string]bool{
	"gh": set("-R", "--repo", "--hostname", "-X", "--method", "-f", "-F", "--field", "--raw-field", "-H", "--header",
		"--input", "-q", "--jq", "-t", "--template", "-b", "--body", "--title", "-l", "--label", "-a", "--assignee",
		"-B", "--base", "--head", "-e", "--env", "-o", "--org", "--json", "-L", "--limit", "-s", "--state", "--body-file",
		"-n", "--name", "-u", "--user", "-w", "--workflow", "-r", "--ref", "-c", "--commit", "--notes", "--notes-file",
		"--target", "-p", "--project", "-m", "--milestone", "--visibility", "--description", "--homepage"),
	"git": set("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env",
		"-o", "--push-option", "--repo", "--receive-pack", "--exec", "--upload-pack", "--depth", "-b", "--branch",
		"--origin", "--reference", "--separate-git-dir", "--shallow-since", "--shallow-exclude", "-j", "--jobs", "--filter"),
}

func set(s ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range s {
		m[x] = true
	}
	return m
}

func quoteKey(s string) string {
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return fmt.Sprintf("%q", s)
		}
	}
	return s
}

// Explain lists the rules that cover a key, one line each, for `ocluso rules explain`.
func Explain(sets []*Set, key, provider string) []string {
	var out []string
	for _, s := range sets {
		if s == nil {
			continue
		}
		for _, k := range s.Keys {
			if !k.Covers(key, provider) {
				continue
			}
			src := s.Source + ": [" + k.Label() + "]"
			for _, part := range []struct {
				name string
				m    map[Class]Decision
			}{{"", k.Class}, {"agents ", k.Agents}, {"ssh ", k.Remote}} {
				var cs []Class
				for c := range part.m {
					cs = append(cs, c)
				}
				sort.Slice(cs, func(i, j int) bool { return cs[i] < cs[j] })
				for _, c := range cs {
					out = append(out, fmt.Sprintf("%s %s%s = %s", src, part.name, c, part.m[c]))
				}
			}
			for _, x := range k.Rules {
				who := ""
				if x.Who != "" {
					who = ", only " + x.Who
				}
				if x.Folder != "" {
					who += ", in " + x.Folder
				}
				out = append(out, fmt.Sprintf("%s rule %q = %s%s", src, x.Command, x.Do, who))
			}
		}
	}
	return out
}

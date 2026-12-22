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
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/keyformat"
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
	// Tree is the agent the running programs show, which a variable can't
	// change, if there is one: a rule for it holds whatever Agent says.
	Tree string
	// Remote: over SSH. Touch ID can't be asked there, so a decision that asks
	// becomes a refusal.
	Remote bool
	// Nobody: started without a person: by launchd or cron, with no terminal
	// and no app behind it (agent.Attended).
	Nobody bool
}

func (w Who) String() string {
	var p []string
	switch {
	case w.Agent != "":
		p = append(p, "AI agent "+w.Agent)
	case w.Nobody:
		p = append(p, "a background job")
	default:
		p = append(p, "a person")
	}
	if w.Remote {
		p = append(p, "over SSH")
	}
	if w.Nobody {
		p = append(p, "nobody at the Mac")
	}
	return strings.Join(p, ", ")
}

// ParseWho reads whom a rule is for: agents, people, ssh, nobody, or one
// agent's name.
func ParseWho(s string) (string, bool) {
	switch s {
	case "agents", "people", "ssh", "nobody":
		return s, true
	}
	return agent.Canonical(s)
}

// isAgent reports whether who, as ParseWho gives it, is one agent's name.
func isAgent(who string) bool {
	return who != "" && who != "agents" && who != "people" && who != "ssh" && who != "nobody"
}

// Is reports whether a rule or a table for who is about w.
func (w Who) Is(who string) bool {
	switch who {
	case "":
		return true
	case "agents":
		return w.Agent != ""
	case "people":
		return w.Agent == ""
	case "ssh":
		return w.Remote
	case "nobody":
		return w.Nobody
	}
	name, _ := agent.Canonical(w.Agent)
	return w.Agent != "" && name == who || w.Tree != "" && w.Tree == who
}

// Use is one use of a key: which key, for what, by whom, where, when.
type Use struct {
	Key      string
	Provider string
	Action   Action
	Who      Who
	Folder   string // the folder the command runs in
	// Now is when it happens; the zero time is time.Now.
	Now time.Time
	// Zone is the system's time zone (SystemZone). Nil: it can't be told, so
	// every rule with when holds (fail closed).
	Zone *Zone
	// Rate says whether a rule's rate is reached by this use, which it
	// counts. Nil: no rate is reached (rules test).
	Rate func(*Rule) bool
}

func (u Use) now() time.Time {
	if u.Now.IsZero() {
		return time.Now()
	}
	return u.Now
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
	// Then: what else to do, from every rule that holds: "pause" (the
	// conversation's keys), "notify" (an alert).
	Then []string
	// Rules are the [[rule]]s that gave Decision, for the refusal's sentence.
	Rules []*Rule
	// Timed: a rule with when holds, so the decision can change with time.
	Timed bool
	who   string // whom the table that gave Decision is for, for the refusal's sentence
}

// Decide works out the decision for u from every set of rules. Sets from the
// company come first in sets; all of them count, and the strictest decision
// wins, so a user's file can't loosen a company's.
func Decide(sets []*Set, u Use) Result {
	r := Result{Watch: true}
	var best *Decision
	consider := func(d Decision, why, who string, x *Rule) {
		switch {
		case best == nil || d.Stricter(*best):
			dd := d
			best, r.Because, r.Rules, r.who = &dd, []string{why}, nil, who
		case !best.Stricter(d) && !d.Stricter(*best):
			r.Because = append(r.Because, why)
		default:
			return
		}
		if x != nil {
			r.Rules = append(r.Rules, x)
		}
	}
	rule := func(x *Rule, why string) {
		if x.Off {
			return
		}
		if x.When != nil {
			r.Timed = true
		}
		if !x.holds(u) {
			return
		}
		r.Ruled = true
		consider(x.Do, why, x.Who, x)
		if x.Then != "" && !slices.Contains(r.Then, x.Then) {
			r.Then = append(r.Then, x.Then)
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
			if !k.on() || !k.Covers(u.Key, u.Provider) {
				continue
			}
			r.Ruled = true
			src := s.Source + ": " + k.Label()
			c := u.Action.Class
			if c == None {
				continue
			}
			for _, t := range k.Tables {
				if k.tableOff(t) != "" || !u.Who.Is(t.Who) {
					continue
				}
				if d, ok := t.Class[c]; ok {
					consider(d, src+t.suffix()+"."+c.String(), t.Who, nil)
				}
			}
			for i := range k.Rules {
				x := &k.Rules[i]
				rule(x, fmt.Sprintf("%s.rule[%d] (%s)", src, i+1, x.Summary()))
			}
			// What no pack recognises asks every time, unless the user said otherwise.
			if c == Unknown {
				if own := k.Table(""); own == nil || !own.sets(Unknown) {
					consider(Decision{Kind: TouchIDEach}, src+" (unknown actions ask every time unless \"unknown\" says otherwise)", "", nil)
				}
			}
		}
		if u.Action.Class == None {
			continue
		}
		for i := range s.Rules {
			x := &s.Rules[i]
			if x.coversKey(u.Key, u.Provider) {
				rule(x, fmt.Sprintf("%s: rule[%d] (%s)", s.Source, i+1, x.Summary()))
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
	// Rules are the [[rule]]s at the top: for any key they name, or every key.
	Rules []Rule
	// Project: what happens when an AI agent's conversation reaches the keys
	// of another project than the one it started in: "ask", "refuse" or
	// "off". "" leaves it to the other sets, or the default, ask.
	Project string
	// Entries are the file's tables in its order, with their place in it.
	Entries []*Entry
	// Formats are the user's own key formats ([[format]]): they only add to
	// what ocluso looks for, so they count whether the file was applied or not.
	Formats []keyformat.Format
}

var projectModes = map[string]int{"off": 0, "ask": 1, "refuse": 2}

// ProjectMode is the strictest project setting of the sets: ask unless one
// says otherwise, and an unsigned file can only make it stricter.
func ProjectMode(sets []*Set) string {
	mode, set := "ask", false
	for _, s := range sets {
		if s == nil || s.Project == "" {
			continue
		}
		if !set || projectModes[s.Project] > projectModes[mode] {
			mode, set = s.Project, true
		}
	}
	return mode
}

// KeyRules are the rules of one key or provider: [key.NAME] or
// [provider.NAME], and the tables under it.
type KeyRules struct {
	Pattern    string // a key name with * as wildcard
	IsProvider bool   // Pattern names a provider (github), not a key
	Tables     []*Table
	Rules      []Rule
}

// Table is one table of decisions by class: [key.NAME] for everyone, and
// stricter ones for some, like [key.NAME.agents].
type Table struct {
	Who   string // "" for everyone, "agents", one agent's name, "ssh" or "nobody"
	Class map[Class]Decision
	Off   bool // enabled = false
}

func (t *Table) sets(c Class) bool { _, ok := t.Class[c]; return ok }

// suffix is the table's name after its key's.
func (t *Table) suffix() string {
	switch {
	case t.Who == "":
		return ""
	case isAgent(t.Who):
		return ".agents." + quoteKey(t.Who)
	}
	return "." + t.Who
}

// Table is the key's table for who, nil if the file has none.
func (k *KeyRules) Table(who string) *Table {
	for _, t := range k.Tables {
		if t.Who == who {
			return t
		}
	}
	return nil
}

// off reports whether [key.NAME] says enabled = false, which turns off
// everything under that name too.
func (k *KeyRules) off() bool {
	own := k.Table("")
	return own != nil && own.Off
}

// tableOff names the table whose switch turns t off, "" if t is on: its own,
// or one it is under.
func (k *KeyRules) tableOff(t *Table) string {
	all := k.Table("agents")
	switch {
	case k.off():
		return k.Label()
	case t.Off:
		return k.Label() + t.suffix()
	case isAgent(t.Who) && all != nil && all.Off:
		return k.Label() + all.suffix()
	}
	return ""
}

// on reports whether any of the key's tables counts. If none does, the key
// behaves as if the file didn't have them.
func (k *KeyRules) on() bool {
	return !k.off() && (slices.ContainsFunc(k.Tables, func(t *Table) bool { return k.tableOff(t) == "" }) ||
		slices.ContainsFunc(k.Rules, func(x Rule) bool { return !x.Off }))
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

// Rule is one [[rule]], or one [[key.NAME.rule]]: conditions, and what to do
// when they all hold.
type Rule struct {
	Command string   // words, * matching a word or (last) the rest: "gh release *"
	Do      Decision // what to do
	Who     string   // "" for anyone, "agents", one agent's name, "people", "ssh" or "nobody"
	Folder  string   // "" for anywhere, or a folder and what is under it
	// Only at the top ([[rule]]): the keys, by name with *, and a provider.
	// Neither: every key.
	Top      bool
	Keys     []string
	Provider string
	Classes  []Class // only these classes; none: every class
	Action   string  // "clone" or "workflow" (see ActionOf)
	When     *When
	TZ       *Zone // the zone When is read in; nil: the system's
	Rate     *Rate
	Then     string // "pause" or "notify"
	Index    int    // its place in the file, from 1
	Off      bool   // enabled = false: written down, and not in force
}

// AgentsOnly reports whether the rule holds for AI agents, or one of them, and
// never for a person.
func (x *Rule) AgentsOnly() bool { return x.Who == "agents" || isAgent(x.Who) }

// Summary says the rule's conditions in a few words, for the log.
func (x *Rule) Summary() string {
	var p []string
	if len(x.Keys) > 0 {
		p = append(p, strings.Join(x.Keys, ","))
	}
	if x.Provider != "" {
		p = append(p, "provider "+x.Provider)
	}
	if x.Command != "" {
		p = append(p, x.Command)
	}
	for _, c := range x.Classes {
		p = append(p, c.String())
	}
	if x.Action != "" {
		p = append(p, x.Action)
	}
	if x.Who != "" {
		p = append(p, x.Who)
	}
	if x.Folder != "" {
		p = append(p, "in "+x.Folder)
	}
	if x.When != nil {
		p = append(p, x.When.Text)
	}
	if x.Rate != nil {
		p = append(p, x.Rate.Text)
	}
	return strings.Join(p, ", ")
}

// coversKey reports whether a [[rule]] at the top is about the key.
func (x *Rule) coversKey(name, provider string) bool {
	if x.Provider != "" && !strings.EqualFold(x.Provider, provider) {
		return false
	}
	if len(x.Keys) == 0 {
		return true
	}
	for _, k := range x.Keys {
		if ok, _ := path.Match(strings.ToLower(k), strings.ToLower(name)); ok {
			return true
		}
	}
	return false
}

// Matches reports whether the rule is on and its conditions, apart from its
// times and its rate, are about u.
func (x *Rule) Matches(u Use) bool {
	if x.Off || !u.Who.Is(x.Who) {
		return false
	}
	if x.Folder != "" && !under(u.Folder, x.Folder) {
		return false
	}
	if len(x.Classes) > 0 && !slices.Contains(x.Classes, u.Action.Class) {
		return false
	}
	if x.Action != "" && !IsAction(x.Action, u.Action) {
		return false
	}
	return x.Command == "" || MatchCommand(x.Command, u.Action.Program, u.Action.Args)
}

// holds reports whether the rule holds for u now: its conditions match, it is
// one of its times, and its rate is reached.
func (x *Rule) holds(u Use) bool {
	if !x.Matches(u) {
		return false
	}
	if x.When != nil && u.Zone == nil && x.TZ == nil { // the time can't be read: closed
		return x.Rate == nil || u.Rate != nil && u.Rate(x)
	}
	if x.When != nil && !x.When.Holds(u.now(), x.zone(u).Loc) {
		return false
	}
	return x.Rate == nil || u.Rate != nil && u.Rate(x)
}

func (x *Rule) zone(u Use) Zone {
	if x.TZ != nil {
		return *x.TZ
	}
	if u.Zone != nil {
		return *u.Zone
	}
	return Zone{Name: "UTC", Loc: time.UTC}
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

// Explain lists the rules that cover a key, one line each, for `ocluso rules
// explain`. Those that are off are listed too, and say so.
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
			off := func(self, by string) string {
				switch by {
				case "":
					return ""
				case self:
					return " (off)"
				}
				return " (off, as [" + by + "] is)"
			}
			for _, t := range k.Tables {
				name := ""
				if t.Who != "" {
					name = t.Who + " "
				}
				var cs []Class
				for c := range t.Class {
					cs = append(cs, c)
				}
				sort.Slice(cs, func(i, j int) bool { return cs[i] < cs[j] })
				for _, c := range cs {
					out = append(out, fmt.Sprintf("%s %s%s = %s%s", src, name, c, t.Class[c], off(k.Label()+t.suffix(), k.tableOff(t))))
				}
			}
			for _, x := range k.Rules {
				by := ""
				if k.off() {
					by = k.Label()
				}
				if x.Off {
					by = "rule"
				}
				out = append(out, fmt.Sprintf("%s rule %q = %s%s", src, x.Summary(), x.Do, off("rule", by)))
			}
		}
		for _, x := range s.Rules {
			if x.coversKey(key, provider) {
				then := ""
				if x.Then != "" {
					then = ", then " + x.Then
				}
				if x.Off {
					then += " (off)"
				}
				out = append(out, fmt.Sprintf("%s: [[rule]] %d (%s) = %s%s", s.Source, x.Index, x.Summary(), x.Do, then))
			}
		}
	}
	return out
}

// Covers reports whether a table or a [[rule]] of s, on or off, is about the
// key.
func (s *Set) Covers(name, provider string) bool {
	for _, k := range s.Keys {
		if k.Covers(name, provider) {
			return true
		}
	}
	for i := range s.Rules {
		if s.Rules[i].coversKey(name, provider) {
			return true
		}
	}
	return false
}

// Names reports whether s says something about this key in particular: a
// table that is on for its name or provider, or a [[rule]] that names it. A
// [[rule]] for every key doesn't count.
func (s *Set) Names(name, provider string) bool {
	for _, k := range s.Keys {
		if k.on() && k.Covers(name, provider) {
			return true
		}
	}
	for i := range s.Rules {
		x := &s.Rules[i]
		if !x.Off && (len(x.Keys) > 0 || x.Provider != "") && x.coversKey(name, provider) {
			return true
		}
	}
	return false
}

// ID names a rule for counting its rate: where it is and what it says, so that
// a changed rule starts counting again.
func (x *Rule) ID(source string) string {
	return fmt.Sprintf("%s#%d:%s:%s", source, x.Index, x.Summary(), x.Do)
}

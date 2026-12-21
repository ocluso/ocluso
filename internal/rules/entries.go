package rules

import (
	"fmt"
	"strings"
)

// Entry is one table of a rules file: a [[rule]], or a [key.NAME] and those
// under it. With its place, so that a program can show it, and turn it on or
// off, without reading TOML itself.
type Entry struct {
	Name string // as written: rule, key.GITHUB_TOKEN, key.GITHUB_TOKEN.agents, key.GITHUB_TOKEN.rule
	// Line is its [header]'s line, End that of its last setting, both from 1.
	Line, End int
	// Switch is the line of its enabled setting, 0 if it has none.
	Switch int
	Key    *KeyRules // nil for a [[rule]] at the top
	Table  *Table    // the decisions by class, or
	Rule   *Rule     // the rule
}

// Enabled reports what the table's own switch says.
func (e *Entry) Enabled() bool {
	if e.Rule != nil {
		return !e.Rule.Off
	}
	return !e.Table.Off
}

// OffBy names the table above e that is off and so turns e off too, "" if none.
func (e *Entry) OffBy() string {
	switch {
	case e.Key == nil:
		return ""
	case e.Table == nil && e.Key.off():
		return e.Key.Label()
	case e.Table == nil:
		return ""
	}
	if by := e.Key.tableOff(e.Table); by != e.Key.Label()+e.Table.suffix() {
		return by
	}
	return ""
}

// About reports whether e is about the key.
func (e *Entry) About(name, provider string) bool {
	if e.Key != nil {
		return e.Key.Covers(name, provider)
	}
	return e.Rule.coversKey(name, provider)
}

// Sentence says a rule or a table of decisions in words, whether it is on or not.
func (e *Entry) Sentence() string {
	if e.Rule == nil {
		return e.tableSentence()
	}
	x := *e.Rule
	x.Off = false
	if e.Key != nil { // [[key.NAME.rule]] says its key in its name
		if e.Key.IsProvider {
			x.Provider = e.Key.Pattern
		} else {
			x.Keys = []string{e.Key.Pattern}
		}
	}
	return x.Describe()
}

// tableSentence says a table's decisions as rules, one for each decision:
// "Codex may not use API_KEY for write or admin actions."
func (e *Entry) tableSentence() string {
	x := Rule{Who: e.Table.Who, Keys: []string{e.Key.Pattern}}
	about := e.Key.Pattern
	if e.Key.IsProvider {
		x.Provider, x.Keys, about = e.Key.Pattern, nil, "any "+e.Key.Pattern+" key"
	}
	var order []Decision
	by := map[Decision][]Class{}
	for _, c := range []Class{Read, Write, Admin, Unknown} {
		if d, ok := e.Table.Class[c]; ok {
			if by[d] == nil {
				order = append(order, d)
			}
			by[d] = append(by[d], c)
		}
	}
	if len(order) == 0 {
		return "No decisions about " + about + "."
	}
	var out []string
	for _, d := range order {
		x.Do, x.Classes = d, by[d]
		out = append(out, x.Describe())
	}
	return strings.Join(out, " ")
}

// says is what the entry holds, apart from its number and its switch.
func (e *Entry) says() string {
	if e.Rule != nil {
		return e.Sentence()
	}
	var p []string
	for _, c := range []Class{Read, Write, Admin, Unknown} {
		if d, ok := e.Table.Class[c]; ok {
			p = append(p, c.String()+" = "+d.String())
		}
	}
	if len(p) == 0 {
		return "no decisions"
	}
	return strings.Join(p, ", ")
}

func (e *Entry) label() string {
	if e.Rule != nil {
		return fmt.Sprintf("[[%s]] %d: %s", e.Name, e.Rule.Index, e.says())
	}
	return "[" + e.Name + "]: " + e.says()
}

// Off lists what is in s and off, a line each.
func (s *Set) Off() []string {
	var out []string
	for _, e := range s.Entries {
		if !e.Enabled() || e.OffBy() != "" {
			out = append(out, e.label())
		}
	}
	return out
}

// TurnedOff lists what is off in now and was on in before. A rule whose words
// changed too counts as another one.
func TurnedOff(before, now *Set) []string {
	on := map[string]bool{}
	if before != nil {
		for _, e := range before.Entries {
			if e.Enabled() && e.OffBy() == "" {
				on[e.Name+"\n"+e.says()] = true
			}
		}
	}
	var out []string
	for _, e := range now.Entries {
		if (!e.Enabled() || e.OffBy() != "") && on[e.Name+"\n"+e.says()] {
			out = append(out, e.label())
		}
	}
	return out
}

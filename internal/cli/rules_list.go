package cli

import (
	"encoding/json"
	"slices"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/rules"
)

// ruleItem is one table of rules.toml in `ocluso rules --json`: a rule, or a
// key's decisions by class.
type ruleItem struct {
	Kind  string `json:"kind"`  // "rule" or "decisions"
	Table string `json:"table"` // rule, key.NAME, key.NAME.agents, key.NAME.rule
	// Number is a rule's among those of the same table, from 1: what explain
	// shows and, for a [[rule]], what propose --replaces takes.
	Number int `json:"number,omitempty"`
	// The place in the file, from 1: the [header], the last setting, and the
	// enabled setting if there is one. Left out when the rules aren't from the
	// file (state "missing" or "broken").
	Line        int `json:"line,omitempty"`
	End         int `json:"end,omitempty"`
	EnabledLine int `json:"enabled_line,omitempty"`

	Enabled bool   `json:"enabled"`
	OffBy   string `json:"off_by,omitempty"` // the table above it that is off, which turns this off too

	Keys     []string `json:"keys,omitempty"`
	Provider string   `json:"provider,omitempty"`
	Who      string   `json:"who,omitempty"`

	Class    []string `json:"class,omitempty"`
	Command  string   `json:"command,omitempty"`
	Action   string   `json:"action,omitempty"`
	Folder   string   `json:"folder,omitempty"`
	When     []string `json:"when,omitempty"`
	TZ       string   `json:"tz,omitempty"`
	Rate     string   `json:"rate,omitempty"`
	Decision string   `json:"decision,omitempty"`
	Then     string   `json:"then,omitempty"`
	Sentence string   `json:"sentence,omitempty"`

	Decisions map[string]string `json:"decisions,omitempty"` // class -> decision
}

type ruleList struct {
	Path    string     `json:"path"`
	State   string     `json:"state"` // see rulesNone…
	Note    string     `json:"note,omitempty"`
	Error   string     `json:"error,omitempty"`
	Watch   bool       `json:"watch"`
	Project string     `json:"project"` // ask, refuse or off, as it counts now
	Rules   []ruleItem `json:"rules"`
}

// rulesList is `ocluso rules --json`: the rules as data, in the file's order,
// so that the app can show them and turn them on and off without reading TOML.
func (a *App) rulesList(p *args) error {
	sets, err := a.ruleSets()
	l := ruleList{Path: rulesPath(), State: a.rulesState, Note: a.rulesNote, Project: "ask", Rules: []ruleItem{}}
	if err != nil {
		l.Error = err.Error()
		return json.NewEncoder(a.Stdout).Encode(l)
	}
	l.Watch, l.Project = len(sets) > 0 && watching(sets), rules.ProjectMode(sets)
	// What the file says, also while only the applied copy counts. Without a
	// file that reads, the applied copy, which has no place in the file.
	set, ferr := rules.Load(rulesPath(), config.Home())
	inFile := set != nil && ferr == nil
	if ferr != nil {
		l.Error = ferr.Error()
	}
	if !inFile {
		set = nil
		if len(sets) > 0 && a.rulesState != rulesUnchecked {
			set = sets[0]
		}
	}
	if set == nil {
		return json.NewEncoder(a.Stdout).Encode(l)
	}
	name, provider := "", ""
	if len(p.pos) > 0 {
		name = p.pos[0]
		if f, err := a.load(); err == nil {
			if t := f.Get(name); t != nil {
				provider = t.Provider
			}
		}
	}
	for _, e := range set.Entries {
		if name != "" && !e.About(name, provider) {
			continue
		}
		it := itemOf(e)
		if !inFile {
			it.Line, it.End, it.EnabledLine = 0, 0, 0
		}
		l.Rules = append(l.Rules, it)
	}
	return json.NewEncoder(a.Stdout).Encode(l)
}

func itemOf(e *rules.Entry) ruleItem {
	it := ruleItem{Kind: "decisions", Table: e.Name, Line: e.Line, End: e.End, EnabledLine: e.Switch, Enabled: e.Enabled(), OffBy: e.OffBy(), Sentence: e.Sentence()}
	if k := e.Key; k != nil && k.IsProvider {
		it.Provider = k.Pattern
	} else if k != nil {
		it.Keys = []string{k.Pattern}
	}
	if e.Table != nil {
		it.Who, it.Decisions = e.Table.Who, map[string]string{}
		for c, d := range e.Table.Class {
			it.Decisions[c.String()] = d.String()
		}
		return it
	}
	x := e.Rule
	it.Kind, it.Number = "rule", x.Index
	if x.Top {
		it.Keys, it.Provider = x.Keys, x.Provider
	}
	it.Who, it.Command, it.Action, it.Folder, it.Then, it.Decision = x.Who, x.Command, x.Action, x.Folder, x.Then, x.Do.String()
	for _, c := range x.Classes {
		it.Class = append(it.Class, c.String())
	}
	if x.When != nil {
		it.When = x.When.List
	}
	if x.TZ != nil {
		it.TZ = x.TZ.Name
	}
	if x.Rate != nil {
		it.Rate = x.Rate.Text
	}
	return it
}

// rulesOff lists the rules that are off, in every set that counts: one turned
// off in the file still holds until that is signed.
func (a *App) rulesOff() []string {
	out := []string{}
	sets, err := a.ruleSets()
	if err != nil || len(sets) == 0 {
		return out
	}
	for _, l := range sets[0].Off() {
		if !slices.ContainsFunc(sets[1:], func(s *rules.Set) bool { return !slices.Contains(s.Off(), l) }) {
			out = append(out, l)
		}
	}
	return out
}

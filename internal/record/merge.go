package record

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// The merges below take what a file says and what the record says, and return
// what counts: each setting as strict as the stricter of the two. They also
// say, for people, what the file loosened. Anything may make a setting
// stricter, so a stricter file is no news.

// StricterKey is what counts for a key. inRecord: the record has this entry
// (same name, made at the same time). A key the record doesn't have is no AI
// agent's until a person says so.
func StricterKey(rec Key, inRecord bool, file Key) (Key, []string) {
	if !inRecord {
		if !file.NoAgents || len(file.Agents) > 0 {
			file.NoAgents, file.Agents = true, nil
			return file, []string{"ocluso has no record of this key, so AI agents don't get it"}
		}
		return file, nil
	}
	eff, why := file, []string(nil)
	switch {
	case rec.NoAgents && !file.NoAgents:
		eff.NoAgents, eff.Agents = true, rec.Agents
		why = append(why, "it was made open to every AI agent")
	case rec.NoAgents && file.NoAgents:
		if more := missing(file.Agents, rec.Agents); len(more) > 0 {
			eff.Agents = common(file.Agents, rec.Agents)
			why = append(why, "it was given to "+strings.Join(more, ", "))
		}
	}
	if file.Level < rec.Level {
		eff.Level = rec.Level
		why = append(why, "its level was lowered")
	}
	for _, b := range []struct {
		rec, file *bool
		what      string
	}{{&rec.StandIn, &eff.StandIn, "its stand-in was taken away"}, {&rec.ShortLived, &eff.ShortLived, "it is no longer short-lived"},
		{&rec.LockedOnly, &eff.LockedOnly, "agents that aren't locked down get it"}} {
		if *b.rec && !*b.file {
			*b.file = true
			why = append(why, b.what)
		}
	}
	if len(rec.Only) > 0 {
		switch more := missing(file.Only, rec.Only); {
		case len(file.Only) == 0:
			eff.Only = rec.Only
			why = append(why, "it is given in every folder")
		case len(more) > 0:
			if eff.Only = common(file.Only, rec.Only); len(eff.Only) == 0 {
				eff.Only = rec.Only
			}
			why = append(why, "it is given in "+strings.Join(more, ", "))
		}
		if file.AsksOut && !rec.AsksOut {
			eff.AsksOut = false
			why = append(why, "outside its folders it asks instead of refusing")
		}
	}
	if more := missing(file.Commands, rec.Commands); len(more) > 0 {
		eff.Commands = common(file.Commands, rec.Commands)
		why = append(why, "it goes to "+strings.Join(more, ", "))
	}
	if rec.AskToPush && !file.AskToPush {
		eff.AskToPush = true
		why = append(why, "ocluso's rules for pushing with it were switched off")
	}
	if rec.AskHosts && !file.AskHosts {
		eff.AskHosts = true
		why = append(why, "asking before a new host was switched off")
	}
	if eff.AskHosts {
		if more := missing(file.Hosts, rec.Hosts); len(more) > 0 {
			eff.Hosts = common(file.Hosts, rec.Hosts)
			why = append(why, "its commands may reach "+strings.Join(more, ", ")+" without a question")
		}
	}
	if !rec.ReadOnly && file.ReadOnly {
		eff.ReadOnly = false
		why = append(why, "it was marked read-only")
	}
	if rec.ShortAt != "" && file.ShortAt != rec.ShortAt {
		eff.ShortAt = rec.ShortAt
		why = append(why, "where it is sent to make keys was changed")
	}
	if rec.ShortRight != "" && file.ShortRight != rec.ShortRight {
		eff.ShortRight = rec.ShortRight
		why = append(why, "the rights of the keys it makes were changed")
	}
	if remoteRank(file.Remote) < remoteRank(rec.Remote) {
		eff.Remote = rec.Remote
		why = append(why, "it was allowed in SSH sessions")
	}
	return eff, why
}

// remoteRank orders what a key gets over SSH: handed out quietly, with an
// alert, refused.
func remoteRank(s string) int {
	switch s {
	case "allow":
		return 0
	case "refuse":
		return 2
	}
	return 1
}

// StricterSettings is what counts for the settings of all keys.
func StricterSettings(rec, file Settings) (Settings, []string) {
	eff, why := file, []string(nil)
	if file.Floor < rec.Floor {
		eff.Floor = rec.Floor
		why = append(why, "the floor for all keys was lowered")
	}
	for _, b := range []struct {
		rec, file *bool
		what      string
	}{{&rec.AlertsOff, &eff.AlertsOff, "the app's alerts"}, {&rec.PlainOff, &eff.PlainOff, "the app's alerts about keys in plain text"},
		{&rec.ProjOff, &eff.ProjOff, "the app's notes about projects"}} {
		if !*b.rec && *b.file {
			*b.file = false
			why = append(why, b.what+" were switched off")
		}
	}
	if rec.Downloads && !file.Downloads {
		eff.Downloads = true
		why = append(why, "the watch on Downloads was switched off")
	}
	if rec.LogTo != "" && file.LogTo != rec.LogTo {
		eff.LogTo = rec.LogTo
		why = append(why, "where the log goes was changed")
	}
	if gone := missing(rec.Paused, file.Paused); len(gone) > 0 {
		eff.Paused = union(file.Paused, rec.Paused)
		why = append(why, "paused agents were resumed")
	}
	if gone := missing(rec.Kube, file.Kube); len(gone) > 0 {
		eff.Kube = union(file.Kube, rec.Kube)
		var names []string
		for _, g := range gone {
			var c struct{ Context string }
			_ = json.Unmarshal([]byte(g), &c)
			names = append(names, c.Context)
		}
		why = append(why, "Kubernetes contexts were unprotected: "+strings.Join(names, ", "))
	}
	if more := missing(file.MCP, rec.MCP); len(more) > 0 {
		eff.MCP = common(file.MCP, rec.MCP)
		why = append(why, fmt.Sprintf("%d MCP server start(s) were approved", len(more)))
	}
	if more := missing(file.Repos, rec.Repos); len(more) > 0 {
		eff.Repos = common(file.Repos, rec.Repos)
		why = append(why, "a repository's keys were changed")
	}
	if !rec.PlainKeys && file.PlainKeys {
		eff.PlainKeys = false
		why = append(why, "encryption of Standard keys was switched off")
	}
	// Keeping added keys on this computer is the careful side: only sending
	// them somewhere, or somewhere else, needs ocluso's own hand.
	if file.KeepAt != "" && file.KeepAt != rec.KeepAt {
		eff.KeepAt = rec.KeepAt
		why = append(why, "where added keys are sent was changed")
	}
	if more := missing(file.SignIn, rec.SignIn); len(more) > 0 {
		eff.SignIn = common(file.SignIn, rec.SignIn)
		why = append(why, "an app that sign-ins go through was named")
	}
	if more := missing(file.Optional, rec.Optional); len(more) > 0 {
		eff.Optional = common(file.Optional, rec.Optional)
		why = append(why, "linked commands were allowed to run without their key")
	}
	if rec.Remote == "refuse" && file.Remote != "refuse" {
		eff.Remote = rec.Remote
		why = append(why, "keys were allowed in SSH sessions")
	}
	return eff, why
}

// StricterAgents is what counts of the AI tools the user named: one that was
// named stays named.
func StricterAgents(rec, file map[string]string) (map[string]string, []string) {
	eff, why := map[string]string{}, []string(nil)
	for k, v := range file {
		eff[k] = v
	}
	for k, v := range rec {
		if eff[k] != v {
			eff[k] = v
			why = append(why, k+" is no longer named as the AI tool "+v)
		}
	}
	sort.Strings(why)
	return eff, why
}

// StricterList is what counts of a list of approvals: only those in both.
// what says what each extra one is, for people.
func StricterList(rec, file []string, what func(string) string) (keep map[string]bool, why []string) {
	keep = map[string]bool{}
	for _, s := range file {
		if slices.Contains(rec, s) {
			keep[s] = true
		} else {
			why = append(why, what(s))
		}
	}
	sort.Strings(why)
	return keep, why
}

// missing returns what is in a and not in b.
func missing(a, b []string) (out []string) {
	for _, s := range a {
		if !slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}

func common(a, b []string) (out []string) {
	for _, s := range a {
		if slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}

func union(a, b []string) []string {
	out := append([]string{}, a...)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// normalize sorts what has no order of its own, so that equal snapshots are
// the same bytes.
func (s *Snapshot) normalize() {
	if s.Keys == nil {
		s.Keys = map[string]Key{}
	}
	if s.Agents == nil {
		s.Agents = map[string]string{}
	}
	for n, k := range s.Keys {
		for _, l := range []*[]string{&k.Agents, &k.Only, &k.Commands, &k.Hosts} {
			*l = sorted(*l)
		}
		k.Created = k.Created.UTC()
		s.Keys[n] = k
	}
	for _, l := range []*[]string{&s.Programs, &s.Trusted, &s.Settings.Paused, &s.Settings.Kube, &s.Settings.MCP, &s.Settings.Repos, &s.Settings.SignIn, &s.Settings.Optional} {
		*l = sorted(*l)
	}
}

func sorted(l []string) []string {
	if len(l) == 0 {
		return nil
	}
	out := slices.Clone(l)
	sort.Strings(out)
	return slices.Compact(out)
}

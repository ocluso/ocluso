package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Pausing keys: one agent conversation, or all agents, get no keys until the
// user resumes them. Terminals keep working. Checked in allow, before every
// key is read for use, so shims, `run`, MCP, git, AWS, Kubernetes, SSH and the
// broker all refuse alike.

// sessionID is the conversation this process acts for: what a hook or the
// SSH agent was told, else what the agent put in its variables.
func (a *App) sessionID() string { return firstNonEmpty(a.session, audit.SessionID()) }

// pausedWhy is what keeps the current agent from its keys, "" if nothing.
func (a *App) pausedWhy(f *store.File) string {
	if !a.Agent || f == nil {
		return ""
	}
	return f.Settings.Paused.Why(a.sessionID())
}

// pauseGate refuses a key to an agent whose keys are paused, and logs it.
func (a *App) pauseGate(name string) error {
	if !a.Agent {
		return nil
	}
	f, err := a.load()
	if err != nil {
		return nil // the read itself will say what is wrong
	}
	why := a.pausedWhy(f)
	if why == "" {
		return nil
	}
	e := audit.Entry{Event: "denied", Via: firstNonEmpty(a.use.via, "cli"), Tokens: []string{name}, Command: a.asked(), Cwd: a.askDir, Result: "paused: " + why}
	if a.use.entry != nil {
		e = a.use.entry(e)
	}
	a.audit(e)
	return notApproved{msg: fmt.Sprintf("%s was not used: keys are paused for %s. Ask the user to resume them", name, why)}
}

var pauseSpecs = []spec{{"session", "", kString}, {"agents", "", kBool}, {"list", "", kBool}, {"json", "", kBool}}

// cmdPause: pause one conversation's keys or all agents', or show what is.
// Agents may pause (it only takes keys away); resuming is for people.
func (a *App) cmdPause(in []string) error {
	p, err := parse(in, pauseSpecs, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return usagef("usage: ocluso pause --session ID | --agents | --list [--json]")
	}
	if p.has("list") || p.has("json") {
		if p.has("session") || p.has("agents") {
			return usagef("--list goes alone: ocluso pause --list")
		}
		return a.pauseList(p.has("json"))
	}
	id, all, err := pauseTarget(p, "pause")
	if err != nil {
		return err
	}
	if err := a.sameConfig(); err != nil {
		return err
	}
	now := a.Now()
	changed := false
	if err := a.update(func(f *store.File) error {
		if f.Settings.Paused == nil {
			f.Settings.Paused = &store.Paused{}
		}
		if all {
			changed = f.Settings.Paused.PauseAgents(now)
		} else {
			changed = f.Settings.Paused.PauseSession(id, now)
		}
		return nil
	}); err != nil {
		return err
	}
	if all {
		if changed {
			a.audit(audit.Entry{Event: "pause", Via: "cli", Command: cmdline(), Result: "keys paused for all agents"})
		}
		a.printf("Keys are paused for all AI agents, also for conversations that start now. Terminals keep working.\nResume: ocluso resume --agents\n")
		return nil
	}
	if changed {
		a.audit(audit.Entry{Event: "pause", Via: "cli", Command: cmdline(), Result: "keys paused for conversation " + id})
	}
	a.printf("Keys are paused for conversation %s. Other conversations and terminals keep working.\nResume: ocluso resume --session %s\n", id, id)
	return nil
}

var resumeSpecs = []spec{{"session", "", kString}, {"agents", "", kBool}, {"all", "", kBool}}

// cmdResume gives paused agents their keys back. Never for an agent: it would
// unpause itself.
func (a *App) cmdResume(in []string) error {
	p, err := parse(in, resumeSpecs, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return usagef("usage: ocluso resume --session ID | --agents | --all")
	}
	if err := a.refuseAgent("resuming paused keys"); err != nil {
		return err
	}
	var id string
	every, all := p.has("all"), false
	if every {
		if p.has("session") || p.has("agents") {
			return usagef("--all goes alone: ocluso resume --all")
		}
	} else if id, all, err = pauseTarget(p, "resume"); err != nil {
		return err
	}
	var was []string
	if err := a.update(func(f *store.File) error {
		ps := f.Settings.Paused
		if ps == nil {
			return nil
		}
		switch {
		case every:
			if ps.Agents != nil {
				was = append(was, "all agents")
			}
			for _, s := range ps.SessionIDs() {
				was = append(was, "conversation "+s)
			}
			ps.Agents, ps.Sessions = nil, nil
		case all:
			if ps.ResumeAgents() {
				was = append(was, "all agents")
			}
		default:
			if ps.ResumeSession(id) {
				was = append(was, "conversation "+id)
			}
		}
		if ps.Empty() {
			f.Settings.Paused = nil
		}
		return nil
	}); err != nil {
		return err
	}
	for _, w := range was {
		a.audit(audit.Entry{Event: "resume", Via: "cli", Command: cmdline(), Result: "keys resumed for " + w})
	}
	switch {
	case len(was) == 0 && every:
		a.printf("Nothing was paused.\n")
	case len(was) == 0 && all:
		a.printf("Agents were not paused. Paused conversations: ocluso pause --list\n")
	case len(was) == 0:
		a.printf("Conversation %s was not paused.\n", id)
	case every:
		a.printf("Resumed everything. Agents get their keys again.\n")
	case all:
		a.printf("Agents get their keys again. Conversations paused one by one stay paused: ocluso pause --list\n")
	default:
		a.printf("Conversation %s gets its keys again.\n", id)
	}
	return nil
}

// pauseTarget is the one conversation, or all agents, that a command names.
func pauseTarget(p *args, verb string) (id string, all bool, _ error) {
	switch {
	case p.has("session") && p.has("agents"):
		return "", false, usagef("choose --session ID or --agents")
	case p.has("agents"):
		return "", true, nil
	case p.has("session"):
		raw := p.str("session")
		if id = audit.PlainID(raw); id == "" {
			return "", false, usagef("%q is not a conversation id: the log's session, letters, digits, - and _ (ocluso log --json)", printable(raw))
		}
		return id, false, nil
	}
	return "", false, usagef("name what to %s: --session ID (one conversation, from ocluso log --json) or --agents (all of them)", verb)
}

func (a *App) pauseList(asJSON bool) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	ps := f.Settings.Paused
	if asJSON {
		type session struct {
			ID    string    `json:"session"`
			Since time.Time `json:"since"`
		}
		out := struct {
			Agents   *time.Time `json:"agents"` // all agents paused since then; null: they aren't
			Sessions []session  `json:"sessions"`
		}{Sessions: []session{}}
		if ps != nil {
			out.Agents = ps.Agents
			for _, id := range ps.SessionIDs() {
				out.Sessions = append(out.Sessions, session{id, ps.Sessions[id]})
			}
		}
		return json.NewEncoder(a.Stdout).Encode(out)
	}
	if ps.Empty() {
		a.printf("Nothing is paused. To stop one conversation's keys: ocluso pause --session ID\n")
		return nil
	}
	if ps.Agents != nil {
		a.printf("All AI agents are paused since %s, also conversations that started since. Terminals keep working.\n", ps.Agents.Local().Format("2 Jan 15:04"))
	}
	if ids := ps.SessionIDs(); len(ids) > 0 {
		a.printf("Paused conversations:\n")
		for _, id := range ids {
			a.printf("  %-40s since %s\n", id, ps.Sessions[id].Local().Format("2 Jan 15:04"))
		}
	}
	a.printf("Resume: ocluso resume --session ID, --agents or --all\n")
	return nil
}

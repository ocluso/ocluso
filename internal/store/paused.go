package store

import (
	"sort"
	"time"
)

// Paused says which AI agents get no keys for now. People at a terminal are
// never paused: a pause is for agents that run away, and the user must still
// be able to work and to resume them.
type Paused struct {
	// Agents is when all agents were paused, conversations that start later
	// too. nil: they are not.
	Agents *time.Time `json:"agents,omitempty"`
	// Sessions: an agent conversation's id (the log's "session") -> since when.
	Sessions map[string]time.Time `json:"sessions,omitempty"`
}

// What a refusal says was paused.
const (
	PausedSession = "this conversation"
	PausedAgents  = "all agents"
)

// Why returns what keeps an agent in conversation session from its keys:
// PausedSession, PausedAgents or "" when nothing does. A nil Paused pauses
// nothing.
func (p *Paused) Why(session string) string {
	switch {
	case p == nil:
		return ""
	case session != "" && !p.Sessions[session].IsZero():
		return PausedSession
	case p.Agents != nil:
		return PausedAgents
	}
	return ""
}

// PauseSession pauses one conversation; pausing it again keeps the first time.
func (p *Paused) PauseSession(id string, now time.Time) bool {
	if _, ok := p.Sessions[id]; ok {
		return false
	}
	if p.Sessions == nil {
		p.Sessions = map[string]time.Time{}
	}
	p.Sessions[id] = now.UTC()
	return true
}

// ResumeSession reports whether id was paused.
func (p *Paused) ResumeSession(id string) bool {
	if _, ok := p.Sessions[id]; !ok {
		return false
	}
	delete(p.Sessions, id)
	if len(p.Sessions) == 0 {
		p.Sessions = nil
	}
	return true
}

// PauseAgents pauses every agent; pausing them again keeps the first time.
func (p *Paused) PauseAgents(now time.Time) bool {
	if p.Agents != nil {
		return false
	}
	t := now.UTC()
	p.Agents = &t
	return true
}

// ResumeAgents reports whether agents were paused. Conversations paused one
// by one stay paused.
func (p *Paused) ResumeAgents() bool {
	if p.Agents == nil {
		return false
	}
	p.Agents = nil
	return true
}

// Empty reports whether nothing is paused.
func (p *Paused) Empty() bool { return p == nil || p.Agents == nil && len(p.Sessions) == 0 }

// SessionIDs are the paused conversations, oldest pause first.
func (p *Paused) SessionIDs() []string {
	if p == nil {
		return nil
	}
	ids := make([]string, 0, len(p.Sessions))
	for id := range p.Sessions {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := p.Sessions[ids[i]], p.Sessions[ids[j]]
		if !a.Equal(b) {
			return a.Before(b)
		}
		return ids[i] < ids[j]
	})
	return ids
}

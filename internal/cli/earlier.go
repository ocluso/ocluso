package cli

import (
	"strings"
	"time"
)

// What went through on an earlier yes (`ocluso log --earlier-yes`, the entry's
// "earlier").
//
// A key that asks doesn't ask every time: an approval can last for a while (a
// timed folder or key, a rule's window, a conversation let into another
// project), and a yes for a host is kept with the key. What passes that way is
// what the person said yes to, but nobody saw it happen. The log marks each
// such use, so there is one list of them to look through afterwards.
//
// A use counts only if nobody was asked about it at all: where one of its keys
// was asked for, the person was there. Keys that never ask are never in it.

// hostYes says which earlier yes let a command with key reach host with no
// question, "" if none did (hostGate.earlierHost).
type hostYes func(key, host string) string

// passed is the earlier yes that let a key through, and when that was seen.
type passed struct {
	words string
	at    time.Time
}

// Where an approval can still be open. Each is looked up at its own time, so
// each is noted by itself: looking one up again says nothing of the others.
const (
	passTimed = "timed" // a folder or key that asks once per window (timed.go)
	passRule  = "rule"  // a rule's "touch-id 15m" (rules_enforce.go)
	passVisit = "visit" // a conversation let into another project (rules_project.go)
)

var passKinds = []string{passTimed, passRule, passVisit}

func passKey(asker, name string) string { return asker + "\x00" + name }

// openUntil is an approval that was still open, as the log says it.
func openUntil(a *App, what string, until time.Time) string {
	return "yes for " + what + ", open until " + a.inZone(until).Format("15:04")
}

// passedOn notes that names went through with no question, on the earlier yes
// that words name. It is forgotten when somebody is asked after all.
func (a *App) passedOn(kind string, names []string, words string) {
	if a.timed != nil {
		a.timed.pass(a.askerID(), kind, names, words)
	}
}

// askedAbout notes that the person is asked about names for this use.
func (a *App) askedAbout(names []string) {
	if a.timed != nil {
		a.timed.ask(a.askerID(), names)
	}
}

// earlierYes is what the log says of a use of names that starts now: the
// earlier yes it went through on, or "" if somebody was asked or none of them
// asks. It ends what was noted for them.
func (a *App) earlierYes(names []string) string {
	if a.timed == nil {
		return ""
	}
	return a.timed.take(a.askerID(), names)
}

func (s *timedState) pass(asker, kind string, names []string, words string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.passed == nil {
		s.passed = map[string]passed{}
	}
	for _, n := range names {
		s.passed[passKey(asker, n)+"\x00"+kind] = passed{words, time.Now()}
	}
}

func (s *timedState) ask(asker string, names []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.asked == nil {
		s.asked = map[string]bool{}
	}
	for _, n := range names {
		s.asked[passKey(asker, n)] = true
		for _, k := range passKinds {
			delete(s.passed, passKey(asker, n)+"\x00"+k)
		}
	}
}

// forget drops what is known of name for one kind of approval: whether that
// one is open is looked up again.
func (s *timedState) forget(asker, kind, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.passed, passKey(asker, name)+"\x00"+kind)
}

// take is the earlier yes for a use of names, and starts over for them. A
// process that lives long (the MCP server) believes an approval for
// timedTrust without looking again, so what it saw that short a time ago
// still holds for the next command.
func (s *timedState) take(asker string, names []string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	asked := false
	var words []string
	for _, n := range names {
		k := passKey(asker, n)
		if s.asked[k] {
			asked = true
			delete(s.asked, k)
		}
		for _, kind := range passKinds {
			p, ok := s.passed[k+"\x00"+kind]
			if !ok {
				continue
			}
			if time.Since(p.at) >= timedTrust {
				delete(s.passed, k+"\x00"+kind)
			}
			if !contains(words, p.words) {
				words = append(words, p.words)
			}
		}
	}
	if asked {
		return ""
	}
	return strings.Join(words, "; ")
}

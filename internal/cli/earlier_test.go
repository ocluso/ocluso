package cli

import (
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// A use is on an earlier yes only if nobody was asked about any of its keys.
func TestEarlierYesState(t *testing.T) {
	s := &timedState{}
	if got := s.take("", []string{"A"}); got != "" {
		t.Fatalf("a key nothing is known of: %q", got)
	}
	s.pass("", passTimed, []string{"A", "B"}, "yes for ~/shop, open until 15:04")
	s.pass("", passTimed, []string{"C"}, "yes for C, open until 16:00")
	if got := s.take("", []string{"A", "B", "C", "PLAIN"}); got != "yes for ~/shop, open until 15:04; yes for C, open until 16:00" {
		t.Fatalf("three keys on two approvals: %q", got)
	}
	// Somebody is asked after all: the use is theirs, whatever else passed.
	s.pass("", passTimed, []string{"A", "B"}, "yes for ~/shop, open until 15:04")
	s.ask("", []string{"B"})
	if got := s.take("", []string{"A", "B"}); got != "" {
		t.Fatalf("one of its keys was asked for: %q", got)
	}
	// Asked, then let through by another approval: still asked. The next use is not.
	s.ask("", []string{"A"})
	s.pass("", passRule, []string{"A"}, "yes for A for write actions, open until 15:04")
	if got := s.take("", []string{"A"}); got != "" {
		t.Fatalf("asked first: %q", got)
	}
	if got := s.take("", []string{"A"}); got == "" {
		t.Fatal("the next use within the time an approval is believed went unmarked")
	}
	// What one asker passed on says nothing of another.
	s.pass("claude", passTimed, []string{"A"}, "yes for ~/shop, open until 15:04")
	if got := s.take("codex", []string{"A"}); got != "" {
		t.Fatalf("another asker: %q", got)
	}
	// Past the time an approval is believed unseen, it counts once more and is gone.
	s.passed[passKey("", "D")+"\x00"+passTimed] = passed{"yes for D, open until 15:04", time.Now().Add(-time.Minute)}
	if got := s.take("", []string{"D"}); got == "" {
		t.Fatal("a slow command lost its mark")
	}
	if got := s.take("", []string{"D"}); got != "" {
		t.Fatalf("an old mark stayed: %q", got)
	}
	// Looking a folder's approval up again leaves what a rule's approval let through.
	s.pass("", passTimed, []string{"E"}, "yes for ~/shop, open until 15:04")
	s.pass("", passRule, []string{"E"}, "yes for E for write actions, open until 15:10")
	s.forget("", passTimed, "E")
	if got := s.take("", []string{"E"}); got != "yes for E for write actions, open until 15:10" {
		t.Fatalf("looked up again: %q", got)
	}
	s.pass("", passTimed, []string{"F"}, "yes for F, open until 15:04")
	s.forget("", passTimed, "F")
	if got := s.take("", []string{"F"}); got != "" {
		t.Fatalf("looked up again and not open: %q", got)
	}
}

// A host that passes on the key's list is noted with the entry that covers
// it; where the key belongs, and what was asked about in this command, is not.
func TestEarlierHost(t *testing.T) {
	k := &store.Token{Name: "K", Provider: "github", AskHosts: true, Hosts: []string{"owner:aws", "files.example.com"}}
	g := &hostGate{keys: []*store.Token{k}, known: map[string]error{}, fresh: map[string]bool{}, passed: map[string]string{}}
	for _, h := range []string{"sts.eu-west-2.amazonaws.com", "files.example.com", "api.github.com"} {
		if err := g.check(h); err != nil {
			t.Fatalf("%s: %v", h, err)
		}
	}
	if got, want := g.earlierHost("K", "sts.eu-west-2.amazonaws.com"), "yes for AWS's own services, which covers the new host sts.eu-west-2.amazonaws.com"; got != want {
		t.Errorf("a company's service: %q, want %q", got, want)
	}
	if got, want := g.earlierHost("K", "files.example.com"), "yes for files.example.com, which it had not reached before"; got != want {
		t.Errorf("a host by name: %q, want %q", got, want)
	}
	if got := g.earlierHost("K", "api.github.com"); got != "" {
		t.Errorf("where the key belongs: %q", got)
	}
	// A yes for this command: what it covers from here on is no earlier yes.
	g.fresh["owner:google"] = true
	k.Hosts = append(k.Hosts, "owner:google")
	if err := g.check("storage.googleapis.com"); err != nil {
		t.Fatal(err)
	}
	if got := g.earlierHost("K", "storage.googleapis.com"); got != "" {
		t.Errorf("covered by a yes just given: %q", got)
	}
}

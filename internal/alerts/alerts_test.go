package alerts

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestLearn(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	old := now.Add(-30 * 24 * time.Hour)
	s := &State{Agents: old, Others: old, Known: map[string]time.Time{}, Used: map[string]bool{}}
	for i, c := range []struct {
		u    Use
		news bool
	}{
		{Use{Token: "A", Who: "codex"}, false}, // the key's first use
		{Use{Token: "A", Who: "codex"}, false},
		{Use{Token: "A", Who: "cursor"}, true},
		{Use{Token: "A", Who: "cursor"}, false},
		{Use{Token: "A", From: "make"}, true},
		{Use{Token: "A", From: "Terminal", Window: true}, true},
		{Use{Token: "B", From: "Terminal", Window: true}, false}, // the app is known by now
		{Use{Token: "B", From: "make"}, true},
		{Use{Token: "C", From: "npm install", Why: "x"}, true}, // worth a look even for a new key
		{Use{Token: "C", From: "npm install", Why: "x"}, false},
	} {
		if got := s.Learn(c.u, now); got != c.news {
			t.Errorf("%d %+v: %v", i, c.u, got)
		}
	}
	s.Others = now // still learning about programs, not about agents
	if s.Learn(Use{Token: "A", From: "ruby"}, now) || !s.Learn(Use{Token: "A", Who: "amp"}, now) || !s.Learn(Use{Token: "A", From: "x", Why: "y"}, now) {
		t.Error("learning")
	}
}

func TestRefusalsCountUp(t *testing.T) {
	now := time.Now()
	s := &State{}
	it := Item{Kind: "refused", At: now, Who: "codex", Tokens: []string{"A"}, Why: "off-limits"}
	if !s.Tell(it) || s.Tell(it) || s.Items[0].Count != 2 {
		t.Errorf("%+v", s.Items)
	}
	if it.At = now.Add(25 * time.Hour); !s.Tell(it) {
		t.Error("a day later it is news again")
	}
}

func TestRefusalsPushNothingOut(t *testing.T) {
	s := &State{}
	s.Tell(Item{ID: "x", Kind: "new"})
	for i := range 3 * keepItems {
		s.Tell(Item{ID: "r", Kind: "refused", Folder: string(rune('a' + i))})
		s.trim()
	}
	if len(s.Items) != keepItems || s.Items[0].ID != "x" {
		t.Errorf("%d %+v", len(s.Items), s.Items[0])
	}
	for range 2 * keepItems {
		s.Tell(Item{ID: "n", Kind: "new"})
	}
	if s.trim(); len(s.Items) != keepItems {
		t.Errorf("%d", len(s.Items))
	}
}

func TestUpdateTogether(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alerts.json")
	first := func() *State { return &State{Known: map[string]time.Time{}, Used: map[string]bool{}} }
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Busy is what a command gets rather than waiting; on a slow machine twelve at once can take that long.
			err := ErrBusy
			for try := 0; errors.Is(err, ErrBusy) && try < 50; try++ {
				err = Update(p, first, func(s *State) bool { return s.Tell(Item{ID: string(rune('a' + i)), Kind: "new"}) })
			}
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if s, err := Load(p); err != nil || len(s.Items) != 12 {
		t.Errorf("%v %+v", err, s)
	}
}

// A key's hosts: the first days only learn; later a new host is news, once.
func TestLearnHost(t *testing.T) {
	s := &State{Known: map[string]time.Time{}, Used: map[string]bool{}}
	now := time.Now()
	if s.LearnHost("K", "a.example", now) || s.LearnHost("K", "b.example", now.Add(time.Hour)) {
		t.Fatal("news while learning")
	}
	later := now.Add(Learning + time.Hour)
	if s.LearnHost("K", "a.example", later) {
		t.Fatal("a known host was news")
	}
	if !s.LearnHost("K", "c.example", later) || s.LearnHost("K", "c.example", later) {
		t.Fatal("a new host: news once")
	}
	if s.LearnHost("OTHER", "c.example", later) {
		t.Fatal("another key starts learning of its own")
	}
}

func TestAllow(t *testing.T) {
	s := &State{}
	a := Allow{ID: "1", Token: "K", Program: "tofu", Owner: "aws", Label: "AWS"}
	if !s.Allow(a) || s.Allow(a) || len(s.Allowed) != 1 {
		t.Fatalf("added twice: %+v", s.Allowed)
	}
	if !s.Allows("K", "tofu", "aws") || s.Allows("K", "terraform", "aws") || s.Allows("OTHER", "tofu", "aws") || s.Allows("K", "tofu", "google") {
		t.Fatal("allows more or less than it was told")
	}
}

// An unanswered host alert stays, as one about something new does.
func TestHostAlertsStay(t *testing.T) {
	s := &State{Known: map[string]time.Time{}, Used: map[string]bool{}}
	s.Tell(Item{ID: "host", Kind: "host", Host: "x.example", At: time.Now()})
	for i := range keepItems + 20 {
		s.Tell(Item{ID: fmt.Sprint(i), Kind: "refused", Why: fmt.Sprint(i), At: time.Now()})
	}
	s.trim()
	if s.Items[0].ID != "host" || len(s.Items) != keepItems {
		t.Fatalf("pushed out: %d, first %s", len(s.Items), s.Items[0].ID)
	}
}

// Uses in SSH sessions: one alert a day for each key and address.
func TestTellRemote(t *testing.T) {
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	s := &State{}
	it := func(at time.Time, addr string, refused bool, keys ...string) Item {
		return Item{Kind: "remote", At: at, Tokens: keys, Addr: addr, Refused: refused, From: fmt.Sprint(at.Minute()), Command: "gh " + addr}
	}
	for i, c := range []struct {
		it   Item
		news bool
	}{
		{it(now, "192.0.2.7", false, "GH"), true},
		{it(now.Add(time.Minute), "192.0.2.7", false, "GH"), false}, // another command, same day: counted
		{it(now.Add(2*time.Minute), "192.0.2.7", false, "NPM"), true},
		{it(now.Add(3*time.Minute), "198.51.100.3", false, "GH"), true},
		{it(now.Add(4*time.Minute), "", false, "GH"), true},
		{it(now.Add(5*time.Minute), "", false, "GH"), false},
		{it(now.Add(6*time.Minute), "192.0.2.7", true, "GH"), true}, // refused is news of its own
		{it(now.Add(25*time.Hour), "192.0.2.7", false, "GH"), true}, // the next day
	} {
		if got := s.Tell(c.it); got != c.news {
			t.Errorf("%d: %v", i, got)
		}
	}
	if s.Items[0].Count != 2 || s.Items[0].Last != now.Add(time.Minute) {
		t.Errorf("not counted: %+v", s.Items[0])
	}
	// Seen already: the rest of that day stays quiet.
	s.Items[len(s.Items)-1].Open = false
	if s.Tell(it(now.Add(26*time.Hour), "192.0.2.7", false, "GH")) || s.Items[len(s.Items)-1].Open {
		t.Error("an answered alert came back the same day")
	}
}

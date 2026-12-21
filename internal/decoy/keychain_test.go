package decoy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeKeys struct {
	m    map[string]string
	fail error
}

func (k fakeKeys) Get(n string) (string, error) {
	if k.fail != nil {
		return "", k.fail
	}
	if v, ok := k.m[n]; ok {
		return v, nil
	}
	return "", ErrNoKey
}
func (k fakeKeys) Set(n, v string) error { k.m[n] = v; return k.fail }
func (k fakeKeys) Delete(n string) error { delete(k.m, n); return k.fail }

func TestKeychainDecoys(t *testing.T) {
	k := fakeKeys{m: map[string]string{"MINE": "untouched"}}
	steps := Plan([]string{"keychain"}, Options{Keys: k})
	if len(steps) != 2 || len(k.m) != 1 {
		t.Fatalf("planning wrote something, or %d steps", len(steps))
	}
	r := &Registry{}
	for _, s := range steps {
		p, err := Apply(s, time.Now())
		if err != nil || k.m[p.Item] == "" || strings.Contains(s.Shown, k.m[p.Item]) {
			t.Fatalf("%+v %v", p, err)
		}
		r.Placements = append(r.Placements, p)
		if hits := r.Matcher().FindString("curl -u " + k.m[p.Item] + ": x"); len(hits) != 1 || hits[0].Name != p.Item {
			t.Fatalf("its value isn't recognised: %+v", hits)
		}
	}
	for _, s := range Plan([]string{"keychain"}, Options{Keys: k, Have: r.Placements}) {
		if s.Skip == "" {
			t.Fatal("planted twice")
		}
	}
	// A key the user stored under the name since is theirs.
	mine, other := r.Placements[0], r.Placements[1]
	k.m[mine.Item] = "a real key"
	if st := State(mine, k); st != Changed {
		t.Fatal(st)
	}
	if st, err := Remove(mine, k); st != Changed || err != nil || k.m[mine.Item] != "a real key" {
		t.Fatal(st, err)
	}
	if st := State(other, fakeKeys{fail: errors.New("locked")}); st != Unknown {
		t.Fatal(st)
	}
	if _, err := Remove(other, nil); err == nil {
		t.Fatal("removed without a keychain")
	}
	if st, err := Remove(other, k); st != Removed || err != nil || len(k.m) != 2 {
		t.Fatal(st, err, len(k.m))
	}
	if st, _ := Remove(other, k); st != Gone {
		t.Fatal(st)
	}
	// Never over a key that is there, that the user has elsewhere, or blindly.
	full := fakeKeys{m: map[string]string{}}
	for _, n := range itemNames {
		full.m[n] = "real"
	}
	for _, o := range []Options{{Keys: full}, {Keys: k, Taken: func(string) bool { return true }}, {Keys: fakeKeys{fail: errors.New("locked")}}, {}} {
		for _, s := range Plan([]string{"keychain"}, o) {
			if _, err := Apply(s, time.Now()); s.Skip == "" || err == nil {
				t.Fatalf("%+v %v", s, err)
			}
		}
	}
	// One that appears between the plan and the write stays too.
	k = fakeKeys{m: map[string]string{}}
	steps = Plan([]string{"keychain"}, Options{Keys: k})
	k.m[steps[0].item] = "real"
	if _, err := Apply(steps[0], time.Now()); err == nil || k.m[steps[0].item] != "real" {
		t.Fatal("overwrote a key", err)
	}
}

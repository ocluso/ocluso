package health

import (
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/store"
)

var now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func ptr(t time.Time) *time.Time { return &t }

func TestExpiryWarnings(t *testing.T) {
	cases := []struct {
		name   string
		exp    time.Time
		level  Level
		status string
	}{
		{"far", now.Add(60 * 24 * time.Hour), OK, "ok"},
		{"soon", now.Add(10 * 24 * time.Hour), Warning, "expiring"},
		{"edge", now.Add(14 * 24 * time.Hour), Warning, "expiring"},
		{"expired", now.Add(-time.Hour), Critical, "expired"},
	}
	for _, c := range cases {
		r := Evaluate(&store.Token{Name: "T", CreatedAt: now, ExpiresAt: ptr(c.exp)}, now, 14)
		if r.Level != c.level || r.Status != c.status {
			t.Errorf("%s: got %v/%s want %v/%s (%v)", c.name, r.Level, r.Status, c.level, c.status, r.Reasons)
		}
	}
}

func TestRotationPolicy(t *testing.T) {
	tok := &store.Token{Name: "T", CreatedAt: now.Add(-80 * 24 * time.Hour), RotateEveryDays: 90}
	r := Evaluate(tok, now, 14)
	if r.Level != Warning || r.Status != "rotation_due" || *r.RotationInDays != 10 {
		t.Fatalf("got %+v", r)
	}
	tok.CreatedAt = now.Add(-100 * 24 * time.Hour)
	if r := Evaluate(tok, now, 14); r.Level != Critical || r.Status != "rotation_overdue" {
		t.Fatalf("got %+v", r)
	}
	rot := now.Add(-time.Hour) // rotation resets the clock
	tok.RotatedAt = &rot
	if r := Evaluate(tok, now, 14); r.Level != OK {
		t.Fatalf("after rotation got %+v", r)
	}
}

func TestCheckResultsAndWorst(t *testing.T) {
	tok := &store.Token{Name: "T", Provider: "github", CreatedAt: now,
		ExpiresAt: ptr(now.Add(5 * 24 * time.Hour)),
		LastCheck: &store.CheckResult{At: now, Status: "invalid", Message: "HTTP 401"}}
	r := Evaluate(tok, now, 14)
	if r.Level != Critical || r.Status != "invalid" || len(r.Reasons) != 2 {
		t.Fatalf("got %+v", r)
	}
	tok.LastCheck.Status = "error"
	if r := Evaluate(tok, now, 14); r.Level != Unknown {
		t.Fatalf("got %+v", r)
	}
	tok.LastCheck = nil
	tok.ExpiresAt = nil
	if r := Evaluate(tok, now, 14); r.Level != OK || r.Status != "unchecked" {
		t.Fatalf("got %+v", r)
	}
	if Worst(Warning, Unknown) != Unknown || Worst(Critical, Unknown) != Critical {
		t.Fatal("severity ordering")
	}
}

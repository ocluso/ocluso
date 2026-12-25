// Package health computes a token's status from metadata alone (no network).
package health

import (
	"fmt"
	"time"

	"github.com/ocluso/ocluso/internal/store"
)

// Level follows Nagios plugin conventions, so `ocluso check` exit codes
// are directly usable from cron/monitoring: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN.
type Level int

const (
	OK       Level = 0
	Warning  Level = 1
	Critical Level = 2
	Unknown  Level = 3
)

func (l Level) String() string {
	switch l {
	case OK:
		return "ok"
	case Warning:
		return "warning"
	case Critical:
		return "critical"
	}
	return "unknown"
}

// Severity orders levels for "worst of": Unknown sits between Warning and Critical.
func (l Level) Severity() int {
	switch l {
	case OK:
		return 0
	case Warning:
		return 1
	case Unknown:
		return 2
	}
	return 3
}

// Worst returns the more severe level.
func Worst(a, b Level) Level {
	if b.Severity() > a.Severity() {
		return b
	}
	return a
}

// Report is a token's computed health.
type Report struct {
	Level   Level    `json:"level"`
	Status  string   `json:"status"` // ok|expiring|expired|rotation_due|rotation_overdue|old_copy|invalid|check_error|unchecked
	Reasons []string `json:"reasons"`
	// Dates for UIs.
	ExpiresInDays  *int       `json:"expires_in_days,omitempty"`
	RotationDue    *time.Time `json:"rotation_due,omitempty"`
	RotationInDays *int       `json:"rotation_in_days,omitempty"`
}

// days rounds to the nearest whole day (so "--expires 6d" reads "6 days").
func days(d time.Duration) int {
	if d < 0 {
		return -int((-d + 12*time.Hour) / (24 * time.Hour))
	}
	return int((d + 12*time.Hour) / (24 * time.Hour))
}

func plural(n int, w string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, w)
	}
	return fmt.Sprintf("%d %ss", n, w)
}

// Evaluate computes health for t at time now with warning window warnDays.
func Evaluate(t *store.Token, now time.Time, warnDays int) Report {
	r := Report{Level: OK, Status: "ok"}
	warn := time.Duration(warnDays) * 24 * time.Hour
	set := func(l Level, status, reason string) {
		r.Reasons = append(r.Reasons, reason)
		if l.Severity() > r.Level.Severity() {
			r.Level, r.Status = l, status
		}
	}

	if t.ExpiresAt != nil {
		left := t.ExpiresAt.Sub(now)
		d := days(left)
		r.ExpiresInDays = &d
		switch {
		case left <= 0:
			set(Critical, "expired", fmt.Sprintf("expired %s ago (%s)", plural(-d, "day"), t.ExpiresAt.Format("2006-01-02")))
		case left <= warn:
			set(Warning, "expiring", fmt.Sprintf("expires in %s (%s)", plural(d, "day"), t.ExpiresAt.Format("2006-01-02")))
		}
	}
	if t.RotateEveryDays > 0 {
		due := t.LastRotated().Add(time.Duration(t.RotateEveryDays) * 24 * time.Hour)
		r.RotationDue = &due
		left := due.Sub(now)
		d := days(left)
		r.RotationInDays = &d
		switch {
		case left <= 0:
			set(Critical, "rotation_overdue", fmt.Sprintf("rotation overdue by %s (policy: every %d days)", plural(-d, "day"), t.RotateEveryDays))
		case left <= warn:
			set(Warning, "rotation_due", fmt.Sprintf("rotation due in %s (policy: every %d days)", plural(d, "day"), t.RotateEveryDays))
		}
	}
	for _, c := range t.Old() {
		set(Warning, "old_copy", "an old value is still in "+c.String()+" (see: ocluso send "+t.Name+")")
	}
	if lc := t.LastCheck; lc != nil {
		switch lc.Status {
		case "invalid":
			set(Critical, "invalid", "last check failed: "+lc.Message)
		case "error":
			set(Unknown, "check_error", "last check could not complete: "+lc.Message)
		}
	} else if t.Provider != "" || t.Check != nil {
		if r.Status == "ok" {
			r.Status = "unchecked"
		}
		r.Reasons = append(r.Reasons, "never checked (run `ocluso check`)")
	}
	return r
}

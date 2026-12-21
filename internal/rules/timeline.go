package rules

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
)

// changes lists the times after now at which a rule with when that is about u
// may start or stop holding, up to until.
func changes(sets []*Set, u Use, until time.Time) []time.Time {
	seen := map[int64]bool{}
	var out []time.Time
	add := func(x *Rule) {
		if x.When == nil || !x.Matches(u) {
			return
		}
		for _, c := range x.When.Changes(u.now(), x.zone(u).Loc, until) {
			if !seen[c.Unix()] {
				seen[c.Unix()] = true
				out = append(out, c)
			}
		}
	}
	for _, s := range sets {
		if s == nil {
			continue
		}
		for _, k := range s.Keys {
			if !k.off() && k.Covers(u.Key, u.Provider) {
				for i := range k.Rules {
					add(&k.Rules[i])
				}
			}
		}
		for i := range s.Rules {
			if s.Rules[i].coversKey(u.Key, u.Provider) {
				add(&s.Rules[i])
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	return out
}

// OpensAt is when a use that is refused now would no longer be, worked out
// from every rule that holds. ok is false if no time ahead opens it (it isn't
// closed by a time, or not within a year).
func OpensAt(sets []*Set, u Use) (at time.Time, ok bool) {
	now := u.now()
	r := Decide(sets, noRate(u))
	if !r.Timed || r.Decision.Kind != Deny {
		return time.Time{}, false
	}
	for _, c := range changes(sets, u, now.Add(horizon)) {
		v := noRate(u)
		v.Now = c
		if Decide(sets, v).Decision.Kind != Deny {
			return c, true
		}
	}
	return time.Time{}, false
}

// ClosesAt is the first time after now, up to until, at which a rule with
// when makes u stricter than d: an approved window ends there.
func ClosesAt(sets []*Set, u Use, d Decision, until time.Time) (at time.Time, ok bool) {
	for _, c := range changes(sets, u, until) {
		v := noRate(u)
		v.Now = c
		if Decide(sets, v).Decision.Stricter(d) {
			return c, true
		}
	}
	return time.Time{}, false
}

// noRate is u without counting: looking ahead must not add uses.
func noRate(u Use) Use {
	if u.Now.IsZero() {
		u.Now = time.Now()
	}
	if u.Rate != nil {
		u.Rate = func(*Rule) bool { return false }
	}
	return u
}

// Spoken says a time ahead the way a person would: "15:00", "Monday 08:00",
// "4 Jan 00:00".
func Spoken(at, now time.Time, z Zone) string {
	at, now = at.In(z.Loc), now.In(z.Loc)
	switch y, d := at.Sub(now), ymd(at)-ymd(now); {
	case d == 0:
		return at.Format("15:04")
	case d == 1 || at.Format("2006-01-02") == now.AddDate(0, 0, 1).Format("2006-01-02"):
		return "tomorrow " + at.Format("15:04")
	case y < 6*24*time.Hour:
		return at.Format("Monday 15:04")
	case at.Year() == now.Year():
		return at.Format("2 Jan 15:04")
	}
	return at.Format("2 Jan 2006 15:04")
}

// Sentence says why a key is closed to a use, from the rules that closed it:
// "GITHUB_TOKEN is closed to AI agents at weekends (rule 2 in rules.toml)".
func Sentence(key string, act Action, r Result) string {
	if len(r.Rules) == 0 {
		who := ""
		if r.who != "" {
			who = " " + toWhom(r.who)
		}
		return fmt.Sprintf("%s is closed for %s actions%s, such as %s (%s)", key, act.Class, who, act.Label, strings.Join(r.Because, "; "))
	}
	x := r.Rules[0]
	var b strings.Builder
	b.WriteString(key)
	b.WriteString(" is closed")
	switch {
	case x.Command != "":
		fmt.Fprintf(&b, " to %q", x.Command)
	case x.Action == "clone":
		b.WriteString(" to cloning")
	case x.Action == "workflow":
		b.WriteString(" to running workflows")
	case x.Action == "read-secret":
		b.WriteString(" to reading keys and secrets")
	case len(x.Classes) > 0:
		var cs []string
		for _, c := range x.Classes {
			cs = append(cs, c.String())
		}
		fmt.Fprintf(&b, " for %s actions", strings.Join(cs, " and "))
	}
	if x.Who != "" {
		b.WriteString(" " + toWhom(x.Who))
	}
	if x.Folder != "" {
		fmt.Fprintf(&b, " in %s", x.Folder)
	}
	if x.When != nil {
		fmt.Fprintf(&b, " %s", whenWords(x.When.Text))
	}
	if x.Rate != nil {
		fmt.Fprintf(&b, " after %s", x.Rate.Text)
	}
	fmt.Fprintf(&b, " (%s)", r.Because[0])
	return b.String()
}

// toWhom says whom a key is closed to.
func toWhom(who string) string {
	switch who {
	case "agents":
		return "to AI agents"
	case "ssh":
		return "over SSH"
	case "nobody":
		return "with nobody at the Mac"
	}
	return "to " + agent.Label(who)
}

func whenWords(s string) string {
	switch l := strings.ToLower(s); {
	case l == "weekends", l == "weekdays":
		return "at " + l
	case strings.HasPrefix(l, "outside "):
		return s
	case strings.Contains(l, ".."):
		return "from " + strings.Replace(s, "..", " to ", 1)
	}
	return "at " + s
}

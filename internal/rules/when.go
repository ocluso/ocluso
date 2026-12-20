package rules

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// When: a rule can hold only at set times. A rule without one holds always.
//
//	weekends, weekdays
//	Mon-Fri 08:00-19:00, Sat, Mon,Wed 09:00-12:00, 22:00-06:00 (every day, over midnight)
//	2026-12-22..2027-01-04 (inclusive), 2026-12-25
//	outside Mon-Fri 08:00-19:00
//
// and a list of these, any one of which holds. Times are in the laptop's
// system time zone, unless the rule names one (tz). The zone is read from the
// system, never from the TZ variable (see SystemZone): a command run with
// another TZ must not move a closed period.
type When struct {
	Text  string
	List  []string // as written
	parts []whenPart
}

type whenPart struct {
	outside bool
	// days of the week, Sunday = 0. All seven if none were named.
	days [7]bool
	// minutes after midnight; from == to == 0: the whole day. to < from: over midnight.
	from, to int
	hours    bool
	// a date range, inclusive, as yyyymmdd; 0 if none
	first, last int
}

var dayNames = map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

// ParseWhen reads one or more forms, given as a list.
func ParseWhen(list []string) (*When, error) {
	if len(list) == 0 {
		return nil, errors.New("when is empty")
	}
	w := &When{Text: strings.Join(list, ", "), List: list}
	for _, s := range list {
		p, err := parseWhenPart(s)
		if err != nil {
			return nil, fmt.Errorf("when %q: %w", s, err)
		}
		w.parts = append(w.parts, p)
	}
	return w, nil
}

func parseWhenPart(s string) (whenPart, error) {
	var p whenPart
	f := strings.Fields(strings.ToLower(s))
	if len(f) > 0 && f[0] == "outside" {
		p.outside, f = true, f[1:]
	}
	if len(f) == 0 || len(f) > 2 {
		return p, errors.New(`say weekends, weekdays, "Mon-Fri 08:00-19:00", a date range like "2026-12-22..2027-01-04", or "outside" one of them`)
	}
	switch {
	case len(f) == 1 && f[0] == "weekends":
		p.days[0], p.days[6] = true, true
		return p, nil
	case len(f) == 1 && f[0] == "weekdays":
		for d := 1; d <= 5; d++ {
			p.days[d] = true
		}
		return p, nil
	case len(f) == 1 && strings.Contains(f[0], "-") && len(f[0]) >= 10 && f[0][4] == '-':
		a, b, ok := strings.Cut(f[0], "..")
		if !ok {
			b = a
		}
		x, err := parseDate(a)
		if err != nil {
			return p, err
		}
		y, err := parseDate(b)
		if err != nil {
			return p, err
		}
		if y < x {
			return p, errors.New("the range ends before it starts")
		}
		p.first, p.last = x, y
		for d := range p.days {
			p.days[d] = true
		}
		return p, nil
	}
	rest := f
	if !strings.Contains(rest[0], ":") { // days first
		ds, err := parseDays(rest[0])
		if err != nil {
			return p, err
		}
		p.days, rest = ds, rest[1:]
	} else {
		for d := range p.days {
			p.days[d] = true
		}
	}
	if len(rest) == 1 {
		a, b, ok := strings.Cut(rest[0], "-")
		if !ok {
			return p, errors.New("hours are like 08:00-19:00")
		}
		x, err := parseClock(a)
		if err != nil {
			return p, err
		}
		y, err := parseClock(b)
		if err != nil {
			return p, err
		}
		if x == y {
			return p, errors.New("the hours start and end at the same time")
		}
		p.from, p.to, p.hours = x, y, true
	} else if len(rest) > 1 {
		return p, errors.New("days, then hours: Mon-Fri 08:00-19:00")
	}
	return p, nil
}

func parseDays(s string) (out [7]bool, _ error) {
	for _, part := range strings.Split(s, ",") {
		a, b, rng := strings.Cut(part, "-")
		x, ok := dayNames[a]
		if !ok {
			return out, fmt.Errorf("%q is not a day; Mon, Tue, … Sun", a)
		}
		if !rng {
			out[x] = true
			continue
		}
		y, ok := dayNames[b]
		if !ok {
			return out, fmt.Errorf("%q is not a day; Mon, Tue, … Sun", b)
		}
		for d := x; ; d = (d + 1) % 7 {
			out[d] = true
			if d == y {
				break
			}
		}
	}
	return out, nil
}

func parseClock(s string) (int, error) {
	h, m, ok := strings.Cut(s, ":")
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if !ok || err1 != nil || err2 != nil || len(m) != 2 || hh < 0 || hh > 24 || mm < 0 || mm > 59 || hh == 24 && mm != 0 {
		return 0, fmt.Errorf("%q is not a time like 08:00", s)
	}
	return hh*60 + mm, nil
}

func parseDate(s string) (int, error) {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a date like 2026-12-22", s)
	}
	return ymd(t), nil
}

func ymd(t time.Time) int { return t.Year()*10000 + int(t.Month())*100 + t.Day() }

// Holds reports whether t falls in the times, as read in loc.
func (w *When) Holds(t time.Time, loc *time.Location) bool {
	if w == nil {
		return true
	}
	t = t.In(loc)
	for _, p := range w.parts {
		if p.holds(t) {
			return true
		}
	}
	return false
}

func (p whenPart) holds(t time.Time) bool {
	return p.inside(t) != p.outside
}

func (p whenPart) inside(t time.Time) bool {
	if p.first != 0 {
		d := ymd(t)
		return d >= p.first && d <= p.last
	}
	min := t.Hour()*60 + t.Minute()
	day := int(t.Weekday())
	switch {
	case !p.hours:
		return p.days[day]
	case p.from < p.to:
		return p.days[day] && min >= p.from && min < p.to
	default: // over midnight: from the evening of a named day to the next morning
		return p.days[day] && min >= p.from || p.days[(day+6)%7] && min < p.to
	}
}

// edges are the minutes of the day at which w can change: midnight, and
// every hour named.
func (w *When) edges() []int {
	m := map[int]bool{0: true}
	for _, p := range w.parts {
		if p.hours {
			m[p.from%(24*60)], m[p.to%(24*60)] = true, true
		}
	}
	var out []int
	for x := range m {
		out = append(out, x)
	}
	sort.Ints(out)
	return out
}

// horizon is how far ahead changes are looked for.
const horizon = 400 * 24 * time.Hour

// Changes lists the times after t, up to a horizon, at which w may start or
// stop holding: every midnight and named hour, in loc. Daylight saving moves
// some of them, which is why they are worked out per day.
func (w *When) Changes(t time.Time, loc *time.Location, until time.Time) []time.Time {
	if w == nil {
		return nil
	}
	var out []time.Time
	t = t.In(loc)
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
	for ; !day.After(until); day = day.AddDate(0, 0, 1) {
		for _, m := range w.edges() {
			c := time.Date(day.Year(), day.Month(), day.Day(), m/60, m%60, 0, 0, loc)
			if c.After(t) && !c.After(until) {
				out = append(out, c)
			}
		}
	}
	return out
}

// --- the time zone ---------------------------------------------------------------

// Zone is a time zone and the name it is shown with.
type Zone struct {
	Name string
	Loc  *time.Location
}

// localtime is the system's zone file. Tests change it.
var localtime = "/etc/localtime"

// SetLocaltime points SystemZone at another file, for tests.
func SetLocaltime(p string) { localtime = p }

// SystemZone is the Mac's own time zone, read from /etc/localtime, which only
// an administrator can change. Never TZ, and never ZONEINFO: both are set by
// whoever starts the command.
func SystemZone() (Zone, error) {
	b, err := os.ReadFile(localtime)
	if err != nil {
		return Zone{}, fmt.Errorf("the system's time zone can't be read (%v)", err)
	}
	name := "local time"
	if target, err := os.Readlink(localtime); err == nil {
		if i := strings.Index(target, "zoneinfo/"); i >= 0 {
			name = target[i+len("zoneinfo/"):]
		}
	}
	loc, err := time.LoadLocationFromTZData(name, b)
	if err != nil {
		return Zone{}, fmt.Errorf("the system's time zone can't be read (%v)", err)
	}
	return Zone{Name: name, Loc: loc}, nil
}

// zoneDirs are where named zones are read from, never ZONEINFO.
var zoneDirs = []string{"/var/db/timezone/zoneinfo", "/usr/share/zoneinfo"}

// NamedZone reads a zone a rule names (tz = "Europe/London").
func NamedZone(name string) (Zone, error) {
	if name == "UTC" {
		return Zone{Name: "UTC", Loc: time.UTC}, nil
	}
	if name == "" || strings.Contains(name, "..") || strings.HasPrefix(name, "/") || strings.ContainsAny(name, " \\") {
		return Zone{}, fmt.Errorf("tz %q: a zone like Europe/London", name)
	}
	for _, d := range zoneDirs {
		b, err := os.ReadFile(filepath.Join(d, name))
		if err != nil {
			continue
		}
		loc, err := time.LoadLocationFromTZData(name, b)
		if err == nil {
			return Zone{Name: name, Loc: loc}, nil
		}
	}
	return Zone{}, fmt.Errorf("tz %q: this Mac doesn't know that zone; a zone like Europe/London", name)
}

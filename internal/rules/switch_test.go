package rules

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Every table and rule of this file, marked where its switch goes.
const switchable = `watch = false

[key.GITHUB_TOKEN]#1
read = "allow"
write = "touch-id 15m"
unknown = "notify"

[key.GITHUB_TOKEN.agents]#2
write = "deny"

[key.GITHUB_TOKEN.ssh]#3
read = "deny"

[[key.GITHUB_TOKEN.rule]]#4
command = "gh release *"
do = "deny"

[[rule]]#5
keys = ["GITHUB_TOKEN"]
class = "admin"
when = "weekends"
decision = "deny"

[[rule]]#6
who = "agents"
class = "read"
decision = "notify"
then = "pause"
`

// section is the marked table, from its header to the blank line after it.
func section(t *testing.T, n string) (all, header string) {
	t.Helper()
	for _, s := range strings.Split(switchable, "\n\n") {
		if h, _, _ := strings.Cut(s, "\n"); strings.HasSuffix(h, "#"+n) {
			return s, h
		}
	}
	t.Fatalf("no section %s", n)
	return "", ""
}

func switchUses() []Use {
	var out []Use
	sat, mon := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC), time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	utc := &Zone{Name: "UTC", Loc: time.UTC}
	for _, cmd := range []string{"gh pr list", "gh pr create", "gh secret set X", "gh release create v1", "make deploy", "gh version"} {
		w := strings.Fields(cmd)
		for _, who := range []Who{{}, {Agent: "codex"}, {Remote: true}, {Agent: "claude-code", Remote: true}} {
			for _, now := range []time.Time{sat, mon} {
				out = append(out, Use{Key: "GITHUB_TOKEN", Provider: "github", Action: Classify(w[0], w[1:]), Who: who, Folder: "/x", Now: now, Zone: utc})
			}
		}
	}
	return out
}

func TestOffIsAsIfDeleted(t *testing.T) {
	// Off and gone decide the same for every use, for each table on its own and
	// for all but one; [key.X] takes those under it with it.
	off := func(ns ...string) (switched, deleted *Set) {
		a, b := switchable, switchable
		for _, n := range ns {
			all, h := section(t, n)
			a = strings.Replace(a, h+"\n", h+"\nenabled = false\n", 1)
			b = strings.Replace(b, all, "", 1)
		}
		if slices.Contains(ns, "1") {
			for _, n := range []string{"2", "3", "4"} {
				all, _ := section(t, n)
				b = strings.Replace(b, all, "", 1)
			}
		}
		return mustParse(t, a), mustParse(t, b)
	}
	for _, ns := range [][]string{{"1"}, {"2"}, {"3"}, {"4"}, {"5"}, {"6"}, {"2", "3", "4"}, {"1", "5"}, {"1", "5", "6"}, {"2", "3", "4", "5", "6"}} {
		a, b := off(ns...)
		for _, u := range switchUses() {
			x, y := Decide([]*Set{a}, u), Decide([]*Set{b}, u)
			if x.Decision != y.Decision || x.Ruled != y.Ruled || x.Timed != y.Timed || !slices.Equal(x.Then, y.Then) {
				t.Errorf("off %v, %s by %s on %s: %v ruled=%v, deleted: %v ruled=%v", ns, u.Action.Label, u.Who, u.Now.Weekday(), x.Decision, x.Ruled, y.Decision, y.Ruled)
			}
			at1, ok1 := OpensAt([]*Set{a}, u)
			at2, ok2 := OpensAt([]*Set{b}, u)
			if ok1 != ok2 || !at1.Equal(at2) {
				t.Errorf("off %v, %s: opens %v %v, deleted: %v %v", ns, u.Action.Label, at1, ok1, at2, ok2)
			}
		}
	}
	// A key whose only tables are off behaves as one without rules, also for
	// what ocluso can't sort.
	s := mustParse(t, "watch = false\n[key.A.agents]\nenabled = false\nwrite = \"deny\"\n[[key.A.rule]]\nenabled = false\ncommand = \"x\"\ndo = \"deny\"\n")
	if r := Decide([]*Set{s}, Use{Key: "A", Action: Classify("x", nil), Who: Who{Agent: "codex"}}); r.Ruled {
		t.Errorf("all off, still ruled: %+v", r)
	}
	// enabled = true says nothing new.
	all := switchable
	for _, n := range []string{"1", "2", "3", "4", "5", "6"} {
		_, h := section(t, n)
		all = strings.Replace(all, h+"\n", h+"\nenabled = true\n", 1)
	}
	on, plain := mustParse(t, all), mustParse(t, switchable)
	for _, u := range switchUses() {
		if x, y := Decide([]*Set{on}, u), Decide([]*Set{plain}, u); x.Decision != y.Decision {
			t.Errorf("enabled = true: %s by %s: %v, want %v", u.Action.Label, u.Who, x.Decision, y.Decision)
		}
	}
}

func TestTurningOffWaitsForTheSignature(t *testing.T) {
	// The applied copy and the file both count, so a switch only makes things
	// stricter until it is signed.
	_, h := section(t, "2")
	on, off := mustParse(t, switchable), mustParse(t, strings.Replace(switchable, h+"\n", h+"\nenabled = false\n", 1))
	u := Use{Key: "GITHUB_TOKEN", Action: Classify("gh", []string{"pr", "create"}), Who: Who{Agent: "codex"}}
	if r := Decide([]*Set{on, off}, u); r.Decision.Kind != Deny {
		t.Errorf("off, not signed: %v", r.Decision)
	}
	if r := Decide([]*Set{off, on}, u); r.Decision.Kind != Deny {
		t.Errorf("on again, not signed: %v", r.Decision)
	}
}

func TestSwitchRefuses(t *testing.T) {
	for _, src := range []string{
		"enabled = false\n",                          // the whole file: that is watch, or no file
		"[key.A]\nenabled = \"false\"\n",             // a string
		"[key.A]\nenabled = no\n",                    //
		"[key.A]\nenabled = true\nenabled = false\n", // twice
		"[[rule]]\nenabled = false\nwho = \"robots\"\nkeys = [\"A\"]\nclass = \"read\"\ndecision = \"deny\"\n", // off, and still checked
		"[[rule]]\nenabled = false\n",
	} {
		if _, err := Parse(src, "rules.toml", ""); err == nil {
			t.Errorf("accepted:\n%s", src)
		}
	}
}

func TestEntries(t *testing.T) {
	src := "watch = false\n\n# mine\n[key.\"A.B\"]\nread = \"allow\"\n\n[ key.\"A.B\".agents ]\nwrite = \"deny\"\nenabled = false   # for now\n# more\n\n" +
		"[[rule]]\nkeys = [\"A\"]\nclass = \"admin\"\ndecision = \"deny\"\n[[provider.github.rule]]\ncommand = \"gh release *\"\ndo = \"deny\"\n[[rule]]\nwho = \"agents\"\nclass = \"read\"\nenabled = false\ndecision = \"deny\"\n"
	s := mustParse(t, src)
	lines := strings.Split(src, "\n")
	type place struct {
		name             string
		line, end, swtch int
		on               bool
	}
	want := []place{{`key."A.B"`, 4, 5, 0, true}, {`key."A.B".agents`, 7, 9, 9, false}, {"rule", 12, 15, 0, true}, {"provider.github.rule", 16, 18, 0, true}, {"rule", 19, 23, 22, false}}
	if len(s.Entries) != len(want) {
		t.Fatalf("%d entries", len(s.Entries))
	}
	for i, e := range s.Entries {
		if got := (place{e.Name, e.Line, e.End, e.Switch, e.Enabled()}); got != want[i] {
			t.Errorf("entry %d: %+v, want %+v", i, got, want[i])
		}
		if !strings.HasPrefix(lines[e.Line-1], "[") {
			t.Errorf("entry %d: line %d is %q", i, e.Line, lines[e.Line-1])
		}
	}
	if got := s.Entries[3].Sentence(); got != `Everyone, you included, may not use any github key to run "gh release *".` {
		t.Errorf("sentence: %s", got)
	}
	// The numbers are RuleSpans', which proposals use.
	spans := RuleSpans(src)
	if len(spans) != 2 || spans[1].Start+1 != s.Entries[4].Line || spans[1].Index != s.Entries[4].Rule.Index {
		t.Errorf("spans %+v", spans)
	}
	if s := mustParse(t, "[key.A]\nenabled = false\nread = \"deny\"\n[key.A.agents]\nread = \"deny\"\n"); s.Entries[0].OffBy() != "" || s.Entries[1].OffBy() != "key.A" || !s.Entries[1].Enabled() {
		t.Error("a table under one that is off doesn't say so")
	}
}

func TestOffIsSaid(t *testing.T) {
	src := switchable
	for _, n := range []string{"2", "5"} {
		_, h := section(t, n)
		src = strings.Replace(src, h+"\n", h+"\nenabled = false\n", 1)
	}
	s := mustParse(t, src)
	out := strings.Join(Explain([]*Set{s}, "GITHUB_TOKEN", "github"), "\n")
	for _, want := range []string{"agents write = deny (off)", "[[rule]] 1 (GITHUB_TOKEN, admin, weekends) = deny (off)", "ssh read = deny\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("explain doesn't say %q:\n%s", want, out)
		}
	}
	if off := s.Off(); len(off) != 2 || off[0] != "[key.GITHUB_TOKEN.agents]: write = deny" || !strings.HasPrefix(off[1], "[[rule]] 1: ") {
		t.Errorf("off: %q", off)
	}
	if got := TurnedOff(mustParse(t, switchable), s); !slices.Equal(got, s.Off()) {
		t.Errorf("turned off: %q", got)
	}
	if got := TurnedOff(s, s); len(got) != 0 {
		t.Errorf("turned off, but was off: %q", got)
	}
	// ocluso's own form keeps the switch, and says it.
	x := s.Rules[0]
	again := mustParse(t, x.TOML("/Users/me"))
	if !again.Rules[0].Off || !strings.HasPrefix(x.Describe(), "Off, so it holds for nothing: ") {
		t.Errorf("rendered: %s%s", x.TOML("/Users/me"), x.Describe())
	}
}

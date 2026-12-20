package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func zone(t *testing.T, name string) *Zone {
	t.Helper()
	z, err := NamedZone(name)
	if err != nil {
		t.Skipf("no zone %s here: %v", name, err)
	}
	return &z
}

func at(t *testing.T, z *Zone, s string) time.Time {
	t.Helper()
	x, err := time.ParseInLocation("2006-01-02 15:04", s, z.Loc)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func when(t *testing.T, s ...string) *When {
	t.Helper()
	w, err := ParseWhen(s)
	if err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	return w
}

// Each form at its edges. 2026-12-18 is a Friday.
func TestWhenEdges(t *testing.T) {
	z := zone(t, "Europe/London")
	for _, c := range []struct {
		when []string
		at   string
		want bool
	}{
		{[]string{"weekends"}, "2026-12-18 23:59", false},
		{[]string{"weekends"}, "2026-12-19 00:00", true},
		{[]string{"weekends"}, "2026-12-20 23:59", true},
		{[]string{"weekends"}, "2026-12-21 00:00", false},
		{[]string{"weekdays"}, "2026-12-21 00:00", true},
		{[]string{"Mon-Fri 08:00-19:00"}, "2026-12-18 07:59", false},
		{[]string{"Mon-Fri 08:00-19:00"}, "2026-12-18 08:00", true},
		{[]string{"Mon-Fri 08:00-19:00"}, "2026-12-18 18:59", true},
		{[]string{"Mon-Fri 08:00-19:00"}, "2026-12-18 19:00", false},
		{[]string{"Mon-Fri 08:00-19:00"}, "2026-12-19 10:00", false},
		{[]string{"outside Mon-Fri 08:00-19:00"}, "2026-12-19 10:00", true},
		{[]string{"outside Mon-Fri 08:00-19:00"}, "2026-12-18 10:00", false},
		{[]string{"outside Mon-Fri 08:00-19:00"}, "2026-12-18 19:00", true},
		{[]string{"Fri 22:00-06:00"}, "2026-12-18 22:00", true},
		{[]string{"Fri 22:00-06:00"}, "2026-12-19 05:59", true},
		{[]string{"Fri 22:00-06:00"}, "2026-12-19 06:00", false},
		{[]string{"Fri 22:00-06:00"}, "2026-12-17 23:00", false},
		{[]string{"22:00-06:00"}, "2026-12-17 23:00", true},
		{[]string{"Sat,Sun"}, "2026-12-19 12:00", true},
		{[]string{"Sat-Mon"}, "2026-12-21 12:00", true},
		{[]string{"2026-12-22..2027-01-04"}, "2026-12-21 23:59", false},
		{[]string{"2026-12-22..2027-01-04"}, "2026-12-22 00:00", true},
		{[]string{"2026-12-22..2027-01-04"}, "2027-01-04 23:59", true},
		{[]string{"2026-12-22..2027-01-04"}, "2027-01-05 00:00", false},
		{[]string{"2026-12-25"}, "2026-12-25 13:00", true},
		{[]string{"2026-12-25"}, "2026-12-26 00:00", false},
		{[]string{"weekends", "2026-12-25"}, "2026-12-25 13:00", true},
		{[]string{"weekends", "2026-12-25"}, "2026-12-24 13:00", false},
	} {
		if got := when(t, c.when...).Holds(at(t, z, c.at), z.Loc); got != c.want {
			t.Errorf("%q at %s: %v, want %v", c.when, c.at, got, c.want)
		}
	}
}

// Daylight saving: London goes from 01:00 to 02:00 on 29 March 2026 and back
// from 02:00 to 01:00 on 25 October 2026. An hour rule holds by the clock on
// the wall either way.
func TestWhenDaylightSaving(t *testing.T) {
	z := zone(t, "Europe/London")
	w := when(t, "08:00-19:00")
	spring := time.Date(2026, 3, 29, 7, 59, 0, 0, time.UTC) // 08:59 BST
	if !w.Holds(spring, z.Loc) {
		t.Errorf("08:59 summer time should hold")
	}
	if w.Holds(time.Date(2026, 3, 29, 6, 59, 0, 0, time.UTC), z.Loc) { // 07:59 BST
		t.Errorf("07:59 summer time should not hold")
	}
	autumn := time.Date(2026, 10, 25, 8, 0, 0, 0, time.UTC) // 08:00 GMT
	if !w.Holds(autumn, z.Loc) || w.Holds(autumn.Add(-time.Minute), z.Loc) {
		t.Errorf("08:00 winter time is the edge")
	}
	// The change after Saturday 18:00 summer time is Monday 00:00, wall clock.
	ch := when(t, "weekends").Changes(time.Date(2026, 10, 24, 17, 0, 0, 0, time.UTC), z.Loc, time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC))
	var got []string
	for _, c := range ch {
		got = append(got, c.In(z.Loc).Format("Mon 15:04 MST"))
	}
	if strings.Join(got, ",") != "Sun 00:00 BST,Mon 00:00 GMT" {
		t.Errorf("changes: %v", got)
	}
}

func TestWhenRefuses(t *testing.T) {
	for _, s := range []string{"sometimes", "Mon-Fry", "Mon-Fri 8-19", "Mon-Fri 08:00", "08:00-08:00", "2026-13-01", "2027-01-04..2026-12-22", "outside", "Mon 08:00-19:00 extra", "25:00-26:00"} {
		if _, err := ParseWhen([]string{s}); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

const timeRules = `
watch = false

[[rule]]
keys = ["STRIPE_LIVE_KEY"]
who = "agents"
when = "weekends"
decision = "deny"

[[rule]]
keys = ["GITHUB_TOKEN"]
class = "admin"
when = "2026-12-22..2027-01-04"
decision = "deny"

[[rule]]
folder = "~/infra"
class = "write"
when = "outside Mon-Fri 08:00-19:00"
decision = "touch-id each"

[key.GITHUB_TOKEN]
read = "allow"
write = "touch-id 1h"
admin = "touch-id each"

[[key.GITHUB_TOKEN.rule]]
command = "gh pr create *"
when = "Mon-Fri 18:00-19:00"
do = "deny"
`

func TestTimeRules(t *testing.T) {
	z := zone(t, "Europe/London")
	s := mustParse(t, timeRules)
	use := func(key string, cmd []string, agent string, dir, now string) Use {
		return Use{Key: key, Action: Classify(cmd[0], cmd[1:]), Who: Who{Agent: agent}, Folder: dir, Now: at(t, z, now), Zone: z}
	}
	// Closed to agents at weekends; a person may.
	u := use("STRIPE_LIVE_KEY", []string{"stripe", "charges", "list"}, "claude-code", "/x", "2026-12-19 10:00")
	r := Decide([]*Set{s}, u)
	if r.Decision.Kind != Deny || !r.Timed {
		t.Fatalf("weekend: %+v", r)
	}
	if got := Sentence("STRIPE_LIVE_KEY", u.Action, r); !strings.Contains(got, "closed to AI agents at weekends") {
		t.Errorf("sentence: %s", got)
	}
	open, ok := OpensAt([]*Set{s}, u)
	if !ok || open.In(z.Loc).Format("Mon 2006-01-02 15:04") != "Mon 2026-12-21 00:00" {
		t.Errorf("opens again: %v %v", open, ok)
	}
	if Spoken(open, u.Now, *z) != "Monday 00:00" {
		t.Errorf("spoken: %s", Spoken(open, u.Now, *z))
	}
	u.Who.Agent = ""
	if r := Decide([]*Set{s}, u); r.Ruled {
		t.Errorf("a person was held by an agents rule: %+v", r)
	}
	// A freeze: admin closed until the last day ends.
	u = use("GITHUB_TOKEN", []string{"gh", "release", "create", "v1"}, "", "/x", "2026-12-23 12:00")
	if r := Decide([]*Set{s}, u); r.Decision.Kind != Deny {
		t.Fatalf("freeze: %+v", r)
	}
	if open, ok := OpensAt([]*Set{s}, u); !ok || open.In(z.Loc).Format("2006-01-02 15:04") != "2027-01-05 00:00" {
		t.Errorf("freeze opens: %v", open)
	}
	// Two rules close it: it opens when the later one ends. Saturday 2 Jan is
	// inside the freeze; for an agent the weekend rule doesn't matter here,
	// but a rule that adds 18:00-19:00 on weekdays is passed over too.
	u = use("GITHUB_TOKEN", []string{"gh", "pr", "create", "--title", "x"}, "", "/x", "2026-12-18 18:30")
	if r := Decide([]*Set{s}, u); r.Decision.Kind != Deny {
		t.Fatalf("pr create at 18:30: %+v", r)
	}
	if open, ok := OpensAt([]*Set{s}, u); !ok || open.In(z.Loc).Format("15:04") != "19:00" {
		t.Errorf("opens at 19:00: %v", open)
	}
	// A window is cut short by a closed period: approved at 17:30 for an hour,
	// it ends at 18:00, when pr create closes.
	u.Now = at(t, z, "2026-12-18 17:30")
	r = Decide([]*Set{s}, u)
	if r.Decision.Kind != TouchID {
		t.Fatalf("17:30: %+v", r)
	}
	if c, ok := ClosesAt([]*Set{s}, u, r.Decision, u.Now.Add(time.Hour)); !ok || c.In(z.Loc).Format("15:04") != "18:00" {
		t.Errorf("window cut at 18:00: %v %v", c, ok)
	}
	u.Now = at(t, z, "2026-12-18 10:00")
	if _, ok := ClosesAt([]*Set{s}, u, Decision{Kind: TouchID, Window: time.Hour}, u.Now.Add(time.Hour)); ok {
		t.Errorf("a window at 10:00 was cut")
	}
	// Folder and class: writes in ~/infra ask every time out of hours.
	u = use("ANY", []string{"git", "push"}, "", "/Users/me/infra/app", "2026-12-18 20:00")
	if r := Decide([]*Set{s}, u); r.Decision.Kind != TouchIDEach {
		t.Errorf("infra at 20:00: %+v", r)
	}
	u.Now = at(t, z, "2026-12-18 12:00")
	if r := Decide([]*Set{s}, u); r.Ruled {
		t.Errorf("infra at noon: %+v", r)
	}
	// The zone can't be read: rules with times hold (fail closed).
	u = use("STRIPE_LIVE_KEY", []string{"stripe"}, "codex", "/x", "2026-12-21 10:00")
	u.Zone = nil
	if r := Decide([]*Set{s}, u); r.Decision.Kind != Deny {
		t.Errorf("no zone, a Monday: %+v", r)
	}
}

// A rule's own zone wins over the system's.
func TestRuleZone(t *testing.T) {
	ny, ldn := zone(t, "America/New_York"), zone(t, "Europe/London")
	s := mustParse(t, "[[rule]]\nkeys = [\"K\"]\nwhen = \"Mon-Fri 09:00-17:00\"\ntz = \"America/New_York\"\ndecision = \"deny\"\n")
	u := Use{Key: "K", Action: Classify("x", nil), Now: at(t, ldn, "2026-12-18 10:00"), Zone: ldn} // 05:00 in New York
	if r := Decide([]*Set{s}, u); r.Ruled {
		t.Errorf("10:00 London is 05:00 New York: %+v", r)
	}
	u.Now = at(t, ny, "2026-12-18 10:00")
	if r := Decide([]*Set{s}, u); r.Decision.Kind != Deny {
		t.Errorf("10:00 New York: %+v", r)
	}
}

// The system's zone comes from /etc/localtime, never from TZ.
func TestSystemZoneIgnoresTZ(t *testing.T) {
	var src string
	for _, d := range zoneDirs {
		if _, err := os.Stat(filepath.Join(d, "Asia/Tokyo")); err == nil {
			src = filepath.Join(d, "Asia/Tokyo")
			break
		}
	}
	if src == "" {
		t.Skip("no zoneinfo")
	}
	link := filepath.Join(t.TempDir(), "localtime")
	if err := os.Symlink(src, link); err != nil {
		t.Fatal(err)
	}
	old := localtime
	defer func() { localtime = old }()
	SetLocaltime(link)
	t.Setenv("TZ", "America/Los_Angeles")
	t.Setenv("ZONEINFO", t.TempDir())
	z, err := SystemZone()
	if err != nil || z.Name != "Asia/Tokyo" {
		t.Fatalf("zone %v %v", z.Name, err)
	}
	if _, off := time.Date(2026, 12, 18, 12, 0, 0, 0, z.Loc).Zone(); off != 9*3600 {
		t.Errorf("offset %d", off)
	}
	SetLocaltime(filepath.Join(t.TempDir(), "missing"))
	if _, err := SystemZone(); err == nil {
		t.Errorf("a missing zone file read")
	}
}

func TestParseTopRules(t *testing.T) {
	s := mustParse(t, `
project = "refuse"
[[rule]]
who = "agents"
action = "clone"
rate = "5 repos / 10m"
decision = "deny"
then = "pause"

[[rule]]
keys = ['A', "B*"]
class = ["write", "admin"]
do = "notify"
`)
	if s.Project != "refuse" || len(s.Rules) != 2 || s.Rules[0].Rate.N != 5 || !s.Rules[0].Rate.Repos || s.Rules[0].Rate.Window != 10*time.Minute || s.Rules[0].Then != "pause" {
		t.Fatalf("%+v", s.Rules)
	}
	if r := s.Rules[1]; len(r.Keys) != 2 || len(r.Classes) != 2 || r.Do.Kind != Notify || r.Index != 2 {
		t.Fatalf("%+v", r)
	}
	for _, src := range []string{
		"[rule]\nwho = \"agents\"\ndecision = \"deny\"\n",                                                 // single brackets
		"[[rule]]\nwho = \"agents\"\n",                                                                    // no decision
		"[[rule]]\ndecision = \"deny\"\n",                                                                 // no condition
		"[[rule]]\nclass = \"admin\"\ndecision = \"deny\"\n",                                              // every key for everyone
		"[[rule]]\nkeys = [\"A\"]\ntz = \"Europe/London\"\nclass = \"admin\"\ndecision = \"deny\"\n",      // tz without when
		"[[rule]]\nkeys = [\"A\"]\nwhen = \"weekends\"\ntz = \"Mars/Base\"\ndecision = \"deny\"\n",        // unknown zone
		"[[rule]]\nkeys = [\"A\"]\nwhen = \"weekends\"\ntz = \"../../etc/passwd\"\ndecision = \"deny\"\n", // a path
		"[[rule]]\nwho = \"people\"\naction = \"clone\"\ndecision = \"deny\"\nthen = \"pause\"\n",         // pause for people
		"[[rule]]\nwho = \"agents\"\nrate = \"5 repos / 10m\"\ndecision = \"deny\"\n",                     // repos without clone
		"[[rule]]\nwho = \"agents\"\naction = \"dance\"\ndecision = \"deny\"\n",
		"[[rule]]\nwho = \"agents\"\naction = \"clone\"\nrate = \"5 repos\"\ndecision = \"deny\"\n",
		"[[rule]]\nwho = \"agents\"\naction = \"clone\"\nrate = \"5 repos / 10s\"\ndecision = \"deny\"\n",
		"[[rule]]\nkeys = []\nwho = \"agents\"\ndecision = \"deny\"\n",
		"[[rule]]\nkeys = [\"A\" \"B\"]\nwho = \"agents\"\ndecision = \"deny\"\n",
		"[[rule]]\nwho = \"agents\"\nclass = \"admin\"\ndo = \"deny\"\ndecision = \"deny\"\n",
		"[[key.A.rule]]\nkeys = [\"B\"]\nwhen = \"weekends\"\ndo = \"deny\"\n", // keys inside a key's table
		"project = \"maybe\"\n",
	} {
		if _, err := Parse(src, "rules.toml", "/Users/me"); err == nil {
			t.Errorf("accepted:\n%s", src)
		}
	}
}

func TestStrictestWithTopRules(t *testing.T) {
	company := mustParse(t, "[[rule]]\nkeys = [\"GITHUB_TOKEN\"]\nclass = \"admin\"\ndecision = \"deny\"\n")
	company.Source = "company"
	user := mustParse(t, "[key.GITHUB_TOKEN]\nadmin = \"allow\"\n")
	r := Decide([]*Set{company, user}, Use{Key: "GITHUB_TOKEN", Action: Classify("gh", []string{"secret", "set", "X"})})
	if r.Decision.Kind != Deny || !strings.HasPrefix(r.Because[0], "company") {
		t.Fatalf("the user's file loosened the company's: %+v", r)
	}
	if ProjectMode(nil) != "ask" || ProjectMode([]*Set{{Project: "off"}}) != "off" || ProjectMode([]*Set{{Project: "off"}, {Project: "ask"}}) != "ask" || ProjectMode([]*Set{{Project: "refuse"}, {Project: "off"}}) != "refuse" {
		t.Errorf("project modes")
	}
}

func TestRate(t *testing.T) {
	r, err := ParseRate("5 repos / 10m")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var counts []Count
	var over bool
	for i := range 5 {
		over, counts = r.Reached(counts, now.Add(time.Duration(i)*time.Minute), "github.com/o/r"+string(rune('a'+i)))
		if over {
			t.Fatalf("clone %d was over", i+1)
		}
	}
	// The same repository again isn't a new one.
	if over, counts = r.Reached(counts, now.Add(5*time.Minute), "github.com/o/ra"); over {
		t.Fatalf("a repository counted twice")
	}
	if over, counts = r.Reached(counts, now.Add(6*time.Minute), "github.com/o/rf"); !over {
		t.Fatalf("the 6th repository passed")
	}
	if over, _ = r.Reached(counts, now.Add(7*time.Minute), "github.com/o/ra"); !over {
		t.Fatalf("a use after the 6th, in the window, passed")
	}
	// After the window, a clone passes.
	if over, _ = r.Reached(counts, now.Add(30*time.Minute), "github.com/o/rg"); over {
		t.Fatalf("after the window")
	}
	// An address that can't be read counts as a new one every time.
	counts = nil
	for i := range 6 {
		over, counts = r.Reached(counts, now.Add(time.Duration(i)*time.Second), "")
	}
	if !over {
		t.Fatalf("unreadable addresses didn't count")
	}
	u, _ := ParseRate("2 uses / 1h")
	counts = nil
	for range 2 {
		over, counts = u.Reached(counts, now, "")
	}
	if over {
		t.Fatalf("2 uses of 2")
	}
	if over, _ = u.Reached(counts, now, ""); !over {
		t.Fatalf("3 uses of 2")
	}
}

func TestRepoOf(t *testing.T) {
	remote := func(name string) string {
		return map[string]string{"origin": "git@github.com:DeeAjayi/Ocluso.git", "up": "https://github.com/cli/cli"}[name]
	}
	for _, c := range []struct {
		cmd  []string
		want string
	}{
		{[]string{"git", "clone", "https://github.com/O/R.git"}, "github.com/o/r"},
		{[]string{"git", "clone", "--depth", "1", "git@github.com:O/R"}, "github.com/o/r"},
		{[]string{"git", "-C", "/x", "clone", "ssh://git@github.com/O/R/"}, "github.com/o/r"},
		{[]string{"gh", "repo", "clone", "O/R"}, "github.com/o/r"},
		{[]string{"gh", "repo", "clone", "https://github.com/O/R"}, "github.com/o/r"},
		{[]string{"git", "fetch"}, "github.com/deeajayi/ocluso"},
		{[]string{"git", "pull", "up", "main"}, "github.com/cli/cli"},
		{[]string{"git", "fetch", "nowhere"}, ""},
		{[]string{"git", "clone", "/local/path"}, ""},
	} {
		a := Classify(c.cmd[0], c.cmd[1:])
		if !IsAction("clone", a) {
			t.Errorf("%v is not a clone", c.cmd)
		}
		if got := RepoOf(a, remote); got != c.want {
			t.Errorf("%v: %q, want %q", c.cmd, got, c.want)
		}
	}
	for _, c := range [][]string{{"git", "push"}, {"gh", "pr", "list"}, {"git", "status"}} {
		if IsAction("clone", Classify(c[0], c[1:])) {
			t.Errorf("%v is a clone", c)
		}
	}
	for _, c := range [][]string{{"gh", "workflow", "run", "ci.yml"}, {"gh", "workflow", "enable", "x"}, {"gh", "run", "rerun", "1"}, {"gh", "api", "-X", "POST", "repos/o/r/actions/workflows/1/dispatches"}} {
		if !IsAction("workflow", Classify(c[0], c[1:])) {
			t.Errorf("%v is a workflow", c)
		}
	}
	if IsAction("workflow", Classify("gh", []string{"workflow", "list"})) {
		t.Errorf("workflow list is not running one")
	}
}

// A rate rule holds only when the count says so, and Decide asks the counter
// only when the rule's other conditions match.
func TestRateRule(t *testing.T) {
	s := mustParse(t, "[[rule]]\nwho = \"agents\"\naction = \"clone\"\nrate = \"5 repos / 10m\"\ndecision = \"deny\"\nthen = \"pause\"\n")
	asked := 0
	over := false
	u := Use{Key: "GITHUB_TOKEN", Action: Classify("git", []string{"clone", "https://github.com/o/r"}), Who: Who{Agent: "claude-code"},
		Rate: func(*Rule) bool { asked++; return over }}
	if r := Decide([]*Set{s}, u); r.Ruled || asked != 1 {
		t.Fatalf("under the rate: %+v, asked %d", r, asked)
	}
	over = true
	r := Decide([]*Set{s}, u)
	if r.Decision.Kind != Deny || len(r.Then) != 1 || r.Then[0] != "pause" {
		t.Fatalf("over the rate: %+v", r)
	}
	u.Who.Agent = ""
	if r := Decide([]*Set{s}, u); r.Ruled || asked != 2 {
		t.Fatalf("a person was counted: %+v, asked %d", r, asked)
	}
}

func FuzzWhen(f *testing.F) {
	for _, s := range []string{"weekends", "Mon-Fri 08:00-19:00", "outside 22:00-06:00", "2026-12-22..2027-01-04", "Sat,Sun"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		w, err := ParseWhen([]string{s})
		if err != nil {
			return
		}
		now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		w.Holds(now, time.UTC)
		w.Changes(now, time.UTC, now.Add(48*time.Hour))
	})
}

func FuzzRate(f *testing.F) {
	f.Add("5 repos / 10m")
	f.Fuzz(func(t *testing.T, s string) { _, _ = ParseRate(s) })
}

func TestReadSecret(t *testing.T) {
	for _, c := range [][]string{
		{"gh", "auth", "token"}, {"gh", "auth", "status", "--show-token"},
		{"aws", "secretsmanager", "get-secret-value", "--secret-id", "x"}, {"aws", "--profile", "p", "ssm", "get-parameter", "--name", "n", "--with-decryption"},
		{"kubectl", "-n", "prod", "get", "secret", "db", "-o", "yaml"}, {"kubectl", "get", "secrets"}, {"kubectl", "get", "secret/db"},
		{"op", "read", "op://v/i/f"}, {"op", "item", "get", "x", "--reveal"}, {"vault", "kv", "get", "secret/x"}, {"vault", "read", "secret/x"},
		{"security", "find-generic-password", "-s", "x", "-w"},
	} {
		if !IsAction("read-secret", Classify(c[0], c[1:])) {
			t.Errorf("%v reads a secret", c)
		}
	}
	for _, c := range [][]string{
		{"gh", "auth", "status"}, {"aws", "ssm", "get-parameter", "--name", "n"}, {"aws", "s3", "ls"},
		{"kubectl", "get", "pods"}, {"op", "item", "list"}, {"op", "item", "get", "x"}, {"vault", "status"}, {"security", "find-generic-password", "-s", "x"},
	} {
		if IsAction("read-secret", Classify(c[0], c[1:])) {
			t.Errorf("%v doesn't read a secret", c)
		}
	}
}

// What ocluso writes back reads the same, and says it in its own words.
func TestRenderRule(t *testing.T) {
	s := mustParse(t, "# a comment that must go\n[[rule]]\nkeys = ['GITHUB_TOKEN']\nclass = \"admin\"\nwho = \"agents\"\nfolder = \"~/infra\"\nwhen = [\"weekends\", \"2026-12-24\"]\ntz = \"Europe/London\"\ndecision = \"deny\"   # trailing\n")
	r := s.Rules[0]
	out := r.TOML("/Users/me")
	if strings.Contains(out, "#") || !strings.Contains(out, `folder = "~/infra"`) || !strings.Contains(out, `when = ["weekends", "2026-12-24"]`) {
		t.Fatalf("toml:\n%s", out)
	}
	again := mustParse(t, out)
	if again.Rules[0].Summary() != r.Summary() || again.Rules[0].Do != r.Do || again.Rules[0].TZ.Name != "Europe/London" {
		t.Fatalf("round trip: %+v", again.Rules[0])
	}
	if d := r.Describe(); d != "AI agents may not use GITHUB_TOKEN for admin actions in /Users/me/infra at weekends, 2026-12-24 (Europe/London time)." {
		t.Errorf("describe: %s", d)
	}
	src := "watch = false\n[[rule]]\nkeys = [\"A\"]\nclass = \"admin\"\ndecision = \"deny\"\n\n[key.B]\nread = \"allow\"\n\n[[rule]]\nwho = \"agents\"\naction = \"clone\"\ndecision = \"deny\"\n"
	sp := RuleSpans(src)
	if len(sp) != 2 || sp[0].Start != 1 || sp[0].End != 6 || sp[1].Start != 9 || sp[1].Index != 2 {
		t.Errorf("spans: %+v", sp)
	}
}

package eswatch

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMatchArgs(t *testing.T) {
	for _, c := range []struct {
		tool string
		args []string
		ok   bool
		verb string
		item string
		dump bool
	}{
		{"security", []string{"security", "find-generic-password", "-s", "OPENAI", "-w"}, true, "find-generic-password", "service OPENAI", false},
		{"security", []string{"security", "find-generic-password", "-s", "OPENAI"}, false, "", "", false},
		{"security", []string{"security", "find-generic-password", "-g", "-l", "Wi-Fi"}, true, "find-generic-password", "label Wi-Fi", false},
		// go-keyring, as gh uses it: -w and -a joined
		{"security", []string{"security", "find-generic-password", "-s", "gh:github.com", "-wa", "jane"}, true, "find-generic-password", "service gh:github.com, account jane", false},
		// a value that holds a w is not -w
		{"security", []string{"security", "find-generic-password", "-s", "-wifi", "-a", "w"}, false, "", "", false},
		{"security", []string{"security", "find-internet-password", "-s", "github.com", "-w", "/Users/j/x.keychain"}, true, "find-internet-password", "service github.com, keychain /Users/j/x.keychain", false},
		{"security", []string{"security", "-q", "find-generic-password", "-w"}, true, "find-generic-password", "the first item that matches", false},
		{"security", []string{"security", "-p", "x", "find-generic-password", "-w", "-s", "a"}, true, "find-generic-password", "service a", false},
		{"security", []string{"security", "dump-keychain", "-d"}, true, "dump-keychain", "every item", true},
		{"security", []string{"security", "dump-keychain", "-ad", "login.keychain"}, true, "dump-keychain", "every item in login.keychain", true},
		{"security", []string{"security", "dump-keychain"}, false, "", "", false},
		{"security", []string{"security", "-i"}, true, "interactive", "", true},
		{"security", []string{"security", "-qi"}, true, "interactive", "", true},
		{"security", []string{"security", "list-keychains"}, false, "", "", false},
		{"security", []string{"security"}, false, "", "", false},
		{"security", nil, true, "?", "", false},
		{"op", []string{"op", "read", "op://Private/Stripe/credential"}, true, "read", "op://Private/Stripe/credential", false},
		{"op", []string{"op", "--account", "my", "read", "op://a/b/c"}, true, "read", "op://a/b/c", false},
		{"op", []string{"op", "inject", "-i", "tpl.env"}, true, "inject", "tpl.env", false},
		{"op", []string{"op", "item", "get", "Stripe", "--reveal"}, true, "item get", "item Stripe", false},
		{"op", []string{"op", "item", "get", "Stripe", "--fields", "label=password"}, true, "item get", "item Stripe, fields label=password", false},
		{"op", []string{"op", "items", "get", "Stripe", "--format=json", "--vault", "Private"}, true, "item get", "item Stripe, vault Private", false},
		{"op", []string{"op", "item", "get", "Stripe"}, false, "", "", false},
		{"op", []string{"op", "item", "list"}, false, "", "", false},
		{"op", []string{"op", "document", "get", "cert"}, true, "document get", "document cert", false},
		{"op", []string{"op", "run", "--no-masking", "--", "env"}, true, "run", "", false},
		{"op", []string{"op", "run", "--", "env"}, false, "", "", false},
		{"secret-tool", []string{"secret-tool", "lookup", "service", "deploy", "account", "ci"}, true, "lookup", "service deploy account ci", false},
		{"secret-tool", []string{"secret-tool", "search", "--all", "service", "x"}, true, "search", "service x", false},
		{"secret-tool", []string{"secret-tool", "store", "--label=x", "service", "x"}, false, "", "", false},
	} {
		m, ok := MatchArgs(c.tool, c.args)
		if ok != c.ok || ok && (m.Verb != c.verb || m.Dump != c.dump || c.item != "" && m.Item != c.item) {
			t.Errorf("%v: got %v %+v, want %v %s %q dump=%v", c.args, ok, m, c.ok, c.verb, c.item, c.dump)
		}
	}
}

func TestTool(t *testing.T) {
	for _, c := range []struct{ exe, id, want string }{
		{"/usr/bin/security", "com.apple.security", "security"},
		{"/tmp/sec", "com.apple.security", "security"}, // a renamed copy keeps its signature
		{"/opt/homebrew/bin/op", "", "op"},
		{"/tmp/x", "com.1password.op", "op"},
		{"/usr/local/bin/secret-tool", "", "secret-tool"},
		{"/bin/ls", "com.apple.ls", ""},
	} {
		if got := Tool(c.exe, c.id); got != c.want {
			t.Errorf("Tool(%s, %s) = %q, want %q", c.exe, c.id, got, c.want)
		}
	}
}

func TestRunsFor(t *testing.T) {
	own := []string{"ocluso", "run", "-t", "X", "--", "security", "find-generic-password", "-w"}
	if !runsFor(own, []string{"security", "find-generic-password", "-w"}) || !runsFor(own, []string{"/usr/bin/security", "find-generic-password", "-w"}) {
		t.Error("ocluso run's command is the person's")
	}
	if runsFor(own, []string{"security", "find-generic-password", "-s", "ocluso", "-w"}) || runsFor(nil, []string{"security"}) || runsFor(own, nil) {
		t.Error("ocluso's own read")
	}
}

var fixtureTrust = Trust{Team: "ABCDE12345", IDs: []string{"dev.ocluso.cli", "dev.ocluso.app"}, Paths: []string{"/Users/jane/go/bin/ocluso"}, Services: []string{"ocluso", "tokenward"}}

func runFixture(t *testing.T) ([]Finding, []string, Stats) {
	t.Helper()
	f, err := os.Open("testdata/handwritten.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := New(fixtureTrust)
	var found []Finding
	var warns []string
	if err := w.Run(f, func(x Finding) { found = append(found, x) }, func(x Warning) { warns = append(warns, x.Text) }); err != nil {
		t.Fatal(err)
	}
	return found, warns, w.Stats()
}

func TestFixture(t *testing.T) {
	found, warns, st := runFixture(t)
	var got []string
	for _, f := range found {
		got = append(got, f.Tool+" "+f.Verb+" by "+f.Reader.Exe)
	}
	want := []string{
		"security find-generic-password by /usr/bin/python3",
		"security dump-keychain by /bin/zsh",
		"op read by /bin/zsh",
		"secret-tool lookup by /bin/zsh",
		"security find-generic-password by /opt/homebrew/bin/ocluso", // ocluso run, asked to run it
		"security find-generic-password by /tmp/x/ocluso",            // calls itself dev.ocluso.cli, no team
		"security find-generic-password by /opt/homebrew/bin/ocluso", // ocluso, but another app's item
		"security find-generic-password by /opt/homebrew/Caskroom/claude-code/2.1.308/claude",
		"security find-generic-password by /opt/homebrew/Cellar/gh/2.92.0/bin/gh",
		"security interactive by /usr/bin/python3",
		"op item get by /bin/zsh",
		"security ? by /bin/zsh",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	py := found[0]
	if py.Item != "service OPENAI_API_KEY" || py.Cwd != "/Users/jane/shop" || py.UID != 501 || py.PID != 302 ||
		len(py.Reader.Args) != 3 || py.Reader.Args[1] != "-c" || py.Time != time.Date(2026, 12, 21, 10, 0, 6, 0, time.UTC) {
		t.Errorf("python's read: %+v", py)
	}
	var chain []string
	for _, p := range py.Chain {
		chain = append(chain, p.Exe)
	}
	if !slices.Equal(chain, []string{"/usr/bin/python3", "/bin/zsh"}) {
		t.Errorf("chain: %v", chain)
	}
	if found[4].Ocluso != "asked" || found[6].Ocluso != "item" || found[5].Ocluso != "unproven" || found[0].Ocluso != "" {
		t.Errorf("started by ocluso: %q %q %q", found[4].Ocluso, found[6].Ocluso, found[5].Ocluso)
	}
	if found[7].Quiet == "" || found[7].Repeats != 0 {
		t.Errorf("Claude Code's own login is quiet: %+v", found[7])
	}
	if found[11].UID != 501 || found[11].Args != nil {
		t.Errorf("no arguments: %+v", found[11])
	}
	// The reader's start: es_process_t's start_time, else when its exec was seen.
	if !py.Reader.Start.Equal(time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)) || found[5].Reader.Start.IsZero() {
		t.Errorf("start times: %v %v", py.Reader.Start, found[5].Reader.Start)
	}
	if st.Findings != 12 || st.Ours != 2 || st.NoValue != 2 || st.Quiet != 1 || st.Malformed != 2 || st.Missing != 2 || st.Dropped != 3 || st.Other != 1 || st.Unproven != 1 {
		t.Errorf("stats: %+v", st)
	}
	if st.Schemas[1] == 0 || st.Schemas[2] != 2 {
		t.Errorf("schemas: %v", st.Schemas)
	}
	joined := strings.Join(warns, "\n")
	for _, w := range []string{"not JSON", "dropped 3 events", "lacks a field", "schema_version 2"} {
		if !strings.Contains(joined, w) {
			t.Errorf("no warning %q in:\n%s", w, joined)
		}
	}
	if strings.Count(joined, "schema_version 2") != 1 || strings.Count(joined, "not JSON") != 1 {
		t.Errorf("each warning once:\n%s", joined)
	}
}

// Without a trusted path, the developer's unsigned build is any program.
func TestTrustByPathOnly(t *testing.T) {
	tr := fixtureTrust
	tr.Paths = nil
	w := New(tr)
	f, _ := os.ReadFile("testdata/handwritten.jsonl")
	n := 0
	w.Run(strings.NewReader(string(f)), func(Finding) { n++ }, nil)
	if st := w.Stats(); n != 13 || st.Ours != 1 || st.Unproven != 2 {
		t.Errorf("found %d, stats %+v", n, st)
	}
	// Nor is a signature from another team ocluso's.
	tr = fixtureTrust
	tr.Team = "ZZZZZ99999"
	w = New(tr)
	n = 0
	w.Run(strings.NewReader(string(f)), func(Finding) { n++ }, nil)
	if st := w.Stats(); n != 13 || st.Ours != 1 {
		t.Errorf("other team: found %d, stats %+v", n, st)
	}
}

// A signature that was not checked (no CS_VALID) is not trusted.
func TestUncheckedSignature(t *testing.T) {
	line := func(flags string) string {
		return `{"schema_version":1,"time":"2026-12-21T10:00:00Z","process":{"audit_token":{"pid":9,"ruid":501},"ppid":1,"signing_id":"dev.ocluso.cli","team_id":"ABCDE12345","codesigning_flags":` + flags +
			`,"executable":{"path":"/opt/homebrew/bin/ocluso"}},"event":{"exec":{"target":{"audit_token":{"pid":9,"ruid":501},"ppid":1,"signing_id":"com.apple.security","executable":{"path":"/usr/bin/security"}},"args":["security","find-generic-password","-s","ocluso","-a","K","-w"]}}}`
	}
	for flags, ours := range map[string]int{"570491649": 1, "570491648": 0} { // 0x22010301, and without CS_VALID
		w := New(fixtureTrust)
		w.Line([]byte(line(flags)), nil, nil)
		if w.Stats().Ours != ours {
			t.Errorf("flags %s: %+v", flags, w.Stats())
		}
	}
}

// Quiet reads are written down again once the hour is over.
func TestQuietEvery(t *testing.T) {
	line := func(at string) []byte {
		return []byte(`{"schema_version":1,"time":"` + at + `","process":{"audit_token":{"pid":5,"ruid":501},"ppid":1,"signing_id":"com.anthropic.claude-code","team_id":"Q6L2SF6YDW","codesigning_flags":1,"executable":{"path":"/x/claude"}},` +
			`"event":{"exec":{"target":{"audit_token":{"pid":5,"ruid":501},"executable":{"path":"/usr/bin/security"}},"args":["security","find-generic-password","-a","j","-w","-s","Claude Code-credentials"]}}}`)
	}
	w := New(Trust{})
	var got []Finding
	for _, at := range []string{"2026-12-21T10:00:00Z", "2026-12-21T10:10:00Z", "2026-12-21T10:20:00Z", "2026-12-21T11:05:00Z"} {
		w.Line(line(at), func(f Finding) { got = append(got, f) }, nil)
	}
	if len(got) != 2 || got[1].Repeats != 2 || got[1].Quiet == "" || w.Stats().Quiet != 2 {
		t.Errorf("%+v %+v", got, w.Stats())
	}
	// The same item read by a program without that signature is news.
	w.Line([]byte(strings.Replace(string(line("2026-12-21T11:06:00Z")), "Q6L2SF6YDW", "", 1)), func(f Finding) { got = append(got, f) }, nil)
	if len(got) != 3 || got[2].Quiet != "" {
		t.Errorf("unsigned: %+v", got[2:])
	}
}

func TestLongLine(t *testing.T) {
	w := New(Trust{})
	long := `{"schema_version":1,"event":{"exec":{"args":["` + strings.Repeat("a", 5<<20) + `"]}}}` + "\n"
	ok := `{"schema_version":1,"time":"2026-12-21T10:00:00Z","process":{"audit_token":{"pid":5,"ruid":501},"ppid":1,"executable":{"path":"/bin/sh"}},"event":{"exec":{"target":{"audit_token":{"pid":5,"ruid":501},"executable":{"path":"/usr/bin/security"}},"args":["security","dump-keychain","-d"]}}}` + "\n"
	n := 0
	if err := w.Run(strings.NewReader(long+ok), func(Finding) { n++ }, nil); err != nil {
		t.Fatal(err)
	}
	if st := w.Stats(); n != 1 || st.Malformed != 1 || st.Lines != 2 {
		t.Errorf("found %d, %+v", n, st)
	}
}

// A file of ocluso's that the person could replace is no proof: its reads of
// ocluso's items are marked for the log to decide, and others are any program's.
func TestUnproven(t *testing.T) {
	line := func(pid int, exe string, args string) string {
		return fmt.Sprintf(`{"schema_version":1,"time":"2026-12-21T10:00:00Z","process":{"audit_token":{"pid":%d,"ruid":501},"ppid":1,"start_time":"2026-12-21T09:59:58Z","executable":{"path":%q}},`+
			`"event":{"exec":{"target":{"audit_token":{"pid":%d,"ruid":501},"ppid":%d,"executable":{"path":"/usr/bin/security"}},"args":%s}}}`, pid, exe, pid+1, pid, args)
	}
	own := `["security","find-generic-password","-s","ocluso","-a","K","-w"]`
	other := `["security","find-generic-password","-s","Chrome Safe Storage","-w"]`
	tr := Trust{Services: []string{"ocluso"}, Unproven: []string{"/opt/homebrew/bin/oc"}}
	var got []Finding
	w := New(tr)
	for _, l := range []string{line(10, "/opt/homebrew/bin/oc", own), line(20, "/tmp/ocluso", own), line(30, "/opt/homebrew/bin/oc", other), line(40, "/usr/bin/python3", own)} {
		w.Line([]byte(l), func(f Finding) { got = append(got, f) }, nil)
	}
	if len(got) != 4 || got[0].Ocluso != "unproven" || got[1].Ocluso != "unproven" || got[2].Ocluso != "" || got[3].Ocluso != "" {
		t.Fatalf("%+v", got)
	}
	if !got[0].Reader.Start.Equal(time.Date(2026, 12, 21, 9, 59, 58, 0, time.UTC)) || got[0].Reader.PID != 10 {
		t.Errorf("reader: %+v", got[0].Reader)
	}
	if st := w.Stats(); st.Unproven != 2 || st.Ours != 0 {
		t.Errorf("stats: %+v", st)
	}
}

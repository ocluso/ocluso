package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Adding and removing in a file with comments leaves every byte of it alone,
// without help from a backup.
func TestCommentedFilesRoundTrip(t *testing.T) {
	for _, kind := range []string{"json-mcp-vscode", "json-gemini"} {
		for _, src := range []string{
			"{\n  // my servers\n  \"servers\": {\n    \"a\": {\"command\": \"x\"} // keep\n  }\n}\n",
			"{ // top\n\t\"servers\": { // all of them\n\t\t// first\n\t\t\"a\": {\"command\": \"x\"},\n\t}, /* end */\n}",
			"{\n  // nothing yet\n}\n",
			"{\n  \"servers\": {\n    // none\n  }\n}\n",
			"// head\n{\"inputs\": [], \"servers\": {/* x */}}\n",
			"{\r\n  \"a\": 1, // one\r\n  \"hooks\": {}\r\n}\r\n",
			"{\n  \"mcpServers\": {\"b\": {\"url\": \"https://x.dev//y\"}}, // c\n  \"hooks\": {\"BeforeTool\": [{\"hooks\": []} /* mine */]}\n}\n",
		} {
			o := Options{Bin: "/opt/ocluso"}
			rec := &FileRecord{}
			tg := target{"x", "f.json", kind, "", "", "agent"}
			after, _, err := o.applyTarget(tg, src, true, rec)
			if err != nil {
				t.Fatalf("%s %q: %v", kind, src, err)
			}
			plain, err := relaxJSON(after)
			if err != nil || !json.Valid([]byte(plain)) || !strings.Contains(after, `"/opt/ocluso"`) {
				t.Fatalf("%s %q: %v\n%s", kind, src, err, after)
			}
			for _, line := range strings.Split(src, "\n") { // comments stay with their line
				if i := strings.Index(line, " //"); i > 0 && !strings.Contains(after, strings.TrimSpace(line[i-1:])) {
					t.Errorf("%s: %q was torn apart:\n%s", kind, line, after)
				}
			}
			if again, _, err := o.applyTarget(tg, after, true, rec); err != nil || again != after {
				t.Errorf("%s: a second run changed it: %v\n%s\n%s", kind, err, after, again)
			}
			back, _, _, err := o.revertTarget(tg, rec, after)
			if err != nil || back != src {
				t.Errorf("%s:\nbefore %q\nafter  %q\nback   %q", kind, src, after, back)
			}
		}
	}
}

// Someone deletes the server after ours, so ours is last when it goes.
func TestCutLeavesValidJSON(t *testing.T) {
	for _, src := range []string{
		"{ // c\n  \"servers\": {\n    \"a\": {},\n    \"ocluso\": {\"command\": \"/x/ocluso\"}\n  }\n}",
		"{ // c\n  \"servers\": {\"ocluso\": {\"command\": \"/x/ocluso\"}, \"a\": {}}\n}",
		"{ // c\n  \"servers\": {\"ocluso\": {\"command\": \"/x/ocluso\"}}\n}",
	} {
		d, _ := newLooseJdoc(src)
		if !mcpRemove(d, "json-mcp-vscode", nil) || strings.Contains(d.src, "ocluso") {
			t.Fatal(d.src)
		}
		b := []byte(strings.Replace(d.src, "// c", "", 1)) // Gemini takes comments, but no extra comma
		if !json.Valid(b) {
			t.Errorf("%q -> %q", src, d.src)
		}
	}
}

func TestMoreToolsAreReversible(t *testing.T) {
	home := t.TempDir()
	files := map[string]string{
		".config/Claude/claude_desktop_config.json":  "{\n  \"globalShortcut\": \"\",\n  \"mcpServers\": {\"fs\": {\"command\": \"npx\"}}\n}",
		".gemini/settings.json":                      "{\n  // theme\n  \"ui\": {\"theme\": \"GitHub\"},\n  \"hooks\": {\"BeforeTool\": [{\"matcher\": \"x\", \"hooks\": []}]}\n}\n",
		".gemini/GEMINI.md":                          "Be brief.",
		".codeium/windsurf/memories/global_rules.md": strings.Repeat("rule\n", 1190), // nearly full
		".config/devin/config.json":                  "{\"agent\":{}}",
		".config/Code/User/mcp.json":                 "{\n\t\"servers\": {\n\t\t\"gh\": {\"url\": \"https://x.dev\"}, // mine\n\t}\n}\n",
		".copilot/mcp-config.json":                   "{\"mcpServers\":{}}",
	}
	for p, c := range files {
		os.MkdirAll(filepath.Dir(filepath.Join(home, p)), 0o755)
		os.WriteFile(filepath.Join(home, p), []byte(c), 0o600)
	}
	before := snapshot(t, home)
	o := Options{Home: home, ConfigDir: filepath.Join(home, ".config", "ocluso"), Bin: "/opt/it's here/ocluso", Shell: "/bin/zsh"}
	o.Only = []string{"claude-desktop", "gemini", "windsurf", "vscode"}
	run := func(plan func(Options) ([]Change, error), set bool) []Change {
		t.Helper()
		ch, err := plan(o)
		if err != nil {
			t.Fatal(err)
		}
		if err := Apply(o, ch, set); err != nil {
			t.Fatal(err)
		}
		return ch
	}
	if ch := run(PlanSetup, true); len(ch) != 10 {
		for _, c := range ch {
			t.Log(c.Path, c.What)
		}
		t.Errorf("%d changes", len(ch))
	}
	after := snapshot(t, home)
	if after[".codeium/windsurf/memories/global_rules.md"] != before[".codeium/windsurf/memories/global_rules.md"] {
		t.Error("full rules must be left alone")
	}
	if len(run(PlanSetup, true)) != 0 {
		t.Error("second run changed something")
	}
	// One tool out, the others stay and can still be undone.
	o.Only = []string{"gemini"}
	if len(run(PlanTeardown, false)) != 2 {
		t.Error("teardown of one tool")
	}
	if s := snapshot(t, home); s[".gemini/settings.json"] != before[".gemini/settings.json"] || !strings.Contains(s[".copilot/mcp-config.json"], "ocluso") {
		t.Error("only Gemini should be back")
	}
	o.Only = nil
	run(PlanTeardown, false)
	now := snapshot(t, home)
	for p := range now {
		if strings.HasPrefix(p, ".config/ocluso/backups") {
			delete(now, p)
		}
	}
	if d := diffKeys(before, now); len(d) > 0 {
		t.Errorf("not restored: %v", d)
	}

	// An app writing its file while the user decides must not lose its change.
	o.Only = []string{"claude-desktop"}
	ch, _ := PlanSetup(o)
	p := filepath.Join(home, ".config/Claude/claude_desktop_config.json")
	os.WriteFile(p, []byte("{\"new\": true}"), 0o600)
	if err := Apply(o, ch, true); err == nil {
		t.Error("a changed file was overwritten")
	}
	if b, _ := os.ReadFile(p); string(b) != "{\"new\": true}" {
		t.Error(string(b))
	}
}

// Windows editors start a file with a byte order mark. It stays, and doesn't
// keep the tool's other files from being set up.
func TestByteOrderMark(t *testing.T) {
	home, o := newHome(t)
	o.Only = []string{"vscode"}
	code := filepath.Join(home, "Library", "Application Support", "Code", "User")
	if runtime.GOOS != "darwin" {
		code = filepath.Join(home, ".config", "Code", "User")
	}
	os.MkdirAll(code, 0o755)
	os.MkdirAll(filepath.Join(home, ".copilot"), 0o755)
	p := filepath.Join(home, ".copilot", "mcp-config.json")
	src := "\xef\xbb\xbf{\"mcpServers\":{}}"
	os.WriteFile(p, []byte(src), 0o600)
	changes, err := PlanSetup(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(o, changes, true); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if !strings.HasPrefix(string(b), "\xef\xbb\xbf{") || !strings.Contains(string(b), "ocluso") {
		t.Errorf("%q", b)
	}
	if _, err := os.Stat(filepath.Join(code, "mcp.json")); err != nil {
		t.Error("VS Code's own file was not written")
	}
	if changes, err = PlanTeardown(o); err != nil || Apply(o, changes, false) != nil {
		t.Fatal(err)
	}
	if b, _ = os.ReadFile(p); string(b) != src {
		t.Errorf("not restored: %q", b)
	}
}

// Every hook has a time limit, in the unit its tool uses.
func TestHooksHaveTimeouts(t *testing.T) {
	home, o := newHome(t)
	o.Only = []string{"claude", "codex", "cursor", "gemini"}
	for _, d := range []string{".claude", ".codex", ".cursor", ".gemini"} {
		os.MkdirAll(filepath.Join(home, d), 0o755)
	}
	changes, err := PlanSetup(o)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range changes {
		hooks := strings.Count(c.after, " hook ")
		want := "\"timeout\": 10"
		if strings.Contains(c.Path, ".gemini") {
			want = "\"timeout\": 10000"
		}
		if strings.HasSuffix(c.Path, ".json") && hooks > 0 {
			n += hooks
			if strings.Count(c.after, want) < hooks {
				t.Errorf("%s: %d hooks, %d with a limit", c.Path, hooks, strings.Count(c.after, want))
			}
		}
	}
	if n < 12 {
		t.Errorf("only %d hooks seen", n)
	}
}

// Claude Code rewrites ~/.claude.json while setup waits for the user's yes.
// ocluso's own lines are the same, so they go in and Claude Code's change stays.
func TestAppRewroteFileSameEdit(t *testing.T) {
	home, o := newHome(t)
	o.Only = []string{"claude"}
	ch, err := PlanSetup(o)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(home, ".claude.json")
	b, _ := os.ReadFile(p)
	rewritten := strings.Replace(string(b), `"numStartups": 12`, `"numStartups": 13`, 1)
	if rewritten == string(b) {
		t.Fatal("fixture changed: no numStartups to bump")
	}
	os.WriteFile(p, []byte(rewritten), 0o600)
	if err := Apply(o, ch, true); err != nil {
		t.Fatalf("a file whose other lines changed was refused: %v", err)
	}
	got, _ := os.ReadFile(p)
	if !strings.Contains(string(got), `"numStartups": 13`) || !strings.Contains(string(got), `"ocluso"`) || !strings.Contains(string(got), `"other"`) {
		t.Errorf("lost a change: %s", got)
	}
}

// If what ocluso would write there is no longer what the user saw, nothing
// is written: here the app removed the other server meanwhile, so the
// edit to mcpServers comes out different.
func TestAppRewroteFileOtherEdit(t *testing.T) {
	home, o := newHome(t)
	o.Only = []string{"claude"}
	ch, err := PlanSetup(o)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(home, ".claude.json")
	other := "{\n  \"numStartups\": 13\n}"
	os.WriteFile(p, []byte(other), 0o600)
	if err := Apply(o, ch, true); err == nil {
		t.Error("a different edit was applied without asking")
	}
	if got, _ := os.ReadFile(p); string(got) != other {
		t.Errorf("the file was written: %s", got)
	}
	// Nothing else of the plan was written either.
	if _, err := os.Stat(filepath.Join(home, ".claude", "skills", "ocluso", "SKILL.md")); err == nil {
		t.Error("another file of the plan was written")
	}
}

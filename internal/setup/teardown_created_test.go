package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// createdHome has the folders of every kind of tool, but none of the files
// setup writes to, so setup makes them all.
func createdHome(t *testing.T) (string, Options) {
	t.Helper()
	home := t.TempDir()
	for _, d := range []string{".claude", ".codex", ".cursor", ".gemini", ".codeium/windsurf", ".config/devin",
		".config/opencode", ".junie", ".config/zed", ".config/amp", ".config/goose"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return home, Options{Home: home, ConfigDir: filepath.Join(home, ".config", "ocluso"), Bin: "/old/ocluso", Shell: "/bin/bash",
		Only: []string{"shell", "claude", "codex", "cursor", "gemini", "windsurf", "opencode", "jetbrains", "zed", "amp", "goose"},
		Now:  time.Unix(1700000000, 0)}
}

// setupAgain is setup after an update that moved ocluso and changed its
// instructions: it writes nearly every file once more.
func setupAgain(t *testing.T, home string, o *Options) {
	t.Helper()
	for p, c := range snapshot(t, home) {
		if strings.Contains(c, mdMarkers.begin) {
			old := strings.Replace(c, mdMarkers.begin+"\n", mdMarkers.begin+"\nAn older line.\n", 1)
			if err := os.WriteFile(filepath.Join(home, p), []byte(old), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	o.Bin, o.Now = "/new/ocluso", o.Now.Add(time.Hour)
	if ch := runPlan(t, *o, PlanSetup, true); len(ch) < 10 {
		t.Fatalf("the second setup changed only %d files", len(ch))
	}
}

// What the user adds to a file that setup made is theirs, also when a later
// setup wrote the file again: teardown takes out ocluso's part only.
func TestTeardownKeepsWhatWasAddedToCreatedFiles(t *testing.T) {
	home, o := createdHome(t)
	runPlan(t, o, PlanSetup, true)
	man, err := LoadManifest(o)
	if err != nil {
		t.Fatal(err)
	}
	mine := map[string]string{} // file -> what must still be there
	for p, r := range man.Files {
		if !r.Created {
			t.Fatalf("%s was there before setup", p)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		c := string(b)
		switch {
		case r.Kind == "owned": // ocluso's own files
			continue
		case strings.HasPrefix(r.Kind, "json-"):
			mine[p] = `"my_setting": "keep"`
			c = strings.Replace(c, "{", "{\n  "+mine[p]+",", 1)
		case r.Kind == "yaml-goose" || strings.HasSuffix(p, ".toml"):
			mine[p] = "# keep my setting"
			c += "\n" + mine[p] + "\n"
		default:
			mine[p] = "# my own line"
			c += "\n" + mine[p] + "\n"
		}
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if len(mine) < 15 {
		t.Fatalf("only %d files to check", len(mine))
	}
	setupAgain(t, home, &o)
	runPlan(t, o, PlanTeardown, false)
	for p, want := range mine {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("deleted, with what the user added: %s", o.rel(p))
			continue
		}
		if !strings.Contains(string(b), want) || strings.Contains(string(b), "ocluso") {
			t.Errorf("%s after teardown:\n%s", o.rel(p), b)
		}
	}
	if again := runPlan(t, o, PlanTeardown, false); len(again) != 0 {
		t.Errorf("a second teardown changed %d files", len(again))
	}
}

// Files that hold nothing but ocluso's part still go, after a second setup too.
func TestTeardownRemovesCreatedFilesAfterSecondSetup(t *testing.T) {
	home, o := createdHome(t)
	before := snapshot(t, home)
	runPlan(t, o, PlanSetup, true)
	setupAgain(t, home, &o)
	runPlan(t, o, PlanTeardown, false)
	if d := diffKeys(before, snapshot(t, home)); len(d) > 0 {
		t.Errorf("left behind: %v", d)
	}
}

// A comment is all the user wrote in a settings file that allows comments.
func TestTeardownKeepsACommentInACreatedFile(t *testing.T) {
	home, o := createdHome(t)
	o.Only = []string{"zed"}
	runPlan(t, o, PlanSetup, true)
	p := filepath.Join(home, ".config", "zed", "settings.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("// my note\n"+string(b)), 0o644); err != nil {
		t.Fatal(err)
	}
	runPlan(t, o, PlanTeardown, false)
	if b, err = os.ReadFile(p); err != nil || !strings.Contains(string(b), "// my note") || strings.Contains(string(b), "ocluso") {
		t.Errorf("%v\n%s", err, b)
	}
}

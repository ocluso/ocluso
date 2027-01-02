package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ocluso/ocluso/internal/rcscan"
)

const (
	knownKey   = "ghp_" + "RtGb7KpLw2QzNc9VdHs4JmTy6BfXr3PkWn8C"
	unknownKey = "Zq7-correct-horse-Battery-19-staple"
)

// addKey puts a key into a file of any kind that setup edits.
func addKey(path, src, key string) string {
	switch {
	case strings.Contains(path, ".json"):
		i := strings.LastIndexByte(src, '}')
		body := strings.TrimRight(src[:i], " \t\r\n")
		sep := ","
		if strings.HasSuffix(body, "{") || strings.HasSuffix(body, ",") {
			sep = ""
		}
		return body + sep + "\n  \"mine\": {\"key\": \"" + key + "\"}\n" + src[i:]
	case strings.HasSuffix(path, ".yaml"):
		return src + "my_key: " + key + "\n"
	case strings.HasSuffix(path, ".toml"):
		return src + "\n[mine]\nkey = \"" + key + "\"\n"
	}
	return src + "\nexport MINE=" + key + "\n"
}

// keyHomes are homes with every kind of file setup edits, each with key in it.
func keyHomes(t *testing.T, key string) map[string]Options {
	out := map[string]Options{}
	for name, x := range map[string]struct {
		home  func(*testing.T) (string, Options)
		files map[string]string
	}{"tools": {newHome, userFiles}, "new tools": {newToolHome, newToolFiles}} {
		home, o := x.home(t)
		for p, c := range x.files {
			if err := os.WriteFile(filepath.Join(home, p), []byte(addKey(p, c, key)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		out[name] = o
	}
	return out
}

func readCopies(t *testing.T, o Options) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, p := range rcscan.Backups(o.backupDir()) {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(p)] = string(b)
	}
	return out
}

// A key in a known format never gets into a copy, and teardown still leaves an
// untouched file byte for byte as it was. Then the copies are gone.
func TestBackupsHoldNoKnownKey(t *testing.T) {
	for name, o := range keyHomes(t, knownKey) {
		before := snapshot(t, o.Home)
		runPlan(t, o, PlanSetup, true)
		copies := readCopies(t, o)
		if len(copies) < 6 {
			t.Fatalf("%s: only %d copies", name, len(copies))
		}
		for f, c := range copies {
			if strings.Contains(c, knownKey) || !strings.Contains(c, rcscan.Blank) {
				t.Errorf("%s: the copy of %s holds the key", name, f)
			}
		}
		runPlan(t, o, PlanTeardown, false)
		after := snapshot(t, o.Home)
		for _, k := range diffKeys(before, after) {
			t.Errorf("%s: %s differs:\n%q\n%q", name, k, before[k], after[k])
		}
		if _, err := os.Stat(o.backupDir()); err == nil {
			t.Errorf("%s: left behind: %v", name, rcscan.Backups(o.backupDir()))
		}
	}
}

// A copy without a known key is exact, and is what teardown restores.
func TestBackupsWithoutKnownKeyAreExact(t *testing.T) {
	for name, o := range keyHomes(t, unknownKey) {
		before := snapshot(t, o.Home)
		runPlan(t, o, PlanSetup, true)
		for f, c := range readCopies(t, o) {
			if c != before[strings.ReplaceAll(f, "__", "/")] {
				t.Errorf("%s: the copy of %s is not the file", name, f)
			}
		}
		down := runPlan(t, o, PlanTeardown, false)
		restored := 0
		for _, c := range down {
			if c.Action == "restore" {
				restored++
			}
		}
		if d := diffKeys(before, snapshot(t, o.Home)); len(d) > 0 || restored < 6 {
			t.Errorf("%s: %d restored, differing: %v", name, restored, d)
		}
		if left := rcscan.Backups(o.backupDir()); len(left) > 0 {
			t.Errorf("%s: left behind: %v", name, left)
		}
	}
}

// Teardown keeps a copy that is still needed: another tool's, that of a file
// that is gone, and that of a file still holding ocluso's part.
func TestTeardownKeepsNeededBackups(t *testing.T) {
	home, o := newHome(t)
	runPlan(t, o, PlanSetup, true)
	all := len(readCopies(t, o))
	only := o
	only.Only = []string{"cursor"}
	runPlan(t, only, PlanTeardown, false)
	c := readCopies(t, o)
	if _, ok := c[".cursor__mcp.json"]; ok || len(c) != all-1 {
		t.Errorf("--only cursor: %d of %d copies left", len(c), all)
	}
	os.Remove(filepath.Join(home, ".zshrc"))
	broken := filepath.Join(home, ".claude", "settings.json")
	b, _ := os.ReadFile(broken)
	os.WriteFile(broken, append(b, "}}"...), 0o644) // teardown leaves invalid JSON alone
	clean := filepath.Join(home, ".claude", "CLAUDE.md")
	os.WriteFile(clean, []byte("all mine\n"), 0o644) // ocluso's part taken out by hand
	o.Only = nil
	runPlan(t, o, PlanTeardown, false)
	c = readCopies(t, o)
	if len(c) != 2 || c[".zshrc"] != userFiles[".zshrc"] || c[".claude__settings.json"] != userFiles[".claude/settings.json"] {
		t.Errorf("copies left: %d, %v", len(c), rcscan.Backups(o.backupDir()))
	}
}

// Setup replaces a file of its own name whole, so the copy is all there is of
// the user's: it keeps every byte, and teardown puts it back.
func TestBackupOfReplacedFileIsWhole(t *testing.T) {
	home, o := newHome(t)
	p := filepath.Join(home, ".claude", "skills", "ocluso", "SKILL.md")
	mine := "my own skill, key " + knownKey + "\n"
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte(mine), 0o644)
	runPlan(t, o, PlanSetup, true)
	if b, _ := os.ReadFile(p); string(b) == mine {
		t.Fatal("setup did not replace the file")
	}
	runPlan(t, o, PlanTeardown, false)
	if b, _ := os.ReadFile(p); string(b) != mine {
		t.Errorf("not put back: %d bytes", len(b))
	}
	if left := rcscan.Backups(o.backupDir()); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}

	// With the copy blanked meanwhile, teardown can't put it back. It stays.
	runPlan(t, o, PlanSetup, true)
	for _, b := range rcscan.Backups(o.backupDir()) {
		if strings.HasSuffix(b, "SKILL.md") {
			os.WriteFile(b, []byte("my own skill, key "+rcscan.Blank+"\n"), 0o600)
		}
	}
	runPlan(t, o, PlanTeardown, false)
	if c := readCopies(t, o); len(c) != 1 || !strings.Contains(c[".claude__skills__ocluso__SKILL.md"], "my own skill") {
		t.Errorf("the only copy is gone: %d left", len(c))
	}
}

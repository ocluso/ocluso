package programs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, path, text string) Program {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
	p, err := Look("gh", path)
	if err == nil {
		err = p.Read()
	}
	if err != nil {
		t.Fatal(err)
	}
	p.At = time.Now()
	return p
}

func TestWhatNeedsNoQuestion(t *testing.T) {
	dir := t.TempDir()
	at := func(p string) string { return filepath.Join(dir, p) }
	f := &File{}
	f.Remember(write(t, at("Cellar/gh/2.83.0/bin/gh"), "one"))
	f.Remember(write(t, at("bin/gh"), "by hand"))
	f.Remember(write(t, at("scripts/gh"), "#!/bin/sh\nexec gh"))
	for what, c := range map[string]struct {
		path, text string
		fits       bool
	}{
		"an update by Homebrew":                {"Cellar/gh/2.84.1/bin/gh", "two", true},
		"a rebuilt version":                    {"Cellar/gh/2.84.1_1/bin/gh", "three", true},
		"the same file, written again":         {"bin/gh", "by hand", true},
		"a script that was edited":             {"scripts/gh", "#!/bin/sh\necho", true},
		"a script in place of a program":       {"bin/gh", "#!/bin/sh\necho", false},
		"a program in place of a script":       {"scripts/gh", "x", false},
		"another program in its place":         {"bin/gh", "other", false},
		"another folder":                       {"mine/gh", "other", false},
		"the same bytes in another folder":     {"mine/gh", "by hand", false},
		"another package of Homebrew":          {"Cellar/evil/2.84.1/bin/gh", "x", false},
		"a version folder in another place":    {"mine/2.84.1/bin/gh", "x", false},
		"a folder that only looks like a date": {"Cellar/gh/latest/bin/gh", "x", false},
	} {
		if got := f.Fits(write(t, at(c.path), c.text)); got != c.fits {
			t.Errorf("%s: %v", what, got)
		}
	}
	other := write(t, at("Cellar/gh/2.85.0/bin/gh"), "x")
	other.Command = "tofu"
	if f.Fits(other) {
		t.Error("known for gh, so allowed for tofu")
	}
}

func TestSignedByTheSame(t *testing.T) {
	was := signer
	defer func() { signer = was }()
	signer = func(file string) string {
		b, _ := os.ReadFile(file)
		s, _, _ := strings.Cut(string(b), " ")
		return strings.TrimPrefix(s, "none")
	}
	dir := t.TempDir()
	f := &File{}
	f.Remember(write(t, dir+"/a/gh", "TEAM/gh 1"))
	f.Remember(write(t, dir+"/b/gh", "none 1"))
	if !f.Fits(write(t, dir+"/c/gh", "TEAM/gh 2")) {
		t.Error("a new version by the same developer")
	}
	if f.Fits(write(t, dir+"/c/gh", "TEAM/other 2")) || f.Fits(write(t, dir+"/c/gh", "EVIL/gh 2")) || f.Fits(write(t, dir+"/c/gh", "none 2")) {
		t.Error("another program, another developer, or no signature at all")
	}
}

// A file that was written to is noticed, also with its size and date as before.
func TestSameNoticesAWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gh")
	p := write(t, path, "one")
	f := &File{Programs: []Program{p}}
	if now, _ := Look("gh", path); !f.Same(now) {
		t.Error("untouched, and not the same")
	}
	fi, _ := os.Stat(path)
	time.Sleep(20 * time.Millisecond)
	os.WriteFile(path, []byte("two"), 0o755)
	os.Chtimes(path, fi.ModTime(), fi.ModTime())
	if now, _ := Look("gh", path); f.Same(now) {
		t.Error("changed, and taken for the same")
	}
}

func TestRememberKeepsAFewAndForgetsWhatIsGone(t *testing.T) {
	dir := t.TempDir()
	f := &File{}
	for i := range 20 {
		f.Remember(write(t, filepath.Join(dir, string(rune('a'+i)), "gh"), "x"))
	}
	if len(f.Programs) != perCommand || !strings.Contains(f.Programs[len(f.Programs)-1].Path, "/t/") {
		t.Errorf("%d kept", len(f.Programs))
	}
	os.RemoveAll(filepath.Join(dir, "s"))
	f.Remember(write(t, filepath.Join(dir, "t", "gh"), "y"))
	if len(f.Programs) != perCommand-1 {
		t.Errorf("%d kept, one of them gone", len(f.Programs))
	}
	if n := f.Forget("gh"); n != perCommand-1 || len(f.Programs) != 0 {
		t.Errorf("forgot %d", n)
	}
}

func TestADamagedFileIsNoWayAround(t *testing.T) {
	path := filepath.Join(t.TempDir(), "programs.json")
	if f, err := Load(path); err != nil || len(f.Programs) != 0 {
		t.Errorf("missing: %v", err)
	}
	os.WriteFile(path, []byte("{"), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("a damaged file reads as empty")
	}
	if Update(path, func(*File) {}) == nil {
		t.Error("a damaged file was replaced")
	}
}

func TestAdminOnly(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write anywhere")
	}
	if !AdminOnly("/usr/bin/env") {
		t.Error("/usr/bin/env")
	}
	link := filepath.Join(t.TempDir(), "gh")
	os.Symlink("/usr/bin/env", link)
	mine := write(t, filepath.Join(t.TempDir(), "gh"), "x").Path
	for _, p := range []string{link, mine, "/tmp/x", "usr/bin/env", "/usr/bin/nothing-here"} {
		if AdminOnly(p) {
			t.Error(p)
		}
	}
}

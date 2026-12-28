package rcscan

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// What goes back is what the shell reads, whatever is in it.
func TestPutBackReadsTheSame(t *testing.T) {
	for _, sh := range []string{"bash", "zsh", "fish"} {
		bin, err := exec.LookPath(sh)
		if err != nil {
			continue
		}
		name := map[string]string{"bash": ".bashrc", "zsh": ".zshrc", "fish": "config.fish"}[sh]
		for _, v := range []string{"abc123", "=ls", "~root", "it's $HOME `id` \\ \"x\" #1 !!", `\'`, "a;b&c|d", "é ü"} {
			p := filepath.Join(t.TempDir(), name)
			mark := ":"
			if sh == "fish" {
				mark = "true"
			}
			os.WriteFile(p, []byte("# first\n  "+mark+" # K is now in ocluso\n# last\n"), 0o640)
			marks, err := Marked(p)
			if err != nil || len(marks) != 1 || marks[0].Name != "K" || marks[0].Line != 2 {
				t.Fatalf("%v %v", marks, err)
			}
			marks[0].Value = v
			if err := PutBack(p, marks); err != nil {
				t.Fatal(err)
			}
			args := []string{"-f", "-c", ". " + p + "; printf %s \"$K\""}
			switch sh {
			case "bash":
				args = []string{"--norc", "-c", ". " + p + "; printf %s \"$K\""}
			case "fish":
				args = []string{"--no-config", "-c", "source " + p + "; printf %s \"$K\""}
			}
			if out, err := exec.Command(bin, args...).CombinedOutput(); err != nil || string(out) != v {
				t.Errorf("%s reads %q, not %q (%v)", sh, out, v, err)
			}
			if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
				t.Errorf("mode %v", fi.Mode())
			}
			if err := PutBack(p, marks); err == nil {
				t.Error("a line that is no mark was changed")
			}
		}
	}
	p := filepath.Join(t.TempDir(), ".zshrc")
	src := ": # K is now in ocluso\n"
	os.WriteFile(p, []byte(src), 0o600)
	if err := PutBack(p, []Removal{{Line: 1, Name: "K", Value: "a\nb"}}); err == nil {
		t.Error("a value of two lines was written")
	}
	if b, _ := os.ReadFile(p); string(b) != src {
		t.Errorf("changed: %q", b)
	}
}

package cli

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/detectcompare"
	"github.com/DeeAjayi/ocluso/internal/store"
)

var updateBaseline = flag.Bool("update", false, "rewrite internal/detectcompare/baseline.txt with the keys ocluso finds now")

// TestDetectorCompare runs ocluso's detector over the made-up corpus in
// internal/detectcompare. It fails when ocluso stops finding a planted key the
// baseline lists. With GITLEAKS set to a gitleaks binary it runs that too;
// what Gitleaks finds is reported, never a failure. DETECTOR_REPORT names a
// file for the Markdown table, and DETECTOR_CORPUS a folder to keep the
// generated files in. See docs/DETECTOR-COMPARE.md.
func TestDetectorCompare(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLUSO_HOME", filepath.Join(home, "conf")) // no decoys, no stored keys
	work := t.TempDir()
	if d := os.Getenv("DETECTOR_CORPUS"); d != "" { // to look at the files
		work = d
	}
	c, err := detectcompare.Generate(work)
	if err != nil {
		t.Fatal(err)
	}
	found, err := oclusoFinds(c)
	if err != nil {
		t.Fatal(err)
	}
	var leaks []detectcompare.Finding
	var version string
	if bin := os.Getenv("GITLEAKS"); bin != "" {
		if bin, err = exec.LookPath(bin); err != nil {
			t.Fatal(err)
		}
		if bin, err = filepath.Abs(bin); err != nil { // Gitleaks runs in another folder
			t.Fatal(err)
		}
		if leaks, version, err = detectcompare.Gitleaks(bin, work, c); err != nil {
			t.Fatal(err)
		}
		if leaks == nil {
			leaks = []detectcompare.Finding{}
		}
	}
	r := detectcompare.Compare(c, found, leaks, version)
	if out := os.Getenv("DETECTOR_REPORT"); out != "" {
		if err := os.WriteFile(out, []byte(r.Markdown()), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	baseline := filepath.Join("..", "detectcompare", detectcompare.BaselineFile)
	if *updateBaseline {
		if err := r.WriteBaseline(baseline); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := detectcompare.ReadBaseline(baseline)
	if err != nil {
		t.Fatal(err)
	}
	lost, gained := r.Check(want)
	for _, g := range gained {
		t.Logf("found now, not in the baseline yet: %s", g)
	}
	if len(gained) > 0 {
		t.Log("to keep them found: make detector-baseline")
	}
	if len(lost) > 0 {
		t.Errorf("ocluso no longer finds %d planted keys it found before:\n  %s\nIf that is meant, write the baseline again: make detector-baseline",
			len(lost), strings.Join(lost, "\n  "))
	}
}

// oclusoFinds runs the same code as commit-check and report: commit-check's
// finder over a diff that adds every file, as if all of them were committed at
// once, and the .env classifier over the .env files report would read.
func oclusoFinds(c *detectcompare.Corpus) ([]detectcompare.Finding, error) {
	var diff strings.Builder
	for _, rel := range c.Files {
		b, err := os.ReadFile(filepath.Join(c.Root, filepath.FromSlash(rel)))
		if err != nil {
			return nil, err
		}
		lines := strings.SplitAfter(string(b), "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		diff.WriteString("diff --git a/" + rel + " b/" + rel + "\nnew file mode 100644\n--- /dev/null\n+++ b/" + rel + "\n")
		diff.WriteString("@@ -0,0 +1," + strconv.Itoa(len(lines)) + " @@\n")
		for _, l := range lines {
			diff.WriteString("+" + l)
			if !strings.HasSuffix(l, "\n") {
				diff.WriteString("\n\\ No newline at end of file\n")
			}
		}
	}
	scan, err := commitcheck.NewFinder(nil).ReadDiff(strings.NewReader(diff.String()), nil)
	if err != nil {
		return nil, err
	}
	var out []detectcompare.Finding
	for _, h := range scan.Hits {
		out = append(out, detectcompare.Finding{File: h.File, Line: h.Line, End: h.Line, Label: h.Kind})
	}

	a := &App{}
	dirs := map[string]bool{}
	for _, rel := range c.Files {
		dirs[filepath.Dir(filepath.Join(c.Root, filepath.FromSlash(rel)))] = true
	}
	for d := range dirs {
		for _, file := range envFilesListed(d) {
			v, err := a.viewDotenv(&store.File{}, nil, file)
			if err != nil {
				return nil, err
			}
			root, _ := filepath.EvalSymlinks(c.Root) // viewDotenv gives the physical path
			rel, err := filepath.Rel(root, v.File)
			if err != nil {
				return nil, err
			}
			for _, p := range v.Plain {
				label := ".env: " + p.Var
				if p.Reason != "" {
					label += " (kept)" // found, but a reason says it has to stay
				}
				out = append(out, detectcompare.Finding{File: filepath.ToSlash(rel), Line: p.Line, End: p.Line, Label: label})
			}
		}
	}
	return out, nil
}

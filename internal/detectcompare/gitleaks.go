package detectcompare

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// gitleaksFinding is the part of a finding in Gitleaks' JSON report that is
// used here (report.Finding in Gitleaks' source). Match and Secret are left
// out: their values are never read.
type gitleaksFinding struct {
	RuleID    string
	StartLine int
	EndLine   int
	File      string
}

// Gitleaks runs `gitleaks dir` with its default rules over the corpus. Its
// report goes to a file in work, which must not be inside the corpus. It
// returns what Gitleaks found and the version it gives.
func Gitleaks(bin, work string, c *Corpus) ([]Finding, string, error) {
	ver, err := gitleaksCmd(bin, work, "version").Output()
	if err != nil {
		return nil, "", fmt.Errorf("%s version: %w", bin, err)
	}
	report := filepath.Join(work, "gitleaks.json")
	// --exit-code 0: finding leaks is what is expected here. --redact keeps
	// the made-up values out of the report too.
	cmd := gitleaksCmd(bin, work, "dir", c.Root, "--no-banner", "--log-level", "warn", "--redact=100",
		"--report-format", "json", "--report-path", report, "--exit-code", "0")
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return nil, "", fmt.Errorf("gitleaks dir: %w: %s", err, strings.TrimSpace(errb.String()))
	}
	b, err := os.ReadFile(report)
	if err != nil {
		return nil, "", err
	}
	found, err := parseGitleaks(b, c.Root)
	return found, strings.TrimSpace(string(ver)), err
}

// gitleaksCmd runs Gitleaks with its default rules: no config from the
// environment, and no .gitleaksignore from the folder it runs in.
func gitleaksCmd(bin, work string, args ...string) *exec.Cmd {
	cmd := exec.Command(bin, args...)
	cmd.Dir = work
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GITLEAKS_") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	return cmd
}

func parseGitleaks(b []byte, root string) ([]Finding, error) {
	var report []gitleaksFinding
	if err := json.Unmarshal(b, &report); err != nil {
		return nil, fmt.Errorf("gitleaks report: %w", err)
	}
	real := func(p string) string {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return r
		}
		return filepath.Clean(p)
	}
	rootReal := real(root)
	var out []Finding
	for _, f := range report {
		file := f.File
		if filepath.IsAbs(file) {
			rel, err := filepath.Rel(rootReal, real(file))
			if err != nil || strings.HasPrefix(rel, "..") {
				if rel, err = filepath.Rel(root, file); err != nil || strings.HasPrefix(rel, "..") {
					return nil, fmt.Errorf("gitleaks reported a file outside the corpus: %s", f.File)
				}
			}
			file = rel
		} else {
			file = filepath.Clean(file) // taken to be relative to the corpus
		}
		end := max(f.EndLine, f.StartLine)
		out = append(out, Finding{File: filepath.ToSlash(file), Line: f.StartLine, End: end, Label: f.RuleID})
	}
	sortFindings(out)
	return out, nil
}

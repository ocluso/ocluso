package commitcheck

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/runner"
)

// Git runs git commands in the current directory. It keeps the environment,
// because git tells a hook there which index is being committed.
type Git struct{ bin string }

// Top returns the folder the repository's files are in. Paths in a Scan are
// below it.
func (g *Git) Top() (string, error) {
	out, err := g.output("rev-parse", "--show-toplevel")
	return strings.TrimSpace(out), err
}

// FindGit locates git, not our own shim for it. A graphical git client may
// start hooks with a PATH that has no git.
func FindGit(shimDir string) (*Git, error) {
	if p, err := runner.LookPath("git", shimDir); err == nil {
		return &Git{p}, nil
	}
	for _, p := range []string{"/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git", "/home/linuxbrew/.linuxbrew/bin/git"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return &Git{p}, nil
		}
	}
	return nil, errors.New("git was not found on PATH")
}

func (g *Git) command(args ...string) (*exec.Cmd, *bytes.Buffer) {
	// The repository's settings must not change what is printed, or start
	// other programs.
	cmd := exec.Command(g.bin, append([]string{"-c", "core.quotePath=true", "-c", "diff.relative=false", "-c", "core.fsmonitor=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C")
	var errb bytes.Buffer
	cmd.Stderr = &errb
	return cmd, &errb
}

func gitError(err error, errb *bytes.Buffer) error {
	line, _, _ := strings.Cut(strings.TrimSpace(errb.String()), "\n")
	if line == "" {
		return err
	}
	return errors.New("git: " + strings.TrimPrefix(line, "fatal: "))
}

func (g *Git) output(args ...string) (string, error) {
	cmd, errb := g.command(args...)
	out, err := cmd.Output()
	if err != nil {
		return "", gitError(err, errb)
	}
	return strings.TrimSuffix(string(out), "\n"), nil
}

func diffArgs(text bool, against string) []string {
	args := []string{"diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv", "--unified=0", "--inter-hunk-context=0",
		"--find-renames", "--src-prefix=a/", "--dst-prefix=b/", "--ignore-submodules=all", "--diff-filter=d"}
	if text { // look inside binary files, and text files marked -diff in .gitattributes
		args = append(args, "--text")
	}
	if against != "" {
		args = append(args, against)
	}
	return append(args, "--")
}

func (g *Git) scan(f *Finder, old func(string) string, text bool, against string) (Scan, error) {
	cmd, errb := g.command(diffArgs(text, against)...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return Scan{}, err
	}
	if err := cmd.Start(); err != nil {
		return Scan{}, err
	}
	s, rerr := f.ReadDiff(out, old)
	if rerr != nil {
		cmd.Process.Kill()
	}
	if err := cmd.Wait(); err != nil && rerr == nil {
		return s, gitError(err, errb)
	} else if err != nil && errb.Len() > 0 {
		return s, gitError(err, errb)
	}
	return s, rerr
}

// Staged looks at what the next commit would add. partial is true if files
// git calls binary had to be left out.
func (g *Git) Staged(f *Finder, old func(string) string) (s Scan, partial bool, err error) {
	if _, err := g.output("rev-parse", "--git-dir"); err != nil {
		return Scan{}, false, err
	}
	both := func(against string) (Scan, error) {
		s, err := g.scan(f, old, !partial, against)
		if err != nil && !partial { // a file too big to compare as text (over 1 GB)
			partial = true
			s, err = g.scan(f, old, false, against)
		}
		return s, err
	}
	s, err = both("")
	if err != nil || len(s.Hits) == 0 {
		return s, partial, err
	}
	// Finishing a merge: what came from the other branch is committed already.
	for _, h := range g.mergeHeads() {
		other, err := both(h)
		if err != nil {
			return s, partial, err
		}
		new := map[Hit]bool{}
		for _, h := range other.Hits {
			new[h] = true
		}
		var keep []Hit
		for _, h := range s.Hits {
			if new[h] {
				keep = append(keep, h)
			}
		}
		s.Hits = keep
	}
	return s, partial, nil
}

func (g *Git) mergeHeads() []string {
	p, err := g.output("rev-parse", "--git-path", "MERGE_HEAD")
	if err != nil {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	return strings.Fields(string(b))
}

// hooks returns the folder git takes hooks from, and whether it is the
// repository's own rather than one set with core.hooksPath.
func (g *Git) hooks() (dir string, own bool, err error) {
	if dir, err = g.output("rev-parse", "--git-path", "hooks"); err != nil {
		return "", false, err
	}
	common, err := g.output("rev-parse", "--git-common-dir")
	if err != nil {
		return "", false, err
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return "", false, err
	}
	if common, err = filepath.Abs(common); err != nil {
		return "", false, err
	}
	return dir, physical(dir) == filepath.Join(physical(common), "hooks"), nil
}

// physical resolves symlinks in p, whose last part may not exist yet.
func physical(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	if r, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
		return filepath.Join(r, filepath.Base(p))
	}
	return filepath.Clean(p)
}

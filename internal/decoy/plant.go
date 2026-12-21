package decoy

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Places are where decoys can go. Plain `ocluso` offers only the first two;
// the others are asked for one by one.
var Places = []string{"projects", "history", "aws", "files", "keychain"}

// PlaceNames lists the places in a sentence.
func PlaceNames() string {
	return strings.Join(Places[:len(Places)-1], ", ") + " or " + Places[len(Places)-1]
}

// FirstPlaces are what plain `ocluso` and first run offer.
var FirstPlaces = []string{"projects", "history"}

// Names a framework loads by itself. A decoy in one would be read by the
// program at its next start, so they are never used.
var frameworkNames = map[string]bool{".env": true, ".env.local": true, ".env.development": true, ".env.development.local": true,
	".env.production": true, ".env.production.local": true, ".env.test": true, ".env.test.local": true, ".env.staging": true,
	".env.staging.local": true, ".env.preview": true, ".env.defaults": true, ".envrc": true, ".dev.vars": true}

// projectNames are the files a project's decoy may be, in order of preference.
var projectNames = []string{".env.backup", ".env.old"}

// FrameworkName reports whether a framework would load a file of this name.
func FrameworkName(name string) bool { return frameworkNames[name] }

// Step is one decoy that would be put somewhere.
type Step struct {
	Place string `json:"place"`
	File  string `json:"file"`
	Line  int    `json:"line,omitempty"`  // where it starts, counting from 1
	Lines int    `json:"lines,omitempty"` // how many lines it adds
	Shown string `json:"shown,omitempty"` // what is written, with each value cut short
	Skip  string `json:"skip,omitempty"`  // why it can't go there

	text    string // what is written: holds the values, never shown
	values  []Value
	created bool
	newline bool
	size    int64  // the file's size when planned, for a file appended to
	item    string // the keychain item's name
	keys    Keys
}

// Options say where to look.
type Options struct {
	Home     string
	Projects []string  // folders: each one's repository gets a .env.backup
	Git      string    // the git program; "" = git on PATH
	Rand     io.Reader // nil = crypto/rand
	Now      time.Time
	Have     []Placement            // decoys already planted: nothing goes twice to one place
	Keys     Keys                   // the keychain; nil = none
	Taken    func(name string) bool // whether the user has a key of this name
}

// Plan works out every step without changing anything.
func Plan(places []string, o Options) []Step {
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	have := map[string]bool{}
	for _, p := range o.Have {
		have[p.Place+"|"+p.File] = true
		if p.Place == "projects" {
			have["projects|"+filepath.Dir(p.File)] = true
		}
	}
	var out []Step
	for _, place := range places {
		switch place {
		case "projects":
			done := map[string]bool{}
			for _, d := range o.Projects {
				s := planProject(d, o, have)
				if s.File != "" && done[s.File] {
					continue
				}
				done[s.File] = true
				out = append(out, s)
			}
			if len(o.Projects) == 0 {
				out = append(out, Step{Place: place, Skip: "no project folder: run it inside a git repository, or name one with --in DIR"})
			}
		case "history":
			n := 0
			for _, name := range []string{".zsh_history", ".bash_history"} {
				p := filepath.Join(o.Home, name)
				fi, err := os.Lstat(p)
				if err != nil {
					continue
				}
				n++
				if !fi.Mode().IsRegular() {
					out = append(out, Step{Place: place, File: p, Skip: "not an ordinary file"})
					continue
				}
				if have[place+"|"+p] {
					out = append(out, Step{Place: place, File: p, Skip: "has a decoy already"})
					continue
				}
				out = append(out, planHistory(p, o))
			}
			if n == 0 {
				out = append(out, Step{Place: place, Skip: "no zsh or bash history in your home folder"})
			}
		case "aws":
			out = append(out, planAWS(filepath.Join(o.Home, ".aws", "credentials"), o, have))
		case "files":
			for _, dir := range []string{"Desktop", "Documents"} {
				p := filepath.Join(o.Home, dir, "api-keys-old.txt")
				if have[place+"|"+p] {
					out = append(out, Step{Place: place, File: p, Skip: "has a decoy already"})
					continue
				}
				if fi, err := os.Stat(filepath.Dir(p)); err != nil || !fi.IsDir() {
					continue
				}
				if _, err := os.Lstat(p); err == nil {
					out = append(out, Step{Place: place, File: p, Skip: "a file of that name is there already"})
					continue
				}
				out = append(out, newFile(place, p, "Keys from before the move to the new accounts. Revoke after March.\n", o, "stripe", "aws"))
				break
			}
		case "keychain":
			out = append(out, planKeychain(o)...)
		default:
			out = append(out, Step{Place: place, Skip: "unknown place: " + PlaceNames()})
		}
	}
	return out
}

func pick(o Options, kinds ...string) string {
	b := make([]byte, 1)
	io.ReadFull(o.Rand, b)
	return kinds[int(b[0])%len(kinds)]
}

func gen(o Options, kinds ...string) []Value {
	var out []Value
	for _, k := range kinds {
		v, err := Generate(k, o.Rand)
		if err == nil {
			out = append(out, v...)
		}
	}
	return out
}

func (o Options) git(dir string, args ...string) *exec.Cmd {
	bin := o.Git
	if bin == "" {
		bin = "git"
	}
	c := exec.Command(bin, append([]string{"-C", dir}, args...)...)
	c.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0")
	return c
}

func planProject(dir string, o Options, have map[string]bool) Step {
	s := Step{Place: "projects"}
	out, err := o.git(dir, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		s.File, s.Skip = dir, "not a git repository: ocluso puts decoys only in files git ignores"
		return s
	}
	root := strings.TrimSpace(string(out))
	if have["projects|"+root] {
		s.File, s.Skip = root, "has a decoy already"
		return s
	}
	for _, name := range projectNames {
		if frameworkNames[name] { // never, whatever the list says
			continue
		}
		p := filepath.Join(root, name)
		if _, err := os.Lstat(p); err == nil {
			continue // an existing file is the user's
		}
		s.File = p
		// Exit 0: ignored. 1: not ignored. A tracked file is never "ignored".
		if err := o.git(root, "check-ignore", "-q", "--", name).Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) && ee.ExitCode() == 1 {
				s.Skip = "git does not ignore " + name + " here: ocluso puts decoys only in ignored files. Add .env* to .gitignore first"
			} else {
				s.Skip = "git could not say whether it ignores " + name
			}
			return s
		}
		return newFile("projects", p, "# Old keys, from before the move to the new account. Not used any more.\n", o, "stripe", pick(o, "aws", "openai", "anthropic", "github"))
	}
	s.File, s.Skip = root, "has .env.backup and .env.old already, and ocluso never changes a file of yours"
	return s
}

func newFile(place, path, intro string, o Options, kinds ...string) Step {
	vs := gen(o, kinds...)
	var text, shown strings.Builder
	text.WriteString(intro)
	shown.WriteString(intro)
	for _, v := range vs {
		fmt.Fprintf(&text, "%s=%s\n", v.Name, v.Value)
		fmt.Fprintf(&shown, "%s=%s\n", v.Name, cut(v.Value))
	}
	return Step{Place: place, File: path, Line: 1, Lines: strings.Count(text.String(), "\n"), text: text.String(), Shown: shown.String(), values: vs, created: true}
}

func cut(v string) string { return v[:min(len(v), 12)] + "…" }

var zshExtended = regexp.MustCompile(`^: [0-9]+:[0-9]+;`)

func planHistory(path string, o Options) Step {
	s := Step{Place: "history", File: path}
	b, err := os.ReadFile(path)
	if err != nil {
		s.Skip = "can't be read: " + err.Error()
		return s
	}
	vs := gen(o, pick(o, "stripe", "github", "openai", "anthropic"))
	v := vs[0]
	line, shown := "export "+v.Name+"="+v.Value, "export "+v.Name+"="+cut(v.Value)
	lines := bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n"))
	if len(lines) > 0 && zshExtended.Match(lines[len(lines)-1]) {
		stamp := fmt.Sprintf(": %d:0;", o.Now.Unix())
		line, shown = stamp+line, stamp+shown
	}
	s.text, s.Shown, s.values, s.Lines, s.size = line+"\n", shown+"\n", vs, 1, int64(len(b))
	s.newline = len(b) > 0 && b[len(b)-1] != '\n'
	s.Line = bytes.Count(b, []byte("\n")) + 1
	if s.newline {
		s.Line++
	}
	return s
}

const awsProfile = "prod-admin-old"

func planAWS(path string, o Options, have map[string]bool) Step {
	s := Step{Place: "aws", File: path}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.Skip = "there is no ~/.aws/credentials, and ocluso doesn't make one"
		return s
	case err != nil:
		s.Skip = "can't be read: " + err.Error()
		return s
	case have["aws|"+path]:
		s.Skip = "has a decoy already"
		return s
	case regexp.MustCompile(`(?m)^\s*\[\s*` + awsProfile + `\s*\]`).Match(b):
		s.Skip = "a profile called " + awsProfile + " is there already"
		return s
	}
	vs := gen(o, "aws")
	var text, shown strings.Builder
	fmt.Fprintf(&text, "[%s]\n", awsProfile)
	fmt.Fprintf(&shown, "[%s]\n", awsProfile)
	for _, v := range vs {
		fmt.Fprintf(&text, "%s = %s\n", strings.ToLower(v.Name), v.Value)
		fmt.Fprintf(&shown, "%s = %s\n", strings.ToLower(v.Name), cut(v.Value))
	}
	s.text, s.Shown, s.values, s.Lines, s.size = text.String(), shown.String(), vs, 3, int64(len(b))
	s.newline = len(b) > 0 && b[len(b)-1] != '\n'
	s.Line = bytes.Count(b, []byte("\n")) + 1
	if s.newline {
		s.Line++
	}
	return s
}

func newID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Apply carries out a step. A file that changed since the plan, or that
// appeared, is left alone.
func Apply(s Step, now time.Time) (Placement, error) {
	if s.Skip != "" || s.text == "" {
		return Placement{}, errors.New("nothing to do")
	}
	if s.item != "" {
		return applyKeychain(s, now)
	}
	p := Placement{ID: newID(), Place: s.Place, File: s.File, At: now.UTC(), Created: s.created, Newline: s.newline}
	for _, v := range s.values {
		p.Prints = append(p.Prints, PrintOf(v))
	}
	if s.created {
		fh, err := os.OpenFile(s.File, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return Placement{}, err
		}
		_, err = fh.WriteString(s.text)
		if cerr := fh.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(s.File)
			return Placement{}, err
		}
		p.FileSum = Sum(s.text)
		return p, nil
	}
	fi, err := os.Stat(s.File)
	if err != nil {
		return Placement{}, err
	}
	if fi.Size() != s.size {
		return Placement{}, errors.New("it changed while ocluso was getting ready; nothing was written")
	}
	fh, err := os.OpenFile(s.File, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return Placement{}, err
	}
	add := s.text
	if s.newline {
		add = "\n" + add
	}
	_, err = fh.WriteString(add)
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return Placement{}, err
	}
	p.LineSum = Sum(strings.TrimSuffix(s.text, "\n"))
	return p, nil
}

// Outcome of removing a placement.
const (
	Removed = "removed"
	Gone    = "gone"    // it was not there any more
	Changed = "changed" // the file changed since ocluso made it: left as it is
)

// There: the decoy is where ocluso put it.
const There = "there"

// Unknown: the keychain couldn't be read, so nobody knows.
const Unknown = "unknown"

// State says whether a placement is still there, gone or changed, changing
// nothing. k is the keychain.
func State(p Placement, k Keys) string {
	if p.Item != "" {
		st, err := itemState(p, k)
		if err != nil {
			return Unknown
		}
		return st
	}
	b, err := os.ReadFile(p.File)
	switch {
	case err != nil:
		return Gone
	case p.Created && Sum(string(b)) != p.FileSum:
		return Changed
	case p.Created:
		return There
	}
	n := blockLines(p)
	lines := strings.SplitAfter(string(b), "\n")
	for i := 0; i+n <= len(lines); i++ {
		if Sum(strings.TrimSuffix(strings.Join(lines[i:i+n], ""), "\n")) == p.LineSum {
			return There
		}
	}
	return Gone
}

// blockLines is how many lines ocluso appended: the AWS header and one line
// per value, else one.
func blockLines(p Placement) int {
	if p.Place == "aws" {
		return len(p.Prints) + 1
	}
	return 1
}

// Remove takes a placement out exactly: a file ocluso made is deleted only
// while it is byte for byte what ocluso wrote; lines ocluso appended are
// removed by exact match, and everything else in the file stays.
func Remove(p Placement, k Keys) (string, error) {
	if p.Item != "" {
		return removeItem(p, k)
	}
	b, err := os.ReadFile(p.File)
	if errors.Is(err, fs.ErrNotExist) {
		return Gone, nil
	}
	if err != nil {
		return "", err
	}
	if p.Created {
		if Sum(string(b)) != p.FileSum {
			return Changed, nil
		}
		return Removed, os.Remove(p.File)
	}
	n := blockLines(p)
	lines := strings.SplitAfter(string(b), "\n")
	var kept []string
	found, last := false, false
	for i := 0; i < len(lines); {
		if i+n <= len(lines) && Sum(strings.TrimSuffix(strings.Join(lines[i:i+n], ""), "\n")) == p.LineSum {
			found, last = true, i+n == len(lines) || i+n == len(lines)-1 && lines[len(lines)-1] == ""
			i += n
			continue
		}
		kept = append(kept, lines[i])
		i++
	}
	if !found {
		return Gone, nil
	}
	out := strings.Join(kept, "")
	if p.Newline && last { // the line break ocluso added before it
		out = strings.TrimSuffix(out, "\n")
	}
	real, err := filepath.EvalSymlinks(p.File)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	tmp := real + ".ocluso-tmp"
	if err := os.WriteFile(tmp, []byte(out), fi.Mode().Perm()); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, real); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return Removed, nil
}

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/decoy"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/keyformat"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/runner"
	"github.com/DeeAjayi/ocluso/internal/store"
)

type dotenvRef struct {
	Var    string `json:"var"`
	Token  string `json:"token"`
	Stored bool   `json:"stored"`
	From   string `json:"from,omitempty"` // the address the file gives, instead of a name
}

type dotenvPlain struct {
	Var    string `json:"var"`
	Line   int    `json:"line"`
	Reason string `json:"reason"` // why it can't be moved; "" if it can
	// Possible says why it is only a possible key; "" if it is sure. See
	// commitcheck.Possible.
	Possible string `json:"possible,omitempty"`
}

type dotenvView struct {
	File    string        `json:"file"`
	Trust   string        `json:"trust"` // trusted | untrusted | changed | replaced | none (no references)
	InGit   bool          `json:"in_git"`
	Refs    []dotenvRef   `json:"refs"`
	Plain   []dotenvPlain `json:"plain"`
	Problem string        `json:"problem,omitempty"` // the file can't be read, or a reference in it is unusable
	Ignored []dotenvPlain `json:"ignored,omitempty"` // addresses that can't be used, left to other tools
	file    *dotenv.File
}

// cmdDotenv shows what the env files here hold. `dotenv move` is convert.
func (a *App) cmdDotenv(in []string) error {
	if len(in) > 0 && in[0] == "move" {
		return a.cmdConvert(in[1:])
	}
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	dir := envDir(".")
	files := p.pos
	if len(files) == 0 {
		files = append(envFilesListed(dir), envFilesBelow(dir)...)
	}
	views := []*dotenvView{}
	tr := a.loadTrust("env files")
	for _, path := range files {
		v, err := a.viewDotenv(f, tr, path)
		if err != nil {
			return err
		}
		views = append(views, v)
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"files": views})
	}
	a.printDotenv(f, views, dir)
	return nil
}

var (
	exampleRe = regexp.MustCompile(`(?i)\.(?:example|sample|template|tmpl|tpl|dist|schema|vault|enc|age|gpg|bak|swp)$|~$`)
	skipDirRe = regexp.MustCompile(`^(?:\..*|node_modules|vendor|venv|env|target|dist|build|out|coverage|__pycache__|Pods)$`)
)

// envFilesListed returns the .env and .env.* files in dir, without examples.
func envFilesListed(dir string) []string {
	out := envFilesAt(dir) // by name, which also finds .ENV on a disk that ignores case
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		n := e.Name()
		if !strings.HasPrefix(n, ".env.") || contains(defaultEnvFiles, n) || exampleRe.MatchString(n) || dotenv.IsTemp(n) {
			continue
		}
		if fi, err := os.Stat(filepath.Join(dir, n)); err == nil && !fi.IsDir() {
			out = append(out, filepath.Join(dir, n))
		}
	}
	return out
}

// envFilesBelow finds the env files of a monorepo's packages.
func envFilesBelow(dir string) []string { return below(dir, envFilesListed) }

// below collects what list finds in the folders below dir. It looks only
// inside a repository, a few levels down, and not into nested repositories.
func below(dir string, list func(dir string) []string) []string {
	if _, err := os.Lstat(filepath.Join(envRoot(dir), ".git")); err != nil {
		return nil
	}
	return walkBelow(dir, list)
}

func walkBelow(dir string, list func(dir string) []string) []string {
	var out []string
	left := 3000 // folders
	var walk func(d string, depth int)
	walk = func(d string, depth int) {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			sub := filepath.Join(d, e.Name())
			if !e.IsDir() || skipDirRe.MatchString(e.Name()) {
				continue
			}
			if left--; left < 0 {
				return
			}
			if _, err := os.Lstat(filepath.Join(sub, ".git")); err == nil {
				continue
			}
			out = append(out, list(sub)...)
			if depth < 4 {
				walk(sub, depth+1)
			}
		}
	}
	walk(dir, 1)
	return out
}

var (
	publicVar  = regexp.MustCompile(`(?i)^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)|PUBLISHABLE`)
	settingVar = regexp.MustCompile(`(?i)TOKENS$|^MAX_|_MAX_|EXPIR|_(?:LIMIT|COUNT|LENGTH|SIZE|MODE|TYPE|ALGORITHM|HEADER|ENABLED|DISABLED|REQUIRED|TIMEOUT|LIFETIME|DAYS|HOURS|MINUTES|SECONDS|ROUNDS|PREFIX)$|PUBLIC_KEY`)
	passVar    = regexp.MustCompile(`(?i)_PASS$|^PASS$|PASSPHRASE|.+_PWD$`) // besides secretName
	settingVal = regexp.MustCompile(`(?i)^(?:true|false|yes|no|on|off|none|null|[0-9]{1,5}|(?:\.{1,2}|~)/.*|/.*\.(?:pem|key|crt|json|txt)|https?://[^@]*)$`)
	urlPassRe  = regexp.MustCompile(`^[a-z][a-z0-9+.\-]*://[^:/@\s]*:([^@/\s]{8,})@[^/:@\s]+\.[^/:@\s]+`)
	// obviousRe is strict: such a value may be replaced and is not kept anywhere.
	obviousRe = regexp.MustCompile(`(?i)^(?:<.*>|[a-z_-]{0,12}x{4,}|\*{3,}|\S{0,12}\.\.\.|change[-_ ]?me|replace[-_ ]?(?:me|this)|todo|tbd|placeholder` +
		`|(?:[a-z]{2,6}[-_]){0,3}(?:(?:insert|enter|put|add|paste)[-_ ])?your[-_ ](?:[a-z]+[-_ ]){0,4}(?:key|token|secret|password|here|goes)(?:[-_ ](?:goes[-_ ])?here)?)$`)
)

// keyKind is what an assignment means for ocluso.
type keyKind int

const (
	notKey   keyKind = iota
	plainKey         // a value that can be stored
	emptyKey         // a secret's name with nothing, or an obvious placeholder, in it
	keptKey          // looks like a key, but has to stay; see the reason
)

type classifier struct {
	f         *store.File
	only      []string // variables the user asked for, whether they look like keys or not
	times     map[string]int
	temporary bool // holds short-lived AWS credentials
	modes     map[string]string
	shims     bool // a file that shims read, so shimHazard applies
}

func newClassifier(f *store.File, file *dotenv.File, only []string) *classifier {
	c := &classifier{f: f, only: only, times: map[string]int{}}
	if c.shims = contains(defaultEnvFiles, filepath.Base(file.Path)); c.shims {
		c.modes = modeVars(filepath.Dir(file.Path))
	}
	for _, e := range file.Entries {
		c.times[e.Var]++
		c.temporary = c.temporary || (e.Var == "AWS_SESSION_TOKEN" || e.Var == "AWS_SECURITY_TOKEN") && e.Value != ""
	}
	return c
}

// secretVar reports whether a variable's name says it holds a secret. A
// public one is built into the app for everyone to see. dotenv.SettingName has
// the names that shell files and commands also treat as settings.
func secretVar(v string) bool {
	return v == "AWS_ACCESS_KEY_ID" || (secretName.MatchString(v) || passVar.MatchString(v)) && !publicName.MatchString(v) && !publicVar.MatchString(v) && !settingVar.MatchString(v) && !dotenv.SettingName(v)
}

func (c *classifier) look(e dotenv.Entry) (keyKind, string) {
	if e.Var == "" || e.BadRef || e.BadAddr || e.Token != "" || decoy.Known().Is(e.Value) { // ocluso's own decoys
		return notKey, ""
	}
	asked := contains(c.only, e.Var)
	named := asked || secretVar(e.Var)
	v := e.Value
	if e.Problem == "" && !named {
		kind := checks.Detect(v)
		m := urlPassRe.FindStringSubmatch(v)
		password := m != nil && !dummyValue.MatchString(m[1]) && !obviousRe.MatchString(m[1]) && !strings.Contains(v, "@127.")
		if publicVar.MatchString(e.Var) || !password && (kind == "" || kind == "jwt") && keyformat.In(v) == nil {
			return notKey, ""
		}
	}
	old, at := c.f.Retired(v)
	switch {
	case !named && e.Problem != "":
		return notKey, ""
	case e.Problem != "":
		return keptKey, e.Problem
	case !asked && settingVal.MatchString(v):
		return notKey, ""
	case project.UnsafeVar(e.Var):
		return keptKey, "controls how programs run"
	case c.times[e.Var] != 1:
		return keptKey, "is set more than once in this file"
	case c.temporary && strings.HasPrefix(e.Var, "AWS_"):
		return keptKey, "is a temporary AWS credential; add the profile instead: ocluso add NAME --aws-profile PROFILE"
	case c.shims && !asked && shimHazard(e.Var, c.modes) != "":
		return keptKey, shimHazard(e.Var, c.modes) + ". Choose it with --only " + e.Var + " if that is fine"
	case v == "" || obviousRe.MatchString(v):
		return emptyKey, ""
	case len(v) < redact.MinSecretLen:
		return keptKey, "is too short to hide in a program's output"
	case !asked && dummyValue.MatchString(v):
		return keptKey, "may be a placeholder; if it is real, choose it with --only " + e.Var
	case !asked && !distinctive(v):
		return keptKey, "is too ordinary a value: ocluso would also hide it where programs print it for other reasons. If it is a secret, choose it with --only " + e.Var
	case old != nil:
		return keptKey, fmt.Sprintf("is an old value of %s, replaced on %s; put the right key in the file first", old.Name, at.Local().Format("2 Jan 2006"))
	}
	return plainKey, ""
}

// possible says why the key in e is only a possible one, "" if it is sure:
// ocluso knows the value, or it has a known format.
func (c *classifier) possible(e dotenv.Entry) string {
	if knownValue(c.f, e.Value) {
		return ""
	}
	why := commitcheck.ByName
	if urlPassRe.MatchString(e.Value) {
		why = commitcheck.InAddress
	}
	return commitcheck.Possible(e.Var, e.Value, why)
}

// knownValue reports whether v is, or was, the value of a stored key, as far
// as ocluso can tell without reading one: by the fingerprints it keeps of old
// values, and of keys behind Touch ID or in another manager.
func knownValue(f *store.File, v string) bool {
	p := f.Fingerprint(v)
	if p == "" {
		return false
	}
	if t, _ := f.Retired(v); t != nil {
		return true
	}
	for _, t := range f.Tokens {
		if t.LastPrint == p {
			return true
		}
	}
	return false
}

// viewDotenv describes one file.
func (a *App) viewDotenv(f *store.File, tr *project.Trust, path string) (*dotenvView, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// The physical folder, as in envDir, so that a file has one name here.
	abs = filepath.Join(physical(filepath.Dir(abs)), filepath.Base(abs))
	v := &dotenvView{File: abs, Trust: "none", Refs: []dotenvRef{}, Plain: []dotenvPlain{}}
	file, err := dotenv.Load(abs)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("there is no file %s", printable(path))
	}
	if err != nil {
		v.Problem = err.Error()
		return v, nil
	}
	v.file = file
	v.InGit = gitTracked(abs)
	refs, err := file.Refs()
	if err != nil {
		v.Problem = err.Error()
	} else if len(refs) > 0 {
		v.Trust = tr.EnvState(&project.EnvFile{Path: abs, Refs: refs})
	}
	c := newClassifier(f, file, nil)
	listed := map[string]bool{}
	for _, e := range file.Entries {
		if e.Token != "" && refs[e.Var] == e.Token && !listed[e.Var] {
			listed[e.Var] = true
			r := dotenvRef{Var: e.Var, Token: e.Token}
			if project.IsAddress(e.Token) {
				r.Token, r.From = "", e.Token
			}
			if v.Trust == project.TrustOK {
				r.Token = firstNonEmpty(tr.EnvFiles[(&project.EnvFile{Path: abs}).Key()].Uses[e.Var], r.Token)
			}
			r.Stored = f.Get(r.Token) != nil
			if a.Agent && v.Trust != project.TrustOK && !r.Stored {
				r.Token, r.From = "", "" // a name nobody approved and nobody has: only the file's author talking
			}
			v.Refs = append(v.Refs, r)
		}
		if e.BadAddr {
			v.Ignored = append(v.Ignored, dotenvPlain{Var: displayName(e.Var), Line: e.Line, Reason: e.Problem})
		}
		if kind, why := c.look(e); kind == plainKey || kind == keptKey {
			v.Plain = append(v.Plain, dotenvPlain{e.Var, e.Line, why, c.possible(e)})
		}
	}
	return v, nil
}

// gitTracked reports whether git has the file, also as .ENV, or whether that
// can't be told. It runs no hook or monitor the repository configures, and not
// our own git shim.
func gitTracked(path string) bool {
	if _, err := os.Lstat(filepath.Join(envRoot(filepath.Dir(path)), ".git")); err != nil {
		return false
	}
	git, err := runner.LookPath("git", config.ShimDir())
	if err != nil || !filepath.IsAbs(git) {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, git, "-c", "core.fsmonitor=false", "ls-files", "--error-unmatch", "--", ":(icase,literal)"+filepath.Base(path))
	cmd.Dir = filepath.Dir(path)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") { // set inside a git hook, for another repository perhaps
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1")
	var ee *exec.ExitError
	// 1 is git's answer for "I don't have it"; anything else is no answer.
	return !(errors.As(cmd.Run(), &ee) && ee.ExitCode() == 1)
}

// shown is a file's path as the user would type it here.
func shown(path string) string {
	// The app runs in /, where a relative path would mean nothing to the reader.
	if r, err := filepath.Rel(physical("."), path); err == nil && !strings.HasPrefix(r, "..") && physical(".") != "/" {
		return printable(r)
	}
	return printable(tilde(path))
}

// typedPath is a file's path as an argument.
func typedPath(path string) string {
	s := shown(path)
	if regexp.MustCompile(`^[A-Za-z0-9_.~][A-Za-z0-9_./-]*$`).MatchString(s) && s != "move" {
		return s
	}
	return shellQuote(path)
}

func (a *App) printDotenv(f *store.File, views []*dotenvView, dir string) {
	if len(views) == 0 {
		a.printf("No .env files in %s.\n", printable(tilde(dir)))
		return
	}
	refs, plain, missing := 0, 0, map[string]bool{}
	var movable, ask, other []string
	for _, v := range views {
		refs += len(v.Refs)
		plain += len(v.Plain)
		can := false
		for _, p := range v.Plain {
			can = can || p.Reason == ""
		}
		if can {
			movable = append(movable, typedPath(v.File))
		}
		for _, r := range v.Refs {
			if !r.Stored && r.Token != "" {
				missing[r.Token] = true
			}
		}
		unset := false
		for _, r := range v.Refs {
			unset = unset || r.From != "" && !r.Stored
		}
		if v.Trust != "none" && (v.Trust != project.TrustOK || unset) {
			ask = append(ask, typedPath(v.File))
		}
		if len(v.Refs) > 0 && !(filepath.Dir(v.File) == dir && contains(defaultEnvFiles, filepath.Base(v.File))) {
			other = append(other, v.File)
		}
	}
	a.printf("%s: %s in ocluso, %s still in plain text.\n", plural(len(views), "env file"), plural(refs, "key"), plural(plain, "key"))
	for _, v := range views {
		var notes []string
		switch v.Trust {
		case project.TrustOK:
			notes = append(notes, "approved")
		case project.TrustChanged:
			notes = append(notes, "CHANGED since you approved it: nothing is injected")
		case project.TrustReplaced:
			notes = append(notes, "in a directory that replaced the one you approved: nothing is injected")
		case project.TrustNone:
			notes = append(notes, "NOT APPROVED: nothing is injected")
		}
		if v.InGit {
			notes = append(notes, "in git")
		}
		a.printf("\n%s", shown(v.File))
		if len(notes) > 0 {
			a.printf("  (%s)", strings.Join(notes, ", "))
		}
		a.printf("\n")
		for _, r := range v.Refs {
			note := "stored"
			if !r.Stored {
				note = "MISSING"
			}
			what := dotenv.Scheme + firstNonEmpty(r.Token, "...")
			if r.From != "" {
				what = r.From
				if r.Stored {
					note = "stored as " + r.Token
				} else {
					note = "not set up yet"
				}
			}
			a.printf("  %-28s %-34s %s\n", r.Var, what, note)
		}
		for _, p := range v.Plain {
			a.printf("  %-28s plain text, line %d", p.Var, p.Line)
			if p.Reason != "" {
				a.printf(" (stays: it %s)", p.Reason)
			}
			a.printf("\n")
		}
		for _, p := range v.Ignored {
			a.printf("  %-28s line %d is left to your app: %s\n", p.Var, p.Line, p.Reason)
		}
		if v.Problem != "" {
			a.printf("  problem: %s\n", v.Problem)
		}
		if len(v.Refs)+len(v.Plain) == 0 && v.Problem == "" {
			a.printf("  no keys\n")
		}
	}
	a.printf("\n")
	switch {
	case len(movable) > 0:
		a.printf("Move the plain keys into ocluso: ocluso convert %s\n", strings.Join(movable, " "))
	case len(missing) > 0:
		a.printf("Add what is missing: ocluso add %s\n", strings.Join(keys(missing), "; ocluso add "))
	case len(ask) > 0:
		a.printf("Review and approve: ocluso trust %s\n", ask[0])
	case len(other) > 0 && len(other) == len(withRefs(views)):
		if d := filepath.Dir(other[0]); d != dir && contains(defaultEnvFiles, filepath.Base(other[0])) {
			a.printf("Start the app from its folder: cd %s && ocluso run -- COMMAND\n", typedPath(d))
		} else {
			a.printf("Start the app with it: ocluso run --env-file %s -- COMMAND\n", typedPath(other[0]))
		}
	case refs > 0:
		a.printf("Start the app with its keys: ocluso run -- COMMAND\n")
	}
}

func withRefs(views []*dotenvView) (out []*dotenvView) {
	for _, v := range views {
		if len(v.Refs) > 0 {
			out = append(out, v)
		}
	}
	return out
}

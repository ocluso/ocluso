package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/awsprofile"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/runner"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// A repository can use another token in place of the usual one: "in this
// folder, GITHUB_TOKEN is github-client". The choice is the user's own and
// stays on this machine, unlike .ocluso.toml.

// repoRoot is the git working tree containing dir, or dir itself. It never
// goes up to the home folder, which some people keep in git.
func repoRoot(dir string) string {
	dir = physical(dir)
	home := physical(config.Home())
	for d := dir; d != home && d != filepath.Dir(d); d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return firstNonEmpty(mainWorktree(d), d)
		}
	}
	return dir
}

func physical(dir string) string {
	dir, _ = filepath.Abs(dir)
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		return r
	}
	return dir
}

// mainWorktree returns the main checkout if d is a linked git worktree.
func mainWorktree(d string) string {
	b, err := os.ReadFile(filepath.Join(d, ".git")) // a file, not a folder, in a worktree
	if err != nil {
		return ""
	}
	git, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
	if !ok {
		return ""
	}
	if !filepath.IsAbs(git) {
		git = filepath.Join(d, git)
	}
	if i := strings.Index(filepath.ToSlash(git), "/.git/worktrees/"); i > 0 {
		return git[:i]
	}
	return ""
}

// tokenGroups are variables that mean the same thing to the programs that
// read them: gh prefers GH_TOKEN over GITHUB_TOKEN.
var tokenGroups = [][]string{{"GITHUB_TOKEN", "GH_TOKEN"}, {"GITLAB_TOKEN", "GL_TOKEN"}}

// choice is one `ocluso use FROM=TO` with every variable it decides.
type choice struct {
	from, to string
	vars     map[string]bool
	dir      string // the folder it was made for
}

func newChoice(f *store.File, from, to string) choice {
	c := choice{from: from, to: to, vars: map[string]bool{}}
	add := func(t *store.Token) {
		names := t.AllNames()
		if t.AWSProfile != "" {
			names = awsprofile.EnvNames
		}
		for _, n := range names {
			c.vars[n] = true
		}
	}
	if store.ValidEnvName(from) {
		c.vars[from] = true
	}
	if t := f.Get(from); t != nil {
		add(t)
	}
	for _, t := range f.Tokens {
		if contains(t.AllNames(), from) {
			add(t)
		}
	}
	for _, g := range tokenGroups {
		for _, v := range g {
			if c.vars[v] {
				for _, w := range g {
					c.vars[w] = true
				}
				break
			}
		}
	}
	return c
}

// usesIn returns the choices that apply in dir. The nearest folder wins, also
// when two choices name the same token differently.
func usesIn(f *store.File, dir string) []choice {
	if len(f.Settings.Repos) == 0 {
		return nil
	}
	var out []choice
	seen := map[string]bool{}
	take := func(d string) {
		fi, err := os.Stat(d)
		if err != nil {
			return
		}
		for repo, set := range f.Settings.Repos {
			// Compare folders, not text: "client" and "Client" can be the same one.
			if ri, err := os.Stat(repo); err != nil || !os.SameFile(fi, ri) || seen[repo] {
				continue
			}
			seen[repo] = true
			var here []choice
			for from, to := range set {
				c := newChoice(f, from, to)
				c.dir = repo
				over := false
				for _, o := range out {
					for v := range c.vars {
						over = over || o.vars[v]
					}
				}
				if !over {
					here = append(here, c)
				}
			}
			sort.Slice(here, func(i, j int) bool { return here[i].from < here[j].from })
			out = append(out, here...)
		}
	}
	for d := physical(dir); ; d = filepath.Dir(d) {
		take(d)
		if m := mainWorktree(d); m != "" {
			take(m)
		}
		if d == filepath.Dir(d) {
			return out
		}
	}
}

// selection is what a command gets after the folder's choices are applied.
type selection struct {
	names   []string
	aliases map[string]string
	clear   []string // variables the command must not inherit
	must    []string // tokens without which the command must not run
}

// applyUses swaps in the tokens chosen for dir, and the keys kept to its
// folders (see scope.go). The usual token must never
// step in for the chosen one, so anything else that supplies the same
// variables is dropped, and inherited values are cleared. typed marks names
// the user gave (-t, -e): a variable set with -e is left as typed. all adds
// every choice (`ocluso run -- CMD`).
func applyUses(f *store.File, dir, cmd string, names []string, aliases map[string]string, typed, all bool) selection {
	sel := selection{names: names, aliases: map[string]string{}}
	for k, v := range aliases {
		sel.aliases[k] = v
	}
	supplies := func(t *store.Token) []string {
		if t.AWSProfile != "" {
			return awsprofile.EnvNames
		}
		return t.EnvFor(cmd)
	}
	byAlias := map[string]bool{}
	for _, v := range aliases {
		byAlias[v] = true
	}
	drop := map[string]bool{}
	choices := usesIn(f, dir)
	choices = append(choices, onlyChoices(f, dir, choices)...)
	for _, c := range choices {
		give, hit, skip := map[string]bool{}, all, false
		gone := map[string]bool{}
		for k, v := range aliases {
			if !c.vars[k] {
				continue
			}
			if typed {
				skip = true
				break
			}
			hit = true
			give[k] = true
			if t := findToken(f, v); t != nil && !contains(t.Commands, cmd) {
				gone[t.Name] = true
			}
		}
		if skip {
			continue
		}
		for _, n := range names {
			t := findToken(f, n)
			if t == nil || typed && byAlias[n] {
				continue
			}
			if t.Name == c.to {
				hit = true
				continue
			}
			for _, v := range supplies(t) {
				if c.vars[v] {
					hit = true
					give[v] = true
					gone[t.Name] = true
				}
			}
		}
		if !hit {
			continue
		}
		for n := range gone {
			drop[n] = true
		}
		sel.must = append(sel.must, c.to)
		to := f.Get(c.to)
		if to != nil && to.AWSProfile != "" {
			continue // it supplies the whole AWS set itself
		}
		if store.ValidEnvName(c.from) {
			give[c.from] = true
		}
		for v := range c.vars {
			if give[v] {
				sel.aliases[v] = c.to
			} else if to == nil || !contains(to.EnvFor(cmd), v) {
				sel.clear = append(sel.clear, v)
			}
		}
	}
	if len(sel.must) == 0 {
		keepOut(f, dir, cmd, &sel, typed)
		return sel
	}
	sel.names = nil
	for _, n := range names {
		if t := findToken(f, n); t == nil || !drop[t.Name] || contains(sel.must, t.Name) {
			sel.names = append(sel.names, n)
		}
	}
	for _, n := range sel.must {
		if !contains(sel.names, n) {
			sel.names = append(sel.names, n)
		}
	}
	keepOut(f, dir, cmd, &sel, typed)
	return sel
}

// enforce clears inherited variables and refuses the command if a token the
// user chose for this folder is missing.
func (s selection) enforce(r *resolved) error {
	for _, n := range s.must {
		if r == nil || !contains(r.used(), n) {
			return fmt.Errorf("not run: this folder uses the token %s, which can't be used here (see `ocluso use`)", n)
		}
	}
	for _, v := range s.clear {
		if _, set := r.env[v]; !set {
			r.env[v] = runner.Unset
		}
	}
	return nil
}

func findToken(f *store.File, n string) *store.Token {
	if t := f.Get(n); t != nil {
		return t
	}
	return f.ByEnv(n)
}

// cmdUse shows or changes which tokens this repository uses.
func (a *App) cmdUse(in []string) error {
	p, err := parse(in, []spec{{"remove", "", kMulti}, {"all", "", kBool}, {"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	root := repoRoot(".")
	f, err := a.load()
	if err != nil {
		return err
	}
	if len(p.pos) == 0 && !p.has("remove") {
		return a.printUses(f, root, p.has("all"), p.has("json"))
	}
	if err := a.refuseAgent("choosing a repository's tokens"); err != nil {
		return err
	}
	set := map[string]string{}
	for _, x := range p.pos {
		from, to, ok := strings.Cut(x, "=")
		if !ok || from == "" || to == "" {
			return usagef("usage: ocluso use GITHUB_TOKEN=github-client | use --remove GITHUB_TOKEN | use [--all]")
		}
		t := f.Get(to)
		if t == nil {
			return noToken(f, to)
		}
		if elsewhere(t, root) {
			return fmt.Errorf("%s is kept to other folders (%s), so this folder can't use it. To let it: ocluso edit %s --only %s", to, scopeText(t), to, strings.Join(append(tildes(t.Only), "."), ","))
		}
		usual := findToken(f, from)
		if usual == nil && !store.ValidEnvName(from) {
			return fmt.Errorf("%s is neither a token nor a variable name", from)
		}
		if (t.AWSProfile != "") != (usual != nil && usual.AWSProfile != "") || strings.HasPrefix(from, "AWS_") && t.AWSProfile == "" {
			return errors.New("for AWS, store each account as a profile (ocluso add NAME --aws-profile P) and choose between those")
		}
		c := newChoice(f, from, to)
		linked, inherited := len(t.Commands) > 0, false
		for _, o := range usesIn(f, root) {
			for v := range c.vars {
				inherited = inherited || o.vars[v]
			}
		}
		if usual == t && !inherited && !a.getsAnother(f, root, t.Name, c.vars) {
			return fmt.Errorf("%s already is %s here", from, to)
		}
		for _, o := range f.Tokens {
			for _, v := range o.AllNames() {
				linked = linked || c.vars[v] && len(o.Commands) > 0
			}
		}
		if !linked && !p.has("json") {
			a.printf("Note: no command gets %s by itself yet. Link it: ocluso edit %s --for COMMAND\n", from, to)
		}
		set[from] = to
	}
	err = a.update(func(f *store.File) error {
		if f.Settings.Repos == nil {
			f.Settings.Repos = map[string]map[string]string{}
		}
		r := f.Settings.Repos[root]
		if r == nil {
			r = map[string]string{}
			f.Settings.Repos[root] = r
		}
		for k, v := range set {
			r[k] = v
		}
		for _, k := range p.multi("remove") {
			if _, ok := r[k]; !ok {
				return fmt.Errorf("%s has no choice for %s", tilde(root), k)
			}
			delete(r, k)
		}
		if len(r) == 0 {
			delete(f.Settings.Repos, root)
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Cwd: root, Result: "changed which tokens this folder uses"})
	if f, err = a.load(); err != nil {
		return err
	}
	return a.printUses(f, root, false, p.has("json"))
}

// getsAnother reports whether something in dir gives a key other than name in
// one of vars: its .ocluso.toml, its .env, or a key kept to it. Then the usual
// key has to be chosen there to be used there.
func (a *App) getsAnother(f *store.File, dir, name string, vars map[string]bool) bool {
	stderr := a.Stderr
	a.Stderr = io.Discard // the files' own problems are for the commands that need them
	defer func() { a.Stderr = stderr }()
	for v := range vars {
		for _, g := range a.whichFolder(f, dir, v, false).Gets {
			if g.Key != name {
				return true
			}
		}
	}
	return false
}

// useView is one folder's choices, for `ocluso use --json`.
type useView struct {
	Folder  string       `json:"folder"`
	Exists  bool         `json:"exists"`
	Choices []choiceView `json:"choices"`
}

type choiceView struct {
	Usual     string   `json:"usual"`            // the variable or key it was made for
	Key       string   `json:"key"`              // the key used instead
	Stored    bool     `json:"stored"`           // false: the key is gone, so commands that need it won't run there
	Variables []string `json:"variables"`        // every variable it decides
	SetIn     string   `json:"set_in,omitempty"` // the folder it was made for, if that is one above
}

func (a *App) printUses(f *store.File, root string, all, asJSON bool) error {
	dirs := map[string][]choice{root: usesIn(f, root)}
	if all {
		dirs = map[string][]choice{}
		for d, set := range f.Settings.Repos {
			for from, to := range set {
				c := newChoice(f, from, to)
				c.dir = d
				dirs[d] = append(dirs[d], c)
			}
		}
	}
	names := map[string]bool{}
	for d := range dirs {
		names[d] = len(dirs[d]) > 0
	}
	if asJSON {
		views := []useView{}
		for _, d := range keys(names) {
			v := useView{Folder: d, Exists: !gone(d), Choices: []choiceView{}}
			for _, c := range dirs[d] {
				x := choiceView{Usual: c.from, Key: c.to, Stored: f.Get(c.to) != nil, Variables: keys(c.vars)}
				if c.dir != d {
					x.SetIn = c.dir
				}
				v.Choices = append(v.Choices, x)
			}
			sort.Slice(v.Choices, func(i, j int) bool { return v.Choices[i].Usual < v.Choices[j].Usual })
			views = append(views, v)
		}
		b, _ := json.MarshalIndent(map[string]any{"folders": views}, "", "  ")
		a.printf("%s\n", b)
		return nil
	}
	n := 0
	for _, d := range keys(names) {
		if !names[d] {
			continue
		}
		a.printf("%s\n", printable(tilde(d)))
		sort.Slice(dirs[d], func(i, j int) bool { return dirs[d][i].from < dirs[d][j].from })
		for _, c := range dirs[d] {
			n++
			note := ""
			if f.Get(c.to) == nil {
				note = "  (no longer stored: commands that need it won't run here)"
			}
			a.printf("  %s = %s%s\n", c.from, c.to, note)
		}
	}
	if n == 0 {
		a.printf("This folder uses your usual tokens. To change one here: ocluso use GITHUB_TOKEN=other-token\n")
	}
	return nil
}

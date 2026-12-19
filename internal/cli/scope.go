package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/awsprofile"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// A key can be kept to some folders (ocluso add NAME --only DIR,...): it is
// given there, in what is under them and in their git worktrees, and refused
// everywhere else, however it is asked for. --elsewhere touch-id asks for Touch
// ID at each use outside them instead. In its folders it stands in for a key
// of every folder that sets the same variable, as `ocluso use` would.

var scopeSpecs = []spec{{"only", "", kMulti}, {"elsewhere", "", kString}, {"everywhere", "", kBool}} // add takes the first two

// applyScope sets t's folders from --only, --everywhere and --elsewhere.
func (a *App) applyScope(t *store.Token, p *args) error {
	if !p.has("only") && !p.has("everywhere") && !p.has("elsewhere") {
		return nil
	}
	if err := a.refuseAgent("choosing where a key may be used"); err != nil {
		return err
	}
	if p.has("only") && p.has("everywhere") {
		return usagef("choose --only DIR,... or --everywhere")
	}
	if p.has("everywhere") {
		if p.has("elsewhere") {
			return usagef("--elsewhere goes with --only: a key for every folder has no elsewhere")
		}
		t.Only, t.Elsewhere = nil, ""
		return nil
	}
	if p.has("only") {
		var dirs []string
		for _, d := range p.multi("only") {
			if d = strings.TrimSpace(d); d == "" {
				continue
			}
			dir, err := onlyDir(d)
			if err != nil {
				return err
			}
			if !contains(dirs, dir) {
				dirs = append(dirs, dir)
			}
		}
		if len(dirs) == 0 {
			return usagef("--only needs folders, e.g. --only . or --only ~/code/shop,~/code/shop-admin")
		}
		sort.Strings(dirs)
		t.Only = dirs
	}
	if p.has("elsewhere") {
		switch e := p.str("elsewhere"); e {
		case "never":
			t.Elsewhere = ""
		case store.ElsewhereTouchID:
			t.Elsewhere = e
		default:
			return usagef("--elsewhere takes never or touch-id (got %q)", e)
		}
	}
	if t.Elsewhere != "" && len(t.Only) == 0 {
		return usagef("--elsewhere goes with --only: say which folders the key is for")
	}
	return nil
}

// onlyDir is the folder --only names, as it is kept: its real path, and for a
// git worktree the main checkout, which stands for all of them.
func onlyDir(d string) (string, error) {
	if strings.HasPrefix(d, "~/") || d == "~" {
		d = filepath.Join(homeDir(), strings.TrimPrefix(d[1:], "/"))
	}
	fi, err := os.Stat(d)
	if err != nil || !fi.IsDir() {
		return "", fmt.Errorf("--only: %s is not a folder", printable(d))
	}
	dir := physical(d)
	if m := mainWorktree(dir); m != "" {
		dir = physical(m)
	}
	if dir == filepath.Dir(dir) {
		return "", fmt.Errorf("--only %s is every folder; leave --only out instead", printable(d))
	}
	return dir, nil
}

func homeDir() string {
	h, _ := os.UserHomeDir()
	return h
}

// inFolders reports whether dir is one of folders, is under one, or is in a git
// worktree of one. Folders are compared as files, as `ocluso use` compares them.
func inFolders(folders []string, dir string) bool {
	var want []os.FileInfo
	for _, f := range folders {
		if fi, err := os.Stat(f); err == nil {
			want = append(want, fi)
		}
	}
	if len(want) == 0 {
		return false
	}
	match := func(d string) bool {
		fi, err := os.Stat(d)
		if err != nil {
			return false
		}
		for _, w := range want {
			if os.SameFile(fi, w) {
				return true
			}
		}
		return false
	}
	for d := physical(dir); ; d = filepath.Dir(d) {
		if match(d) {
			return true
		}
		if m := mainWorktree(d); m != "" && match(m) {
			return true
		}
		if d == filepath.Dir(d) {
			return false
		}
	}
}

// elsewhere reports whether t is kept to folders that dir is not in.
func elsewhere(t *store.Token, dir string) bool {
	return t != nil && len(t.Only) > 0 && !inFolders(t.Only, dir)
}

// scopeText says where t is given, for people: "" for every folder.
func scopeText(t *store.Token) string {
	if len(t.Only) == 0 {
		return ""
	}
	var dirs []string
	for _, d := range t.Only {
		dirs = append(dirs, printable(tilde(d)))
	}
	s := "only in " + strings.Join(dirs, ", ")
	if t.Elsewhere == store.ElsewhereTouchID {
		return s + "; Touch ID each time elsewhere"
	}
	return s
}

// onlyChoices are the keys kept to dir's folders, as choices like those of
// `ocluso use`: in its folders such a key stands in for the usual one. A
// choice made with `ocluso use` for the same variable wins.
func onlyChoices(f *store.File, dir string, made []choice) []choice {
	var out []choice
	for _, t := range f.Tokens {
		if len(t.Only) == 0 || !inFolders(t.Only, dir) {
			continue
		}
		c := choice{to: t.Name, vars: map[string]bool{}}
		names := t.AllNames()
		if t.AWSProfile != "" {
			names = awsprofile.EnvNames
		}
		for _, v := range names {
			c.vars[v] = true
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
		over := false
		for _, o := range append(made, out...) {
			for v := range c.vars {
				over = over || o.vars[v]
			}
		}
		if !over {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].to < out[j].to })
	return out
}

// keepOut handles keys kept to other folders than dir. A key that was only
// bound to the command (--for), where a key for every folder gives the same
// variable, is left out quietly: that one is for here. Any other stays, to be
// refused or asked about where it is read, and no other key may stand in for
// it: those are dropped and the variable is cleared.
func keepOut(f *store.File, dir, cmd string, sel *selection, typed bool) {
	supplies := func(t *store.Token) []string {
		if t.AWSProfile != "" {
			return awsprofile.EnvNames
		}
		return t.EnvFor(cmd)
	}
	var out []*store.Token
	seen := map[string]bool{}
	for _, n := range sel.names {
		if t := findToken(f, n); elsewhere(t, dir) && !seen[t.Name] {
			seen[t.Name] = true
			out = append(out, t)
		}
	}
	aliased := map[string][]string{} // token -> variables it is given as by name
	for v, n := range sel.aliases {
		if t := findToken(f, n); elsewhere(t, dir) {
			aliased[t.Name] = append(aliased[t.Name], v)
			if !seen[t.Name] {
				seen[t.Name] = true
				out = append(out, t)
			}
		}
	}
	if len(out) == 0 {
		return
	}
	drop := map[string]bool{}
	for _, t := range out {
		vars := append(append([]string{}, supplies(t)...), aliased[t.Name]...)
		other := false
		for _, n := range sel.names {
			if u := findToken(f, n); u != nil && u != t && !elsewhere(u, dir) && overlaps(supplies(u), vars) {
				other = true
			}
		}
		if !typed && len(aliased[t.Name]) == 0 && contains(t.Commands, cmd) && other {
			drop[t.Name] = true
			continue
		}
		for _, n := range sel.names {
			if u := findToken(f, n); u != nil && u != t && overlaps(supplies(u), vars) {
				drop[u.Name] = true
			}
		}
		for v, n := range sel.aliases {
			if u := findToken(f, n); u != nil && u != t && contains(vars, v) {
				delete(sel.aliases, v)
			}
		}
		for _, v := range vars {
			if !contains(sel.clear, v) {
				sel.clear = append(sel.clear, v)
			}
		}
	}
	var names []string
	for _, n := range sel.names {
		if t := findToken(f, n); t == nil || !drop[t.Name] {
			names = append(names, n)
		}
	}
	sel.names = names
	for v, n := range sel.aliases {
		if t := findToken(f, n); t != nil && drop[t.Name] {
			delete(sel.aliases, v)
		}
	}
}

func overlaps(a, b []string) bool {
	for _, x := range a {
		if contains(b, x) {
			return true
		}
	}
	return false
}

// outside reports whether t is kept to folders that this command is not in:
// the folder it was started in, or, for a shim, the one the program works in.
func (a *App) outside(t *store.Token) bool {
	if t == nil || len(t.Only) == 0 {
		return false
	}
	return a.scopeUnsure != "" || elsewhere(t, a.workDir()) || a.scopeAt != "" && elsewhere(t, a.scopeAt)
}

// scopeGate is asked before a key is read for use in the folder of the
// command (a.workDir, and for a shim the folder the program works in). A key
// kept to other folders is refused there, or with --elsewhere touch-id asked
// about, once for this command: no approval lasts, and agents are refused.
// handled: the person was asked just now, so no timed approval applies.
func (a *App) scopeGate(name string) (handled bool, _ error) {
	f, err := a.load()
	if err != nil {
		return false, nil // the read itself will say what is wrong
	}
	t := f.Get(name)
	if t == nil || len(t.Only) == 0 || a.checking { // a check sends it only to its provider
		return false, nil
	}
	if !a.outside(t) {
		return false, nil
	}
	dir := a.workDir()
	if a.scopeOK[name] {
		return true, nil
	}
	where := scopeText(t)
	here := printable(tilde(dir))
	if a.scopeUnsure != "" {
		here = "a folder ocluso can't tell (" + printable(a.scopeUnsure) + ")"
	} else if a.scopeAt != "" && elsewhere(t, a.scopeAt) {
		here = printable(tilde(a.scopeAt))
	}
	deny := func(why, msg string) error {
		a.audit(audit.Entry{Event: "denied", Via: firstNonEmpty(a.use.via, "cli"), Tokens: []string{t.Name}, Command: a.asked(), Cwd: a.askDir, Result: why})
		return notApproved{msg: msg}
	}
	if t.Elsewhere != store.ElsewhereTouchID {
		msg := fmt.Sprintf("%s is kept to its folders (%s), and %s is not one of them, so it was not used", t.Name, where, here)
		if a.Agent {
			msg += ". Ask the user"
		} else {
			msg += fmt.Sprintf(". To use it here too: ocluso edit %s --only %s", t.Name, strings.Join(append(tildes(t.Only), "."), ","))
		}
		return false, deny("kept to other folders: "+here, msg)
	}
	switch {
	case a.Agent:
		return false, deny("kept to other folders, and asks for Touch ID there, which agents are not offered: "+here,
			fmt.Sprintf("%s is kept to its folders (%s), and %s is not one of them. Elsewhere it needs Touch ID, which is not offered to AI agents. Ask the user", t.Name, where, here))
	case a.kr != nil && a.kr.Background:
		return false, deny("kept to other folders, and nobody is asked in the background: "+here,
			fmt.Sprintf("%s is kept to its folders (%s); elsewhere it needs Touch ID, and nobody is asked in the background", t.Name, where))
	}
	b, err := a.touch()
	if err != nil {
		return false, err
	}
	title := a.askerName() + " wants to use " + t.Name + ",\nwhich is kept to other folders"
	if isTouch(t) {
		// Its own prompt asks, as this once: nothing held may answer for it.
		b.Take(name)
		if a.scopeTitle == nil {
			a.scopeTitle = map[string]string{}
		}
		a.scopeTitle[name] = title
		return true, nil
	}
	q := a.windowAsk([]string{t.Name}) // no Offers: this once
	q.Title = title
	reason := fmt.Sprintf("use %s, which is kept to other folders (%s), to run “%s” in “%s”", t.Name, where, firstNonEmpty(startedBy(a.asked()), "a command"), here)
	if _, _, _, err = b.OpenAll(nil, t.Name, reason, q); err != nil {
		var no keyring.ErrNotRead
		if !errors.As(err, &no) {
			err = fmt.Errorf("%s is kept to other folders and was not used here: %v", t.Name, err)
		}
		return false, err
	}
	a.audit(audit.Entry{Event: "unlock", Via: "touch-id", Tokens: []string{t.Name}, Command: a.asked(), Cwd: a.askDir, Result: "kept to other folders; approved for this command only: " + here})
	if !a.noWindows { // the broker serves many: it asks each time
		if a.scopeOK == nil {
			a.scopeOK = map[string]bool{}
		}
		a.scopeOK[name] = true
	}
	return true, nil
}

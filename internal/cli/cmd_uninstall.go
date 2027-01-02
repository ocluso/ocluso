package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/commitcheck"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/decoy"
	"github.com/ocluso/ocluso/internal/keyfile"
	"github.com/ocluso/ocluso/internal/lockdown"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/rcscan"
	"github.com/ocluso/ocluso/internal/setup"
	"github.com/ocluso/ocluso/internal/shims"
	"github.com/ocluso/ocluso/internal/store"
)

// `ocluso uninstall` leaves a computer that works without ocluso. `teardown`
// only disconnects the shell and the AI tools; the keys that ocluso took out
// of files stay out, and what uses them stops.
//
// The order matters. Keys go back first, while everything still works through
// ocluso; protection is taken off the stored copies next; the shell and the
// tools are disconnected last, and only once nothing is left that needs
// ocluso. Each step looks at what is there, so a run that stopped anywhere is
// finished by the next one. No stored key is deleted, and the program itself
// is not either: a package manager may own it.

var uninstallSpecs = []spec{{"dry-run", "n", kBool}, {"yes", "y", kBool}, {"in-git", "", kBool}, {"anyway", "", kBool}}

// uninstallPlan is what a run will do.
type uninstallPlan struct {
	holder []backItem // keys in the key holder, before anything reads them
	back   []backItem // keys go back to where they were
	off    []backItem // what else ocluso put on this computer
	touch  []string   // keys behind Touch ID
	left   []backItem // what can't be undone here
	needs  []string   // commands that get a key from ocluso and from nowhere else
	files  []setup.Change
	opts   setup.Options
	keys   int
}

func (p *uninstallPlan) empty() bool {
	return len(p.holder)+len(p.back)+len(p.off)+len(p.touch)+len(p.left)+len(p.files) == 0
}

func (a *App) cmdUninstall(in []string) error {
	p, err := parse(in, uninstallSpecs, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return usagef("usage: ocluso uninstall [--dry-run]")
	}
	if !p.has("dry-run") {
		if err := a.loosen("uninstalling ocluso"); err != nil {
			return err
		}
	}
	pl, err := a.planUninstall(p.has("in-git"))
	if err != nil {
		return err
	}
	if pl.empty() {
		a.printf("Nothing on this computer needs ocluso any more.\n")
		return a.lastWords(pl, p.has("dry-run"))
	}
	a.printUninstall(pl)
	stuck := len(pl.left) > 0 && !p.has("anyway")
	if p.has("dry-run") {
		a.printf("\nDry run: nothing was changed.\n")
		return nil
	}
	if stuck {
		return exitError{exitErr, "\nocluso: nothing was changed, because what is listed last would stop working. See to it and run this again, or go on without it: ocluso uninstall --anyway"}
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("nothing was changed: look at the plan (ocluso uninstall --dry-run), then run it again with --yes")
		}
		if !a.confirm("\nPut the keys back in plain text and disconnect ocluso?") {
			return errors.New("nothing was changed")
		}
	}
	a.printf("\n")
	return a.runUninstall(pl, p)
}

// --- the plan -------------------------------------------------------------------

func (a *App) planUninstall(inGit bool) (*uninstallPlan, error) {
	f, err := a.load()
	if err != nil {
		return nil, fmt.Errorf("the list of keys can't be read, so ocluso can't tell what needs it: %w", err)
	}
	pl := &uninstallPlan{keys: len(f.Tokens)}
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil { // read as an empty list, it would hide the files that need ocluso
		return nil, fmt.Errorf("the list of files you approved can't be read, so ocluso can't tell what needs it: %w", err)
	}
	b := &putBack{a: a, f: f, tr: tr, inGit: inGit, values: map[string]string{}}
	b.shellFiles()
	b.envFiles()
	b.configFiles()
	b.mcpServers()
	b.logins()
	b.kube()
	b.keyFiles()
	for _, it := range b.items {
		if it.why != "" {
			pl.left = append(pl.left, it)
		} else {
			pl.back = append(pl.back, it)
		}
	}
	for _, t := range f.Tokens {
		switch {
		case t.Store == holderStore && t.SSH():
			pl.left = append(pl.left, backItem{place: t.Name, why: "this SSH key stays in the key holder, because its file is gone", fix: "make another SSH key and use that one on your servers"})
		case t.Store == holderStore:
			name := t.Name
			pl.holder = append(pl.holder, backItem{place: name, do: func() error { return a.holderBack(name) }})
		case t.Store == brokerStore:
			pl.left = append(pl.left, backItem{place: t.Name, why: "it is in the Vault", fix: "ocluso broker uninstall prints the script that brings it back; read it, then run it"})
		case isTouch(t):
			pl.touch = append(pl.touch, t.Name)
		}
	}
	if why := a.vaultThere(f); why != "" {
		pl.left = append(pl.left, backItem{place: "the Vault", why: why, fix: "ocluso broker uninstall prints the script that takes it away; read it, then run it"})
	}
	if err := a.planOff(f, pl); err != nil {
		return nil, err
	}
	pl.needs = needsOcluso(f, tr, pl.back)
	if pl.opts, err = a.setupOptions(&args{}); err != nil {
		return nil, err
	}
	pl.files, err = setup.PlanTeardown(pl.opts)
	return pl, err
}

// vaultThere says that a part of ocluso runs as another user, although no key
// is in it. Only that user's own script can take it away.
func (a *App) vaultThere(f *store.File) string {
	if runtime.GOOS != "darwin" || config.KeychainService() != "ocluso" || os.Getenv("OCLUSO_KEYRING") != "" {
		return "" // a test, or settings beside the real ones
	}
	for _, t := range f.Tokens {
		if t.Store == brokerStore {
			return "" // said for that key
		}
	}
	if a.brokerReport().Installed || exists(keychainWatchPlist) {
		return "it runs on this computer as a user of its own"
	}
	return ""
}

func (b *putBack) logins() {
	tools := map[string][]string{}
	for _, t := range b.f.Tokens {
		if tool, _, _ := strings.Cut(t.Login, ":"); tool != "" && !contains(tools[tool], t.Login) {
			tools[tool] = append(tools[tool], t.Login)
		}
	}
	for _, tool := range sortedStores(tools) {
		it := backItem{place: "the login of " + tool}
		for _, l := range tools[tool] {
			if _, where, _ := strings.Cut(l, ":"); where != "" {
				it.names = append(it.names, printable(where))
			}
		}
		it.do = func() error {
			f, err := b.a.load()
			if err != nil {
				return err
			}
			return b.a.returnLogins(f, []string{tool}, false, yesArgs(nil))
		}
		b.add(it)
	}
}

func (b *putBack) kube() {
	for _, t := range b.f.Tokens {
		if t.Kube == nil {
			continue
		}
		files := kubeFilesUsing(t)
		if len(files) == 0 {
			continue
		}
		it := backItem{place: strings.Join(tildes(files), ", "), names: []string{t.Name}}
		if err := copyRefused(t, ""); err != nil {
			it.why, it.fix = err.Error(), "ask whoever looks after that policy"
		}
		it.do = func() error {
			var where []*kubeUser
			for _, u := range b.a.kubeUsers(kubeFiles(t.Kube.Files...)) {
				if u.Token == t.Name {
					where = append(where, u)
				}
			}
			if len(where) == 0 {
				return fmt.Errorf("no kubeconfig file uses %s any more", t.Name)
			}
			return b.a.kubeBack(t, where)
		}
		b.add(it)
	}
}

func (b *putBack) keyFiles() {
	for _, t := range b.f.Tokens {
		if t.KeyFile == nil || t.Store == holderStore || t.Store == brokerStore {
			continue
		}
		to := t.KeyFile.From
		if keyFileThere(t) {
			continue
		}
		it := backItem{place: tilde(to), names: []string{t.Name}}
		fix := "ocluso keep --back " + t.Name + " FILE"
		switch {
		case to == "":
			it.place, it.why, it.fix = t.Name, "ocluso doesn't know where this key file was", fix
		case !exists(filepath.Dir(to)):
			it.why, it.fix = "its folder is gone", fix
		case exists(to) && !(t.SSH() && isPub(to)):
			it.why, it.fix = "another file is there now", fix
		}
		if err := copyRefused(t, ""); err != nil {
			it.why, it.fix = err.Error(), "ask whoever looks after that policy"
		}
		it.do = func() error { return b.a.keepBack(yesArgs(map[string]string{"back": t.Name})) }
		b.add(it)
	}
}

// keyFileThere reports whether the file ocluso keeps is where it was, as after
// `ocluso keep --back`.
func keyFileThere(t *store.Token) bool {
	if t.KeyFile.From == "" || isPub(t.KeyFile.From) {
		return false
	}
	fd, _, err := keyfile.Read(t.KeyFile.From)
	return err == nil && fd != nil && (fd.Sum == t.KeyFile.Sum || fd.Print != "" && fd.Print == t.KeyFile.Print)
}

// planOff lists what ocluso put on this computer besides setup's lines.
func (a *App) planOff(f *store.File, pl *uninstallPlan) error {
	if sshOn() {
		pl.off = append(pl.off, backItem{place: "~/.ssh/config", names: []string{"ocluso's lines"}, do: func() error { return a.cmdSSH([]string{"off", "--yes"}) }})
	}
	s, err := lockdown.Load(lockdownEnv())
	if err != nil {
		return err
	}
	for _, ag := range sortedKeys(pathsOf(s.Agents)) {
		pl.off = append(pl.off, backItem{place: lockdown.Label(ag), names: []string{"the settings of ocluso lockdown"}, do: func() error { return a.lockdownOff(ag, yesArgs(nil)) }})
	}
	r, err := decoy.Load()
	if err != nil {
		return err
	}
	if n := len(r.Placements); n > 0 {
		pl.off = append(pl.off, backItem{place: "decoy keys", names: []string{plural(n, "place")}, do: func() error {
			var ee exitError
			err := a.decoyRemove(yesArgs(nil, "all"))
			if errors.As(err, &ee) { // one that changed since may hold something of the user's
				a.eprintf("ocluso: a decoy stays, because it was changed since: ocluso decoy\n")
				return nil
			}
			return err
		}})
	}
	for _, hook := range sortedKeys(f.Settings.CommitHooks) {
		if commitcheck.HookStarts(hook) == "" {
			continue
		}
		dir := f.Settings.CommitHooks[hook]
		pl.off = append(pl.off, backItem{place: tilde(dir), names: []string{"the check of commits"}, do: func() error { return a.commitHookOff(dir) }})
	}
	return nil
}

// commitHookOff takes the commit check out of the repository in dir.
func (a *App) commitHookOff(dir string) error {
	was, err := os.Getwd()
	if err != nil {
		return err
	}
	if err := os.Chdir(dir); err != nil {
		return err
	}
	defer os.Chdir(was)
	git, err := commitcheck.FindGit(config.ShimDir())
	if err != nil {
		return err
	}
	return a.commitHook(git, false, false)
}

// needsOcluso names the commands that get a key only from ocluso, and not
// from a file that it goes back into.
func needsOcluso(f *store.File, tr *project.Trust, back []backItem) (out []string) {
	set := map[string]bool{}
	for _, it := range back {
		for _, n := range it.names {
			set[n] = true
		}
	}
	for _, t := range f.Tokens {
		if len(t.Commands) == 0 || t.Login != "" || t.Kube != nil || t.KeyFile != nil {
			continue
		}
		there := false
		for _, e := range t.Env {
			there = there || set[e] || os.Getenv(e) != ""
		}
		if !there {
			out = append(out, fmt.Sprintf("%s (%s)", strings.Join(t.Commands, ", "), t.Name))
		}
	}
	sort.Strings(out)
	for _, p := range sortedKeys(pathsOf(tr.Projects)) {
		if names := tr.Projects[p].Tokens; exists(p) && len(names) > 0 {
			out = append(out, fmt.Sprintf("what %s is for (%s)", printable(tilde(p)), displayNames(names)))
		}
	}
	return out
}

func yesArgs(vals map[string]string, set ...string) *args {
	p := &args{vals: map[string][]string{}, set: map[string]bool{"yes": true}}
	for k, v := range vals {
		p.vals[k], p.set[k] = []string{v}, true
	}
	for _, k := range set {
		p.set[k] = true
	}
	return p
}

// --- what the user reads ----------------------------------------------------------

func (a *App) printUninstall(pl *uninstallPlan) {
	list := func(title string, items []backItem) {
		if len(items) == 0 {
			return
		}
		a.printf("\n%s\n", title)
		w := 0
		for _, it := range items {
			w = max(w, min(44, len(it.place)))
		}
		for _, it := range items {
			a.printf("  %s\n", strings.TrimRight(fmt.Sprintf("%-*s  %s", w, printable(it.place), shorten(it.names, 6)), " "))
		}
	}
	a.printf("ocluso uninstall will, in this order:\n")
	list("Move keys out of the key holder", pl.holder)
	list("Put keys back in plain text, where any program can read them", pl.back)
	list("Take away", pl.off)
	if len(pl.touch) > 0 {
		a.printf("\nStop asking for Touch ID for\n  %s\n", shorten(pl.touch, 8))
	}
	if len(pl.files) > 0 {
		a.printf("\nDisconnect your shell and AI tools\n")
		for _, c := range pl.files {
			a.printf("  %-7s  %s\n", map[string]string{"modify": "edit", "delete": "delete", "restore": "restore"}[c.Action], c.Display)
		}
	}
	if pl.keys > 0 {
		a.printf("\nNo stored key is deleted. Those in your keychain are stored so that they can be read without ocluso.\n")
	}
	if len(pl.needs) > 0 {
		a.printf("\nThese commands get their key from ocluso only. Afterwards you give it to them yourself:\n  %s\n", strings.Join(pl.needs, "\n  "))
	}
	if len(pl.left) > 0 {
		a.printf("\n%s\n", a.paint(a.Stdout, bold, "Ocluso can't undo this by itself:"))
		for _, it := range pl.left {
			what := printable(it.place)
			if len(it.names) > 0 {
				what += "  " + shorten(it.names, 6)
			}
			a.printf("  %s\n      %s.\n      What to do: %s\n", what, printable(strings.TrimSuffix(it.why, ".")), printable(it.fix))
		}
	}
}

// --- doing it ---------------------------------------------------------------------

func (a *App) runUninstall(pl *uninstallPlan, p *args) error {
	stop := func(what string, err error) error {
		var ee exitError
		if errors.As(err, &ee) && ee.msg != "" {
			err = errors.New(ee.msg)
		}
		return fmt.Errorf("%s: %w\n  Stopped there. Ocluso is still connected, so nothing that uses it has stopped working. Once that is solved, run this again: it goes on from here", what, err)
	}
	done := func(what string) { a.printf("%s %s\n", a.paint(a.Stdout, green, "✓"), printable(what)) }
	for _, it := range pl.holder {
		if err := a.quietly(it.do); err != nil {
			return stop(it.place, err)
		}
		a.kr = nil
		done(it.place)
	}
	for _, group := range [][]backItem{pl.back, pl.off} {
		for _, it := range group {
			if err := a.quietly(it.do); err != nil {
				return stop(printable(it.place), err)
			}
			a.kr = nil
			done(it.place)
		}
	}
	for _, n := range pl.touch {
		if err := a.quietly(func() error { return a.cmdMigrate([]string{"--to", "keychain", n}) }); err != nil {
			return stop(n, err)
		}
		a.kr = nil
		done(n + " no longer asks for Touch ID")
	}
	if a.standard() != nil && pl.keys > 0 {
		if err := a.quietly(func() error { return a.migrateSealing(false, nil) }); err != nil {
			return stop("your keychain", err)
		}
		a.kr = nil
		done("Stored keys can be read without ocluso")
	}
	// Look again before the way back is gone.
	now, err := a.planUninstall(p.has("in-git"))
	if err != nil {
		return stop("a last look", err)
	}
	if open := append(append(append([]backItem{}, now.holder...), now.back...), now.off...); len(open) > 0 && !onlyDecoys(open) {
		return stop(printable(open[0].place), errors.New("it still needs ocluso"))
	}
	if len(now.touch) > 0 {
		return stop(now.touch[0], errors.New("it still asks for Touch ID"))
	}
	if len(now.left) > 0 && !p.has("anyway") {
		return stop(printable(now.left[0].place), errors.New(strings.TrimSuffix(now.left[0].why, ".")))
	}
	if err := a.ownChange(nil, func() error {
		if err := setup.Apply(now.opts, now.files, false); err != nil {
			return err
		}
		_, _, err := shims.Sync(config.ShimDir(), now.opts.Bin, nil)
		return err
	}); err != nil {
		return stop("your shell and AI tools", err)
	}
	a.audit(audit.Entry{Event: "teardown", Via: "cli", Command: "uninstall", Result: fmt.Sprintf("%d put back, %d file(s) changed", len(pl.back), len(now.files))})
	done("Disconnected your shell and AI tools")
	return a.lastWords(now, false)
}

// quietly runs fn, which is another command's work, without what that command
// says when it went well: it names undo commands that are of no use here.
// Warnings and questions still come through.
func (a *App) quietly(fn func() error) error {
	out := a.Stdout
	a.Stdout = io.Discard
	defer func() { a.Stdout = out }()
	return fn()
}

// onlyDecoys: a decoy that the user changed stays, and no program needs it.
func onlyDecoys(l []backItem) bool {
	for _, it := range l {
		if it.place != "decoy keys" {
			return false
		}
	}
	return true
}

// lastWords says what is still there, and how to delete it.
func (a *App) lastWords(pl *uninstallPlan, dry bool) error {
	if dry {
		return nil
	}
	a.printf("\nOpen a new terminal, and quit and reopen your AI apps. Then delete the program:\n\n")
	for _, app := range []string{"/Applications/Ocluso.app", filepath.Join(config.Home(), "Applications", "Ocluso.app")} {
		if exists(app) {
			a.printf("  Quit Ocluso in the menu bar, then move %s to the Trash   (from Homebrew: brew uninstall --cask ocluso-app)\n", tilde(app))
		}
	}
	if self, err := selfPath(); err == nil && !strings.Contains(self, ".app/") {
		if real := realPath(self); strings.Contains(real, "/Cellar/") {
			a.printf("  brew uninstall ocluso\n")
		} else {
			a.printf("  rm -f %s %s\n", shellQuote(self), shellQuote(filepath.Join(filepath.Dir(self), "ocluso-touch-id")))
		}
	}
	a.printf("\nStill there, for you to keep or delete:\n")
	if pl.keys > 0 {
		where := "in your keychain, under the service name " + config.KeychainService()
		if runtime.GOOS == "darwin" {
			where = "in Keychain Access, called \"ocluso: NAME\""
		}
		a.printf("  Your stored keys, %s. To delete one, before the program is gone: ocluso rm NAME\n", where)
	}
	what := "the names of your keys and the activity log"
	if n := len(rcscan.Backups(config.BackupDir())); n > 0 { // of files that are gone
		what = fmt.Sprintf("the names of your keys, the activity log, and %s of files as they were before setup. One can be the only copy of a file that is gone, and can hold a key", plural(n, "copy"))
	}
	a.printf("  %s: %s\n", tilde(config.Dir()), what)
	if len(pl.left) > 0 {
		a.printf("\nThese still need ocluso, as you were told:\n")
		for _, it := range pl.left {
			a.printf("  %s\n", printable(it.place))
		}
	}
	a.printf("\nDeleted history entries and keys that were replaced don't come back.\n")
	return nil
}

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// exitNotChecked is for a check that could not run. The git hook lets the
// commit through then: only exitErr (a key was found) stops it.
const exitNotChecked = 2

// quietWait is how long the hook waits for the keychain. It answers within
// milliseconds unless it is locked and asks for a password.
const quietWait = 10 * time.Second

// cmdCommitCheck stops a commit that contains a key.
func (a *App) cmdCommitCheck(in []string) error {
	p, err := parse(in, []spec{{"install", "", kBool}, {"remove", "", kBool}, {"json", "", kBool}, {"quiet", "q", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 || p.has("install") && p.has("remove") {
		return usagef("usage: ocluso commit-check [--install | --remove] [--json] [--quiet]")
	}
	git, err := commitcheck.FindGit(config.ShimDir())
	if p.has("install") || p.has("remove") {
		if rerr := a.refuseOrLoosen(p.has("remove"), "changing this repository's git hook"); rerr != nil {
			return rerr
		}
		if err != nil {
			return err
		}
		return a.commitHook(git, p.has("install"), p.has("json"))
	}
	if err != nil {
		return notChecked(err)
	}

	f, err := a.load()
	var skipped []string
	if err != nil { // still look for provider formats
		skipped = append(skipped, "your stored keys: "+err.Error())
		f = &store.File{}
	}
	q := a.quietSecrets(f, quietWait)
	secrets, names := q.secrets, q.names
	skipped = append(skipped, q.skipped(p.has("quiet"))...)
	finder := commitcheck.NewFinder(commitcheck.Lines(secrets))
	scan, partial, err := git.Staged(finder, func(v string) string {
		if t, _ := f.Retired(v); t != nil {
			return t.Name
		}
		return ""
	})
	if err != nil {
		return notChecked(errors.New(printable(finder.Mask(err.Error()))))
	}
	if partial {
		skipped = append(skipped, "binary files (git could not compare one of them, probably because of its size)")
	}
	for i := range scan.Hits {
		scan.Hits[i].File = finder.Mask(scan.Hits[i].File) // a key can be in the name, too
	}
	top, _ := git.Top()
	convert := a.addFixes(scan.Hits, f, top)
	err = a.commitOutcome(scan, names, skipped, finder, p.has("json"), p.has("quiet"))
	// A git hook has no terminal; only a check run by hand asks.
	if !p.has("json") && len(convert) > 0 && a.stdinTTY() && !a.Agent {
		a.offerFixes(convert)
	}
	return err
}

// commitOutcome says what the check found. Only a sure key stops the commit: a
// possible one is a warning, and the commit goes ahead as if nothing was found.
func (a *App) commitOutcome(scan commitcheck.Scan, names, skipped []string, finder *commitcheck.Finder, asJSON, quiet bool) error {
	sure, possible := scan.Split()
	tokens := map[string]bool{}
	var at []string
	for _, h := range sure {
		at = append(at, hitPlace(h)+" "+what(h))
		if h.Token != "" {
			tokens[h.Token] = true
		}
	}
	var decoys, decoyNames []string
	for _, h := range sure {
		if h.Decoy && !contains(decoys, h.Placement) {
			decoys, decoyNames = append(decoys, h.Placement), append(decoyNames, h.Name)
		}
	}
	if len(decoys) > 0 {
		a.decoySignal(4, decoys, decoyNames, "commit-check", "git commit", "", false)
	}
	if len(sure) > 0 {
		a.audit(audit.Entry{Event: "denied", Via: "commit-check", Tokens: keys(tokens), Command: "commit", Result: "key in a commit: " + shorten(at, 3)})
	}
	if asJSON {
		// "hits" are sure keys only, as before; "possible" ones are apart.
		err := json.NewEncoder(a.Stdout).Encode(map[string]any{"ok": len(sure) == 0, "hits": append([]commitcheck.Hit{}, sure...),
			"possible": append([]commitcheck.Hit{}, possible...), "allowed": scan.Allowed, "searched": append([]string{}, names...), "skipped": append([]string{}, skipped...)})
		if err == nil && len(sure) > 0 {
			err = exitError{exitErr, ""}
		}
		return err
	}
	for _, s := range skipped {
		a.eprintf("ocluso: not checked: %s\n", printable(finder.Mask(s)))
	}
	if scan.Allowed > 0 && (len(scan.Hits) > 0 || !quiet) {
		a.eprintf("ocluso: %s marked %s let through\n", plural(scan.Allowed, "line"), commitcheck.AllowMark)
	}
	if len(sure) > 0 {
		a.printHits(sure)
	}
	if len(possible) > 0 {
		a.printPossible(possible, len(sure) > 0)
	}
	if len(sure) > 0 {
		return exitError{exitErr, ""}
	}
	if len(possible) == 0 && !quiet {
		a.printf("No keys in the staged changes.\n")
	}
	return nil
}

func notChecked(err error) error {
	return exitError{exitNotChecked, "ocluso: the staged changes were not checked for keys: " + err.Error()}
}

const showHits = 20

func (a *App) printHits(hits []commitcheck.Hit) {
	found := map[string]bool{}
	wide := 0
	for i, h := range hits {
		found[what(h)] = true
		if i < showHits {
			wide = min(max(wide, len(hitPlace(h))), 50)
		}
	}
	a.eprintf("ocluso: stopped. A key is about to be committed:\n\n")
	for i, h := range hits {
		if i == showHits {
			a.eprintf("  and %s more\n", plural(len(hits)-i, "place"))
			break
		}
		a.eprintf("  %-*s  %s\n", wide, hitPlace(h), what(h))
		a.printFix(h)
	}
	a.eprintf("\nTake it out of the file, run git add again, then commit. Programs can get the key with: ocluso run -t NAME -- COMMAND\n")
	if a.Agent {
		a.eprintf("Do not work around this check. If it is not a real key, ask the user. A fix that changes a file or keeps a key is the user's to run.\n")
		return
	}
	a.eprintf("Not a real key? Put %s in a comment on that line. No room for a comment: git commit --no-verify\n", commitcheck.AllowMark)
}

// printPossible warns about what may be a key. It does not stop the commit.
// after: printHits came first, and said what to do.
func (a *App) printPossible(hits []commitcheck.Hit, after bool) {
	wide := 0
	for i, h := range hits {
		if i < showHits {
			wide = min(max(wide, len(hitPlace(h))), 50)
		}
	}
	if after {
		a.eprintf("\nThis may be a key too, which alone would not stop the commit:\n\n")
	} else {
		a.eprintf("ocluso: warning: this may be a key. It does not stop the commit:\n\n")
	}
	for i, h := range hits {
		if i == showHits {
			a.eprintf("  and %s more\n", plural(len(hits)-i, "place"))
			break
		}
		a.eprintf("  %-*s  %s (%s)\n", wide, hitPlace(h), what(h), h.Possible)
		a.printFix(h)
	}
	switch {
	case after:
	case a.Agent:
		a.eprintf("\nIf it is a real key, ask the user before it is pushed.\n")
	default:
		a.eprintf("\nA real key? Take it out before you push, and keep it in ocluso: ocluso add NAME. Not a key? Put %s in a comment on that line.\n", commitcheck.AllowMark)
	}
}

// printFix says, under a hit, how to take it out and keep it.
func (a *App) printFix(h commitcheck.Hit) {
	if h.Fix != "" {
		a.eprintf("      fix: %s\n", printable(h.Fix))
	}
}

func hitPlace(h commitcheck.Hit) string {
	if h.Line == 0 {
		return printable(h.File)
	}
	return fmt.Sprintf("%s:%d", printable(h.File), h.Line)
}

func what(h commitcheck.Hit) string {
	switch {
	case h.Old:
		return "an old value of " + h.Token
	case h.Token != "":
		return h.Token
	}
	return h.Kind
}

// shorten joins the first n items and counts the rest.
func shorten(l []string, n int) string {
	if len(l) <= n {
		return strings.Join(l, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(l[:n], ", "), len(l)-n)
}

// quiet is what could be read without asking the user.
type quiet struct {
	secrets []redact.Secret
	names   []string
	failed  []string            // the keychain gave no value
	slow    bool                // because it did not answer
	plain   []string            // too short or too ordinary to search for
	asking  map[string][]string // store -> tokens it would ask for
}

// quietSecrets reads the stored values worth searching for, from stores that
// never ask the user, for at most wait.
func (a *App) quietSecrets(f *store.File, wait time.Duration) quiet {
	q := quiet{asking: map[string][]string{}}
	kr, err := a.keyring()
	if err != nil {
		return q // the metadata can't be read; the caller says so
	}
	var ask []string
	for _, t := range f.Tokens {
		if t.AWSProfile != "" {
			continue // nothing is stored
		}
		if s := kr.StoreName(t.Name); !keyring.Quiet(s) {
			q.asking[s] = append(q.asking[s], t.Name)
			continue
		}
		ask = append(ask, t.Name)
	}
	values, errs := make([]string, len(ask)), make([]error, len(ask))
	end := time.Now().Add(wait)
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, n := range ask {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			left := time.Until(end)
			b, err := kr.For(n)
			if err == nil && left <= 0 {
				err = keyring.ErrSlow
			}
			if err == nil {
				values[i], err = keyring.GetWithin(b, n, left)
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for i, n := range ask {
		if errs[i] == nil {
			values[i] = toFind(f.Get(n), values[i])
		}
		switch {
		case errs[i] != nil:
			q.failed = append(q.failed, n)
			q.slow = q.slow || errors.Is(errs[i], keyring.ErrSlow)
		case rcscan.Searchable(values[i]):
			q.secrets = append(q.secrets, redact.Secret{Name: n, Value: values[i]})
			q.names = append(q.names, n)
		default:
			q.plain = append(q.plain, n)
		}
	}
	return q
}

// skipped says what was not searched for. brief leaves out what is no news
// each time.
func (q quiet) skipped(brief bool) (out []string) {
	for _, s := range sortedStores(q.asking) {
		why := "kept in " + storeLabel(s)
		if s == keyring.OnePasswordName {
			why = "1Password would ask for Touch ID"
		}
		if s == touchid.StoreName {
			why = "it asks for Touch ID"
		}
		out = append(out, fmt.Sprintf("%s (%s)", shorten(q.asking[s], 4), why))
	}
	if len(q.failed) > 0 {
		out = append(out, shorten(q.failed, 4)+" (the keychain gave no value; see: ocluso doctor)")
	}
	if len(q.plain) > 0 && !brief {
		out = append(out, shorten(q.plain, 4)+" (too short or too ordinary to search for)")
	}
	return out
}

func sortedStores(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// commitHook adds the check to this repository's pre-commit hook, or takes it out.
func (a *App) commitHook(git *commitcheck.Git, install, asJSON bool) error {
	var path string
	var changed bool
	var err error
	if install {
		bin, berr := selfPath()
		if berr != nil {
			return berr
		}
		path, changed, err = git.Install(bin)
	} else {
		path, changed, err = git.Remove()
	}
	var m *commitcheck.Manual
	if err != nil && !errors.As(err, &m) {
		if errors.Is(err, fs.ErrPermission) {
			return fmt.Errorf("%s can't be changed: permission denied. Nothing was changed", tilde(path))
		}
		return errors.New(printable(err.Error()))
	}
	if m == nil { // so that doctor can look after it
		dir := git.Root(path)
		if f, err := a.load(); err == nil && (install && f.Settings.CommitHooks[path] != dir || !install && f.Settings.CommitHooks[path] != "") {
			if err := a.update(func(f *store.File) error {
				if f.Settings.CommitHooks == nil {
					f.Settings.CommitHooks = map[string]string{}
				}
				f.Settings.CommitHooks[path] = dir
				if !install {
					delete(f.Settings.CommitHooks, path)
				}
				return nil
			}); err != nil {
				a.eprintf("ocluso: warning: ocluso doctor won't look after this hook: %v\n", err)
			}
		}
	}
	if asJSON {
		out := map[string]any{"installed": install && m == nil, "changed": changed, "hook": path, "reason": "", "add": ""}
		if m != nil {
			out["hook"], out["reason"], out["add"] = m.File, m.Why, m.Add
		}
		if err := json.NewEncoder(a.Stdout).Encode(out); err != nil {
			return err
		}
		if m != nil {
			return exitError{exitErr, ""}
		}
		return nil
	}
	hook := printable(tilde(path))
	switch {
	case m != nil && !install:
		return exitError{exitErr, fmt.Sprintf("Nothing was changed: %s.\nIf you added the check to %s yourself, take it out there.", printable(m.Why), printable(tilde(m.File)))}
	case m != nil && m.Add == "":
		return exitError{exitErr, fmt.Sprintf("Nothing was changed: %s.\nTo add the check, run this from %s, and stop the commit if it exits with 1:\n\n  ocluso commit-check --quiet", printable(m.Why), printable(tilde(m.File)))}
	case m != nil:
		return exitError{exitErr, fmt.Sprintf("Nothing was changed: %s.\nTo add the check, put this in %s:\n\n%s", printable(m.Why), printable(tilde(m.File)), m.Add)}
	case !changed && install:
		a.printf("Already on: commits in this repository are checked for keys.\n")
	case !changed:
		a.printf("Nothing to remove: %s has no ocluso check.\n", hook)
	case install:
		a.printf("On. Commits in this repository are checked for keys first (%s).\nUndo: ocluso commit-check --remove\n", hook)
	default:
		a.printf("Off. ")
		if _, err := os.Lstat(path); err != nil {
			a.printf("Removed %s, which ocluso had made.\n", hook)
		} else {
			a.printf("%s is as it was before.\n", hook)
		}
	}
	return nil
}

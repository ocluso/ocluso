package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/procscan"
	"github.com/ocluso/ocluso/internal/rcscan"
	"github.com/ocluso/ocluso/internal/store"
)

// rcLine is one exported token found in a shell file and what cleanup does
// with it. It never carries the value outside this process.
type rcLine struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Name     string `json:"name"`
	StoredAs string `json:"stored_as,omitempty"`
	Action   string `json:"action"` // remove | keep
	Reason   string `json:"reason,omitempty"`
	InGit    bool   `json:"in_git,omitempty"`
	Unbound  bool   `json:"unbound,omitempty"` // no command gets the stored token automatically
	Old      string `json:"old,omitempty"`     // set when the line holds a value that was rotated out on this date
	value    string
}

type cleanupPlan struct {
	RC      []rcLine            `json:"rc"`
	History []rcscan.HistoryHit `json:"history"`
	Saved   []savedCmd          `json:"saved_commands"` // in Claude Code's settings
	Backups int                 `json:"backups"`        // ocluso's own copies of config files that hold a value
	Lone    []string            `json:"backups_ask"`    // those with a key that is not in ocluso, nor in the file any more
	Running []procscan.Proc     `json:"running"`
	Skipped []string            `json:"skipped"` // what could not be checked
	Checked []string            `json:"checked"` // history files read; empty when only named lines were asked for
	Applied bool                `json:"applied"`
	short   []string            // keys left out of the search of the history, also in Skipped
	unset   []string            // variables to unset in open terminals, as commands in the history set them
}

// cmdCleanup removes stored values from places they were left in plain text.
func (a *App) cmdCleanup(in []string) error {
	if err := a.refuseAgent("cleaning up shell files and history"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}, {"typed", "", kBool}}, false)
	if err != nil {
		return err
	}
	if p.has("json") && !p.has("dry-run") && !p.has("yes") {
		return usagef("--json needs --dry-run or --yes")
	}
	if p.has("typed") {
		return a.cleanupTyped(p)
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	plan := cleanupPlan{RC: []rcLine{}, History: []rcscan.HistoryHit{}, Saved: []savedCmd{}, Running: []procscan.Proc{}, Skipped: []string{}, Checked: []string{}, Lone: []string{}}
	// In a terminal, or for lines picked in the app, a person is waiting. Then
	// values that may need an approval count too.
	person := a.stdinTTY() || len(p.pos) > 0
	if !person {
		defer a.background()()
	}
	stored, err := a.storedValues(f, &plan, func(string) bool { return person })
	if err != nil {
		return err
	}
	plan.RC, err = planRC(f, stored, p.pos)
	if err != nil {
		return err
	}
	// Naming lines limits the run to those lines.
	all := len(p.pos) == 0
	blank := stored
	if all {
		plan.Checked = append(plan.Checked, rcscan.HistoryFiles(config.Home())...)
		hits, unread := rcscan.ScanHistory(plan.Checked, stored)
		plan.History = append(plan.History, hits...)
		a.planSaved(f, stored, &plan, person)
		for _, u := range unread {
			plan.Skipped = append(plan.Skipped, u+" could not be read")
		}
		for _, n := range sortedTokens(stored) {
			if !rcscan.Searchable(stored[n]) {
				plan.Skipped = append(plan.Skipped, n+tooShort)
				plan.short = append(plan.short, n)
			}
		}
	} else {
		blank = map[string]string{}
		for _, l := range plan.RC {
			if v := stored[l.StoredAs]; v != "" {
				blank[l.StoredAs] = v
			}
		}
	}
	scrub := rcscan.Scrub{Secrets: blank, Known: all, DryRun: true, Ours: func(v string) bool { return hadKey(f, v) }}
	found, _ := rcscan.ScrubBackups(config.BackupDir(), config.Home(), scrub)
	plan.Backups, plan.Lone = found.Files, append(plan.Lone, found.Lone...)
	vars := map[string]bool{}
	for _, l := range plan.RC {
		vars[l.Name] = true
	}
	// A variable that a shell file sets is dealt with there.
	for _, h := range plan.History {
		for _, v := range h.Vars {
			if !vars[v] && !contains(plan.unset, v) {
				plan.unset = append(plan.unset, v)
			}
		}
	}
	if !shellHas(hookUnset) {
		plan.unset = nil
	}
	for _, v := range plan.unset {
		vars[v] = true
	}
	if all {
		for _, n := range f.AllEnvNames() {
			vars[n] = true
		}
	}
	plan.Running = append(plan.Running, procscan.Holding(keys(vars))...)

	if p.has("dry-run") {
		if p.has("json") {
			return json.NewEncoder(a.Stdout).Encode(plan)
		}
		a.printCleanup(plan)
		a.printf("\nDry run: nothing was changed.\n")
		return nil
	}
	if !p.has("json") {
		a.printCleanup(plan)
	}
	remove := 0
	for _, l := range plan.RC {
		if l.Action == "remove" {
			remove++
		} else if !all {
			return fmt.Errorf("%s:%d was not removed: %s", l.File, l.Line, l.Reason)
		}
	}
	saved := map[string]int{}
	for _, c := range plan.Saved {
		saved[c.Action]++
	}
	doRC, doHistory, doBackups, doUnset := remove > 0, len(plan.History) > 0, plan.Backups > 0, len(plan.unset) > 0
	doSaved, doOther, doLone := saved["remove"] > 0, false, false // a key that is nowhere else is never deleted unasked
	if !p.has("yes") && (doRC || doHistory || doBackups || len(plan.Saved)+len(plan.Lone) > 0) {
		if !a.stdinTTY() {
			return errors.New("nothing changed: review with `ocluso cleanup --dry-run`, then re-run with --yes")
		}
		doRC = doRC && a.confirm(fmt.Sprintf("\nRemove %s from your shell files?", plural(remove, "value")))
		doHistory = doHistory && a.confirm("\nDelete those history entries? This can't be undone.")
		doUnset = doUnset && doHistory && a.confirm(fmt.Sprintf("Also unset $%s in your open terminals?", strings.Join(plan.unset, ", $")))
		doSaved = doSaved && a.confirm(fmt.Sprintf("\nRemove %s from Claude Code's settings? It asks again the next time.", plural(saved["remove"], "saved command")))
		doOther = saved["ask"] > 0 && a.confirm(fmt.Sprintf("\nAlso remove %s with a key that is not in ocluso? No copy is kept. To keep the key, say no and first: ocluso add NAME", plural(saved["ask"], "saved command")))
		doBackups = doBackups && !doRC && a.confirm("\nBlank the values in ocluso's setup backups?")
		doLone = len(plan.Lone) > 0 && (doRC || doBackups || plan.Backups == 0) && a.confirm(fmt.Sprintf("\nAlso blank keys that are not in ocluso in %s? It may be the only copy. To keep a key, say no and first: ocluso add NAME", plural(len(plan.Lone), "setup backup")))
	}
	// One file failing must not stop the rest.
	var errs []error
	rcDone, histDone, savedDone, n := 0, 0, 0, 0
	if doRC {
		rcDone, err = a.removeRC(plan.RC)
		errs = append(errs, err)
	}
	if doHistory {
		for _, h := range plan.History {
			k, err := rcscan.CleanHistory(h.File, stored)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			histDone += k
			a.countRemoved(h.Tokens)
			a.audit(audit.Entry{Event: "cleanup", Via: "cli", Tokens: h.Tokens, Result: fmt.Sprintf("deleted %s from %s", plural(k, "history entry"), h.File)})
		}
	}
	if histDone > 0 {
		tell := []string{config.ScrubHistory}
		if doUnset {
			tell = append(plan.unset, tell...)
			a.audit(audit.Entry{Event: "cleanup", Via: "cli", Tokens: historyTokens(plan), Result: "asked open terminals to unset " + strings.Join(plan.unset, ", ")})
		}
		errs = append(errs, appendScrub(tell))
		if !p.has("json") {
			a.printf("Deleted %s from your history.\n", plural(histDone, "entry"))
		}
	}
	for _, x := range []struct {
		action string
		do     bool
	}{{"remove", doSaved}, {"ask", doOther}} {
		if x.do {
			k, err := a.removeSaved(plan.Saved, x.action)
			savedDone += k
			errs = append(errs, err)
		}
	}
	if savedDone > 0 && !p.has("json") {
		a.printf("Removed %s from Claude Code's settings.\n", plural(savedDone, "saved command"))
	}
	if rcDone > 0 || doBackups || doLone {
		scrub.DryRun, scrub.Lone = false, doLone
		done, err := rcscan.ScrubBackups(config.BackupDir(), config.Home(), scrub)
		n = done.Files
		errs = append(errs, err)
	}
	plan.Applied = rcDone+histDone+savedDone+n > 0
	if p.has("json") {
		return errors.Join(append(errs, json.NewEncoder(a.Stdout).Encode(plan))...)
	}
	if n > 0 {
		a.printf("Blanked them in %s ocluso kept from setup.\n", plural(n, "backup"))
	}
	if rcDone+histDone > 0 {
		if shellHas(hookHistory) {
			a.printf("\nPress Enter in your other terminals, and close fish ones and any from before `ocluso setup`. Then run this again to check.\n")
		} else {
			a.printf("\nClose your open terminals, which still have them. Then run this again to check.\n")
		}
	}
	if rcDone+histDone+savedDone > 0 {
		a.printf("These keys were in plain text: replace each at its provider: ocluso replace\n")
	}
	return errors.Join(errs...)
}

// hadKey reports whether v is a key ocluso has, or had before it was replaced,
// by its fingerprint: the value itself may be one that can't be read now.
func hadKey(f *store.File, v string) bool {
	if t, _ := f.Retired(v); t != nil {
		return true
	}
	if len(v) < 20 || !strings.ContainsAny(v, "0123456789") {
		return false // Seen can't tell these apart
	}
	for _, t := range f.Tokens {
		if f.Seen(t, v) {
			return true
		}
	}
	return false
}

const tooShort = " in history: its value is too short or too ordinary to search for safely"

// What the shell script from setup can do; one from an older ocluso does less.
const (
	hookUnset   = "_ocluso_scrub()"
	hookHistory = "_ocluso_history()"
)

func shellHas(hook string) bool {
	b, _ := os.ReadFile(config.ShellInit())
	return strings.Contains(string(b), hook)
}

func historyTokens(plan cleanupPlan) []string {
	m := map[string]bool{}
	for _, h := range plan.History {
		for _, t := range h.Tokens {
			m[t] = true
		}
	}
	return keys(m)
}

func sortedTokens(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// storedValues reads every stored value, to compare with what is on disk.
// Tokens kept in another secret manager are read only if ask allows it,
// because that can prompt the user.
func (a *App) storedValues(f *store.File, plan *cleanupPlan, ask func(name string) bool) (map[string]string, error) {
	kr, err := a.keyring()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, t := range f.Tokens {
		if t.AWSProfile != "" {
			continue // stands for an AWS profile: there is no stored value
		}
		read := kr.Get
		if (t.From != "" || isTouch(t)) && ask != nil && ask(t.Name) {
			read = kr.Fetch
		}
		v, err := read(t.Name)
		if err != nil && (t.From != "" || notNow(err)) {
			plan.Skipped = append(plan.Skipped, t.Name+": "+kept(t, err))
			continue
		}
		if err != nil {
			plan.Skipped = append(plan.Skipped, t.Name+": its stored value could not be read")
			continue
		}
		out[t.Name] = toFind(t, v)
	}
	return out, nil
}

// planRC decides, for each exported token, whether its line can go. refs
// (FILE:LINE) limits the result to those lines.
func planRC(f *store.File, stored map[string]string, refs []string) ([]rcLine, error) {
	want := map[string]bool{}
	for _, r := range refs {
		i := strings.LastIndexByte(r, ':')
		if i < 0 {
			return nil, usagef("usage: ocluso cleanup [FILE:LINE...] [--dry-run] [--yes] (FILE:LINE as shown by `ocluso cleanup --dry-run`)")
		}
		n, err := strconv.Atoi(r[i+1:])
		if err != nil {
			return nil, usagef("%q is not FILE:LINE", r)
		}
		abs, err := filepath.Abs(r[:i])
		if err != nil {
			return nil, err
		}
		want[fmt.Sprintf("%s:%d", abs, n)] = true
	}
	out := []rcLine{}
	files := rcscan.Files(config.Home())
	for _, x := range rcscan.Scan(config.Home()) {
		key := fmt.Sprintf("%s:%d", x.File, x.Line)
		if len(refs) > 0 && !want[key] {
			continue
		}
		delete(want, key)
		l := rcLine{File: x.File, Line: x.Line, Name: x.Name, Action: "keep", value: x.Value}
		t := f.ByEnv(x.Name)
		if t == nil || x.Value == "" || stored[t.Name] != x.Value {
			for _, c := range f.Tokens {
				if x.Value != "" && stored[c.Name] == x.Value {
					t = c
				}
			}
		}
		retired, at := f.Retired(x.Value)
		if retired != nil && (t == nil || stored[t.Name] != x.Value) {
			t = retired
			l.Old = at.Local().Format("2 Jan 2006")
		}
		switch {
		case x.Kind != "literal":
			l.Reason = "a command sets it when the shell starts; edit the line by hand"
		case t == nil:
			l.Reason = fmt.Sprintf("not stored yet: ocluso add %s --from-rc %s:%d", x.Name, x.File, x.Line)
		case stored[t.Name] == "" && l.Old == "":
			l.StoredAs, l.Reason = t.Name, "the stored value could not be compared"
		case stored[t.Name] != x.Value && l.Old == "":
			l.StoredAs, l.Reason = t.Name, "ocluso has a different value; check which one is current"
		default:
			l.StoredAs, l.InGit = t.Name, rcscan.InGitRepo(x.File)
			l.Unbound = len(t.Commands) == 0 || !contains(t.AllNames(), x.Name)
			base := filepath.Base(x.File)
			if l.Old != "" && (len(refs) == 0 || !contains(t.AllNames(), x.Name)) {
				l.Reason = fmt.Sprintf("an old value of %s, replaced on %s; delete the line if nothing needs it", t.Name, l.Old)
			} else if len(refs) == 0 && (strings.HasPrefix(base, ".env") || strings.HasSuffix(base, ".env")) {
				l.Reason = fmt.Sprintf("other programs may read this .env file; to remove it anyway: ocluso cleanup %s:%d", x.File, x.Line)
			} else if ok, why := rcscan.CanRemove(x, files); ok {
				l.Action = "remove"
			} else {
				l.Reason = why
			}
		}
		out = append(out, l)
	}
	for k := range want {
		return nil, fmt.Errorf("no exported token at %s; the file may have changed (run `ocluso cleanup --dry-run`)", k)
	}
	return out, nil
}

// removeRC takes the planned values out of their files and tells open
// terminals which variables to drop. It returns how many were removed.
func (a *App) removeRC(lines []rcLine) (int, error) {
	byFile := map[string][]rcLine{}
	var files []string
	for _, l := range lines {
		if l.Action != "remove" {
			continue
		}
		if byFile[l.File] == nil {
			files = append(files, l.File)
		}
		byFile[l.File] = append(byFile[l.File], l)
	}
	removed := map[string]bool{}
	n := 0
	var errs []error
	for _, file := range files {
		var rs []rcscan.Removal
		var tokens, at []string
		for _, l := range byFile[file] {
			rs = append(rs, rcscan.Removal{Line: l.Line, Name: l.Name, Value: l.value})
			tokens = append(tokens, l.StoredAs)
			at = append(at, fmt.Sprintf("%s (line %d)", l.Name, l.Line))
		}
		before, _ := readShown(file)
		if err := rcscan.RemoveLines(file, rs); err != nil {
			errs = append(errs, err)
			continue
		}
		if after, err := readShown(file); err == nil && before != "" {
			var known []string
			for _, r := range rs {
				known = append(known, r.Value)
			}
			a.keepChange(file, "Took "+plural(len(rs), "key")+" out", before, after, known)
		}
		n += len(rs)
		for _, l := range byFile[file] {
			removed[l.Name] = true
		}
		a.audit(audit.Entry{Event: "cleanup", Via: "cli", Tokens: tokens, Result: "removed " + strings.Join(at, ", ") + " from " + file})
		a.countRemoved(tokens)
		a.eprintf("Removed %s from %s\n", strings.Join(at, ", "), tilde(file))
	}
	// A variable some other line still sets must stay set.
	for _, x := range rcscan.Scan(config.Home()) {
		delete(removed, x.Name)
	}
	if len(removed) > 0 {
		errs = append(errs, appendScrub(keys(removed)))
	}
	return n, errors.Join(errs...)
}

func appendScrub(names []string) error {
	if err := os.MkdirAll(filepath.Dir(config.ScrubFile()), 0o700); err != nil {
		return err
	}
	fh, err := os.OpenFile(config.ScrubFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = fh.WriteString(strings.Join(names, "\n") + "\n")
	return errors.Join(err, fh.Close())
}

func (a *App) printCleanup(plan cleanupPlan) {
	if len(plan.RC)+len(plan.History)+len(plan.Saved)+plan.Backups+len(plan.Lone) == 0 {
		a.printf("No stored keys in your shell files or history, or in commands Claude Code saved.\n")
	}
	if len(plan.RC) > 0 {
		a.printf("Shell files:\n")
	}
	for _, l := range plan.RC {
		if l.Action == "keep" {
			a.printf("  keep    %s:%d  %s  (%s)\n", tilde(l.File), l.Line, l.Name, l.Reason)
			continue
		}
		why := "same value stored as " + l.StoredAs
		if l.Old != "" {
			why = "old value of " + l.StoredAs + ", replaced on " + l.Old
		}
		a.printf("  remove  %s:%d  %s=••••  (%s)\n", tilde(l.File), l.Line, l.Name, why)
		if l.Unbound {
			a.printf("          programs that expect $%s will stop getting it. First: ocluso edit %s --for COMMAND\n", l.Name, l.StoredAs)
		}
		if l.InGit {
			a.printf("          in a git repository: its history may keep the value\n")
		}
	}
	if len(plan.History) > 0 {
		a.printf("History:\n")
	}
	for _, h := range plan.History {
		a.printf("  delete  %s from %s  (%s)\n", plural(h.Entries, "entry"), tilde(h.File), strings.Join(h.Tokens, ", "))
	}
	a.printSaved(plan.Saved)
	if plan.Backups > 0 {
		a.printf("Backups from setup: blanked in %s\n", plural(plan.Backups, "file"))
	}
	if len(plan.Lone) > 0 {
		a.printf("Backups from setup with a key that is not in ocluso, nor in the file any more:\n")
		for _, p := range plan.Lone {
			a.printf("  ask     %s\n", printable(tilde(p)))
		}
		a.printf("  To keep such a key, first: ocluso add NAME\n")
	}
	a.printRunning(plan.Running)
	for _, x := range plan.Skipped {
		if !strings.HasSuffix(x, tooShort) {
			a.printf("Not checked: %s\n", x)
		}
	}
	if len(plan.short) > 0 {
		a.printf("Not searched for in history, too short or ordinary: %s\n", strings.Join(plan.short, ", "))
	}
}

// printRunning lists the programs that were started with one of the variables.
func (a *App) printRunning(running []procscan.Proc) {
	// Once per program: its helpers usually restart with it.
	vars := map[string]map[string]bool{}
	for _, r := range running {
		for _, v := range r.Vars {
			if vars[v] == nil {
				vars[v] = map[string]bool{}
			}
			vars[v][printable(r.Name)] = true
		}
	}
	names := make([]string, 0, len(vars))
	for v := range vars {
		names = append(names, v)
	}
	sort.Strings(names)
	for _, v := range names {
		a.printf("Started with $%s, so restart: %s\n", v, strings.Join(keys(vars[v]), ", "))
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	if strings.HasSuffix(word, "y") && !strings.HasSuffix(word, "ey") && !strings.HasSuffix(word, "ay") {
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(word, "y"))
	}
	if strings.HasSuffix(word, "s") {
		return fmt.Sprintf("%d %ses", n, word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func tilde(p string) string {
	if r, err := filepath.Rel(config.Home(), p); err == nil && !strings.HasPrefix(r, "..") {
		if r == "." {
			return "~"
		}
		return "~/" + r
	}
	return p
}

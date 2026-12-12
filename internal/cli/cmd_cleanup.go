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

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/procscan"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/store"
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
	Backups int                 `json:"backups"` // ocluso's own copies of config files that hold a value
	Running []procscan.Proc     `json:"running"`
	Skipped []string            `json:"skipped"` // what could not be checked
	Checked []string            `json:"checked"` // history files read; empty when only named lines were asked for
	Applied bool                `json:"applied"`
}

// cmdCleanup removes stored values from places they were left in plain text.
func (a *App) cmdCleanup(in []string) error {
	if err := a.refuseAgent("cleaning up shell files and history"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if p.has("json") && !p.has("dry-run") && !p.has("yes") {
		return usagef("--json needs --dry-run or --yes")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	plan := cleanupPlan{RC: []rcLine{}, History: []rcscan.HistoryHit{}, Running: []procscan.Proc{}, Skipped: []string{}, Checked: []string{}}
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
		for _, u := range unread {
			plan.Skipped = append(plan.Skipped, u+" could not be read")
		}
		for _, n := range sortedTokens(stored) {
			if !rcscan.Searchable(stored[n]) {
				plan.Skipped = append(plan.Skipped, n+" in history: its value is too short or too ordinary to search for safely")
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
	plan.Backups, _ = rcscan.ScrubBackups(config.BackupDir(), config.Home(), blank, true)
	vars := map[string]bool{}
	for _, l := range plan.RC {
		vars[l.Name] = true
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
	doRC, doHistory, doBackups := remove > 0, len(plan.History) > 0, plan.Backups > 0
	if !p.has("yes") && (doRC || doHistory || doBackups) {
		if !a.stdinTTY() {
			return errors.New("nothing changed: review with `ocluso cleanup --dry-run`, then re-run with --yes")
		}
		doRC = doRC && a.confirm(fmt.Sprintf("\nRemove %s from your shell files?", plural(remove, "value")))
		doHistory = doHistory && a.confirm("\nDelete those history entries? This cannot be undone.")
		doBackups = doBackups && !doRC && a.confirm("\nBlank the values in ocluso's setup backups?")
	}
	// One file failing must not stop the rest.
	var errs []error
	rcDone, histDone, n := 0, 0, 0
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
			if !p.has("json") {
				a.printf("Deleted %s from %s.\n", plural(k, "entry"), tilde(h.File))
			}
		}
	}
	if histDone > 0 {
		errs = append(errs, appendScrub([]string{config.ScrubHistory}))
	}
	if rcDone > 0 || doBackups {
		n, err = rcscan.ScrubBackups(config.BackupDir(), config.Home(), blank, false)
		errs = append(errs, err)
	}
	plan.Applied = rcDone+histDone+n > 0
	if p.has("json") {
		return errors.Join(append(errs, json.NewEncoder(a.Stdout).Encode(plan))...)
	}
	if n > 0 {
		a.printf("Blanked the same values in %s ocluso kept from setup.\n", plural(n, "backup"))
	}
	if rcDone > 0 {
		if b, _ := os.ReadFile(config.ShellInit()); strings.Contains(string(b), "_ocluso_scrub") {
			a.printf("zsh and bash terminals opened since your last `ocluso setup` drop the variables at their next prompt. Close the others.\n")
		} else {
			a.printf("Terminals that are open now keep the variables until you close them.\n")
		}
	}
	if histDone > 0 {
		if b, _ := os.ReadFile(config.ShellInit()); strings.Contains(string(b), "_ocluso_history") {
			a.printf("Ctrl-R still finds them in open terminals. zsh and bash terminals opened since your last `ocluso setup` load their history again at their next prompt. Close the others.\n")
		} else {
			a.printf("Ctrl-R still finds them in terminals that are open now. Close those.\n")
		}
		a.printf("A terminal can write keys typed in it back to the file, so then run this again to check.\n")
	}
	if rcDone+histDone > 0 {
		a.printf("These values were in plain text. Replace each one at its provider, then: ocluso rotate NAME\n")
	}
	return errors.Join(errs...)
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
		out[t.Name] = v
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
			return nil, usagef("usage: ocluso cleanup [FILE:LINE...] [--dry-run] [--yes] (FILE:LINE as shown by `ocluso scan-rc`)")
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
		return nil, fmt.Errorf("no exported token at %s; the file may have changed (run `ocluso scan-rc`)", k)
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
	if len(plan.RC) == 0 {
		a.printf("Shell files: no exported tokens.\n")
	} else {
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
			a.printf("          programs that expect $%s will stop getting it; bind them first:\n          ocluso edit %s --for COMMAND   or run them with: ocluso run -t %s -- COMMAND\n", l.Name, l.StoredAs, l.StoredAs)
		}
		if l.InGit {
			a.printf("          this file is in a git repository; the value may remain in its history\n")
		}
	}
	switch {
	case len(plan.History) > 0:
		a.printf("\nShell history:\n")
	case len(plan.Checked) > 0:
		a.printf("\nShell history: no stored values in %s.\n", summarise(plan.Checked))
	default:
		a.printf("\nShell history: not checked.\n")
	}
	for _, h := range plan.History {
		a.printf("  delete  %s from %s  (%s)\n", plural(h.Entries, "entry"), tilde(h.File), strings.Join(h.Tokens, ", "))
	}
	if plan.Backups > 0 {
		a.printf("\nSetup backups: %s kept by ocluso will have the values blanked.\n", plural(plan.Backups, "file"))
	}
	shells := a.printRunning(plan.Running)
	if shells > 0 && len(plan.RC) > 0 {
		a.printf("\nOpen terminals that may still have them: %d. Closing them is the sure way to clear it.\n", shells)
	}
	if len(plan.Skipped) > 0 {
		a.printf("\nNot checked:\n  %s\n", strings.Join(plan.Skipped, "\n  "))
	}
	a.printf("\nNot covered: terminal scrollback (clear it with Cmd-K) and programs the system hides from inspection.\n")
}

// printRunning lists the programs that were started with one of the variables,
// and returns how many shells are open.
func (a *App) printRunning(running []procscan.Proc) (shells int) {
	// One line per program: its helpers usually restart with it.
	count, vars := map[string]int{}, map[string]map[string]bool{}
	for _, r := range running {
		if r.Shell {
			shells++
		}
		if len(r.Vars) == 0 {
			continue
		}
		name := printable(r.Name)
		count[name]++
		if vars[name] == nil {
			vars[name] = map[string]bool{}
		}
		for _, v := range r.Vars {
			vars[name][v] = true
		}
	}
	if len(count) > 0 {
		a.printf("\nRunning programs that inherited one of these variables (restart the app or terminal they came from):\n")
		names := make([]string, 0, len(count))
		for n := range count {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			a.printf("  %-18s %-12s %s\n", n, plural(count[n], "process"), strings.Join(keys(vars[n]), ", "))
		}
	}
	return shells
}

func summarise(files []string) string {
	var out []string
	sessions := 0
	for _, f := range files {
		if strings.Contains(f, "_sessions/") {
			sessions++
		} else {
			out = append(out, tilde(f))
		}
	}
	if sessions > 0 {
		out = append(out, plural(sessions, "Terminal session file"))
	}
	return strings.Join(out, ", ")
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

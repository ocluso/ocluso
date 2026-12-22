package cli

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// savedCmd is a command with a key in it that Claude Code saved, because
// somebody chose "Yes, and don't ask again". It never carries the command or a
// value outside this process.
type savedCmd struct {
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Program  string   `json:"program,omitempty"`
	Host     string   `json:"host,omitempty"`      // the server it talks to, if an address says so
	Keys     []string `json:"keys"`                // what was found: a stored key's name, or what it looks like
	StoredAs []string `json:"stored_as,omitempty"` // those that ocluso has, or had before they were replaced
	Action   string   `json:"action"`              // remove | ask, when a key in it is not in ocluso
	InGit    bool     `json:"in_git,omitempty"`
	text     string
	values   []string
	possible []string // for each value, why it is only a possible key; "" if it is sure
	labels   []string // for each value, what it is called in Keys
	unknown  []string // the values that are not in ocluso
}

var (
	ruleRe    = regexp.MustCompile(`(?s)^[A-Za-z]+\((.*)\)$`)
	programRe = regexp.MustCompile(`^(?:export\s+)?(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s"']*)\s+(?:&&\s+)?)*([A-Za-z0-9_./-]+)`)
	// The name must have a dot and end like one: part of a broken address could
	// be a password.
	savedHostRe   = regexp.MustCompile(`://(?:[^/\s"']*@)?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?:(?::[0-9]+)?(?:[/?#\s"'\\]|$))`)
	programNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,24}$`)
)

// savedKeys returns the saved commands in one settings file that hold a key.
func savedKeys(src string, find *commitcheck.Finder) ([]savedCmd, error) {
	cmds, err := setup.SavedCommands(src)
	if err != nil {
		return nil, err
	}
	var out []savedCmd
	for _, c := range cmds {
		cmd := c.Text
		if m := ruleRe.FindStringSubmatch(cmd); m != nil { // Bash(git push:*)
			cmd = strings.TrimSuffix(strings.TrimSuffix(m[1], ":*"), " *")
		}
		found := find.Command(cmd)
		if len(found) == 0 {
			continue
		}
		x := savedCmd{Line: c.Line, text: c.Text}
		noKey := func(start, end int) bool {
			for _, k := range found {
				if start < k.End && k.Start < end || strings.Contains(strings.ToLower(cmd[start:end]), strings.ToLower(cmd[k.Start:k.End])) {
					return false
				}
			}
			return true
		}
		if m := programRe.FindStringSubmatchIndex(cmd); m != nil && noKey(m[2], m[3]) {
			if p := filepath.Base(cmd[m[2]:m[3]]); programNameRe.MatchString(p) {
				x.Program = p
			}
		}
		if m := savedHostRe.FindStringSubmatchIndex(cmd); m != nil && noKey(m[2], m[3]) {
			x.Host = shortenText(cmd[m[2]:m[3]], 60)
		}
		for _, k := range found {
			n := shortenText(printable(k.Name()), 40)
			x.values, x.possible, x.labels = append(x.values, cmd[k.Start:k.End]), append(x.possible, k.Possible), append(x.labels, n)
			if !contains(x.Keys, n) {
				x.Keys = append(x.Keys, n)
			}
		}
		out = append(out, x)
	}
	return out, nil
}

// planSaved looks through Claude Code's settings files. person says that
// somebody is there to answer a question macOS may ask about a folder.
func (a *App) planSaved(f *store.File, stored map[string]string, plan *cleanupPlan, person bool) {
	var secrets []redact.Secret
	for _, n := range sortedTokens(stored) {
		if rcscan.Searchable(stored[n]) {
			secrets = append(secrets, redact.Secret{Name: n, Value: stored[n]})
		}
	}
	find := commitcheck.NewFinder(secrets)
	home := config.Home()
	var folders []string
	for _, d := range append(setup.ClaudeFolders(home), physical(".")) {
		if !person && asksFirst(home, d) {
			plan.Skipped = append(plan.Skipped, printable(find.Mask(tilde(d)))+": macOS would ask you first; run this in a terminal")
			continue
		}
		folders = append(folders, d)
	}
	for _, file := range setup.SavedCommandFiles(home, folders) {
		src, err := readShown(file)
		var cmds []savedCmd
		if err == nil {
			cmds, err = savedKeys(src, find)
		}
		if err != nil {
			plan.Skipped = append(plan.Skipped, printable(find.Mask(tilde(file)))+" could not be read")
			continue
		}
		tracked := len(cmds) > 0 && gitTracked(file)
		for _, c := range cmds {
			c.File, c.InGit, c.Action = file, tracked, "remove"
			for _, v := range c.values {
				name := ""
				for _, n := range sortedTokens(stored) {
					if stored[n] == v {
						name = n
					}
				}
				if t, _ := f.Retired(v); t != nil && name == "" {
					name = t.Name
				}
				for _, s := range find.Spans([]byte(v)) { // also written in another form
					if name == "" && s.Token != "" {
						name = s.Token
					}
				}
				if name == "" {
					c.Action, c.unknown = "ask", append(c.unknown, v)
				} else if !contains(c.StoredAs, name) {
					c.StoredAs = append(c.StoredAs, name)
				}
			}
			plan.Saved = append(plan.Saved, c)
		}
	}
}

// removeSaved takes the planned commands out of Claude Code's settings. No
// copy is kept, because it would hold the key.
func (a *App) removeSaved(cmds []savedCmd, action string) (int, error) {
	byFile, tokens := map[string]map[string]bool{}, map[string]map[string]bool{}
	for _, c := range cmds {
		if c.Action != action {
			continue
		}
		if byFile[c.File] == nil {
			byFile[c.File], tokens[c.File] = map[string]bool{}, map[string]bool{}
		}
		byFile[c.File][c.text] = true
		for _, t := range c.StoredAs {
			tokens[c.File][t] = true
		}
	}
	total := 0
	var errs []error
	files := map[string]bool{}
	for f := range byFile {
		files[f] = true
	}
	for _, file := range keys(files) {
		src, err := readShown(file)
		if err == nil {
			var out string
			var n int
			if out, n, err = setup.DropSavedCommands(src, func(s string) bool { return byFile[file][s] }); err == nil && n > 0 {
				if err = rcscan.ReplaceFile(file, src, out); err == nil {
					total += n
					a.audit(audit.Entry{Event: "cleanup", Via: "cli", Tokens: keys(tokens[file]), Result: fmt.Sprintf("removed %s from %s", plural(n, "saved command"), file)})
					a.countRemoved(keys(tokens[file]))
				}
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return total, errors.Join(errs...)
}

func (a *App) printSaved(cmds []savedCmd) {
	if len(cmds) == 0 {
		return
	}
	a.printf("Commands Claude Code saved when you chose \"don't ask again\":\n")
	tracked, other, asks := map[string]bool{}, map[string]bool{}, 0
	for _, c := range cmds {
		if c.Action == "ask" {
			asks++
			for _, v := range c.unknown {
				other[v] = true
			}
		}
		what := c.Program
		if what == "" {
			what = "a command"
		}
		if c.Host != "" {
			what += " to " + c.Host
		}
		do, why := "remove", "stored as "+strings.Join(c.StoredAs, ", ")
		if c.Action == "ask" {
			do, why = "ask", "holds a key that is not in ocluso: "+strings.Join(c.Keys, ", ")
		}
		a.printf("  %-7s %s:%d  %s  (%s)\n", do, printable(tilde(c.File)), c.Line, what, why)
		if c.InGit {
			tracked[c.File] = true
		}
	}
	if asks > 0 {
		a.printf("  Not in ocluso: %s, in %s. To keep one, first: ocluso add NAME\n", plural(len(other), "key"), plural(asks, "command"))
	}
	for _, f := range keys(tracked) {
		a.printf("  Git has %s, so its history may keep the key: replace the key too.\n", printable(tilde(f)))
	}
}

// splitSaved parts the keys in cmds into sure and possible ones: each command
// comes back with only those keys, in one list or both.
func splitSaved(cmds []savedCmd) (sure, possible []savedCmd) {
	for _, c := range cmds {
		s, p := c, c
		s.Keys, s.values, s.possible, s.labels = nil, nil, nil, nil
		p.Keys, p.values, p.possible, p.labels = nil, nil, nil, nil
		for i, v := range c.values {
			x := &s
			if c.possible[i] != "" {
				x = &p
			}
			x.values, x.possible, x.labels = append(x.values, v), append(x.possible, c.possible[i]), append(x.labels, c.labels[i])
			if !contains(x.Keys, c.labels[i]) {
				x.Keys = append(x.Keys, c.labels[i])
			}
		}
		if len(s.values) > 0 {
			sure = append(sure, s)
		}
		if len(p.values) > 0 {
			possible = append(possible, p)
		}
	}
	return sure, possible
}

// savedNames says what was found on which lines: "GitHub token (lines 5-7, 9)".
func savedNames(cmds []savedCmd) []string {
	lines := map[string][]int{}
	var names []string
	for _, c := range cmds { // in the order of the file
		for _, k := range c.Keys {
			if lines[k] == nil {
				names = append(names, k)
			}
			lines[k] = append(lines[k], c.Line)
		}
	}
	for i, k := range names {
		l := lines[k]
		var parts []string
		for j := 0; j < len(l); {
			e := j
			for e+1 < len(l) && l[e+1] <= l[e]+1 {
				e++
			}
			if l[j] == l[e] {
				parts = append(parts, fmt.Sprint(l[j]))
			} else {
				parts = append(parts, fmt.Sprintf("%d-%d", l[j], l[e]))
			}
			j = e + 1
		}
		if len(parts) > 4 {
			parts = append(parts[:4], "…")
		}
		word := "lines "
		if l[0] == l[len(l)-1] {
			word = "line "
		}
		names[i] = k + " (" + word + strings.Join(parts, ", ") + ")"
	}
	return names
}

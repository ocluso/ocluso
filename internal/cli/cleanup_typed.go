package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/commitcheck"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/fileview"
	"github.com/ocluso/ocluso/internal/rcscan"
)

// typedCmd is a command in the shell history that holds a key, which is dots here.
type typedCmd struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

type typedPlan struct {
	Typed   []typedCmd `json:"typed"`
	Deleted int        `json:"deleted"`
}

// zsh writes ": 1700000000:0;" before a command, and bash a line "#1700000000".
var historyStamp = regexp.MustCompile(`^(?:: \d+:\d+;|#\d{9,}\n)`)

// cleanupTyped deletes the commands in the shell history that hold a key, also
// one ocluso doesn't store. What counts as a key is what report counts there.
func (a *App) cleanupTyped(p *args) error {
	files := rcscan.HistoryFiles(config.Home())
	if len(p.pos) > 0 {
		var named []string
		for _, x := range p.pos {
			real, err := filepath.Abs(x)
			if err != nil {
				return err
			}
			if real = realPath(real); !contains(files, real) {
				return fmt.Errorf("%s is not one of your shell history files", printable(tilde(x)))
			}
			named = append(named, real)
		}
		files = named
	}
	find := commitcheck.NewFinder(nil)
	has := func(line string) bool { return len(find.Keys([]byte(line))) > 0 }
	plan := typedPlan{Typed: []typedCmd{}}
	var errs []error
	for _, file := range files {
		es, err := rcscan.FindEntries(file, has)
		errs = append(errs, err)
		for _, e := range es {
			text := historyStamp.ReplaceAllString(e.Text, "")
			plan.Typed = append(plan.Typed, typedCmd{file, e.Line, printable(oneLine(fileview.Blank(fileview.Shell, text, find.Keys([]byte(text)))))})
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if !p.has("json") {
		for _, t := range plan.Typed {
			a.printf("%s:%d\n  %s\n", printable(tilde(t.File)), t.Line, t.Text)
		}
		if len(plan.Typed) == 0 {
			a.printf("No command in your shell history holds a key.\n")
		}
	}
	switch {
	case p.has("dry-run"):
		if !p.has("json") && len(plan.Typed) > 0 {
			a.printf("\nDry run: nothing was changed.\n")
		}
	case len(plan.Typed) == 0:
	case !p.has("yes") && !a.stdinTTY():
		return errors.New("nothing changed: review with `ocluso cleanup --typed --dry-run`, then re-run with --yes")
	case !p.has("yes") && !a.confirm(fmt.Sprintf("\nReplace each key at its provider first. Delete %s? This can't be undone.", plural(len(plan.Typed), "command"))):
		return errors.New("aborted; nothing changed")
	default:
		for _, file := range files {
			n, err := rcscan.DeleteEntries(file, has)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if plan.Deleted += n; n > 0 {
				a.audit(audit.Entry{Event: "cleanup", Via: "cli", Result: fmt.Sprintf("deleted %s from %s", plural(n, "history entry"), file)})
			}
		}
		if plan.Deleted > 0 {
			errs = append(errs, appendScrub([]string{config.ScrubHistory})) // open terminals load the cleaned files
		}
		if !p.has("json") && plan.Deleted > 0 {
			a.printf("Deleted %s from your history.\n", plural(plan.Deleted, "command"))
			if !shellHas(hookHistory) {
				a.printf("Close your open terminals, which still have them.\n")
			}
		}
	}
	if p.has("json") {
		errs = append(errs, json.NewEncoder(a.Stdout).Encode(plan))
	}
	return errors.Join(errs...)
}

// oneLine joins a command typed over several lines, to be shown as one.
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\\\n", " ")), " ")
}

// typedFix is the command that shows and deletes the commands with a key in file.
func typedFix(file string) string {
	return strings.TrimSpace("ocluso cleanup --typed " + shellPath(file))
}

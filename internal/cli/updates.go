package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/store"
	"github.com/ocluso/ocluso/internal/update"
)

// Only the latest release gets security fixes, and nothing else tells people
// that there is one. So once a day, after a command a person typed, a process
// of its own asks GitHub which release is the newest (package update). A later
// command says so, once a day, with what to type. Ocluso never updates itself.
//
// Shims, scripts, CI, MCP and AI agents neither ask nor hear of it.

// builtBy is "source" in a build made by install.sh.
var builtBy string

// releasePage is where the newest release is asked for, "" for nowhere.
// Tests replace it.
var releasePage = testReleases()

// downloads is where people get a release without Homebrew.
const downloads = "https://github.com/ocluso/ocluso/releases/latest"

func updateFile() string { return update.File(config.Dir()) }

// updatesOff says why there is no check: "you" (ocluso updates off), "env"
// (the variable for managed computers), or "" when there is one.
func updatesOff(f *store.File) string {
	switch {
	case os.Getenv(update.OffEnv) != "":
		return "env"
	case f.Settings.UpdatesOff:
		return "you"
	}
	return ""
}

// ownJob reports whether an interactive shell started this process: that gives
// each command a process group of its own. A script, make or npm run doesn't,
// also where a person started it in a terminal.
var ownJob = func() bool { return syscall.Getpgrp() == os.Getpid() }

// personAt is where the notice may appear. Tests replace it, having no terminal.
var personAt = func(a *App) bool {
	e, ok := a.Stderr.(*os.File)
	return a.atTerminal() && ok && isTerminal(e) && ownJob()
}

// typedCommand reports a command of ocluso's own, not one for other programs
// or one that runs another command.
func typedCommand(cmd string) bool {
	c := findCommand(cmd)
	return cmd == "_home" || c != nil && c.group != "" && !c.nested && c.name != "mcp" && c.name != "completion"
}

// noteNewer runs after a command: it tells a person about a newer release, and
// has GitHub asked if that is due. It waits for nothing and says no error.
func (a *App) noteNewer(cmd string, rest []string) {
	if releasePage == "" || !typedCommand(cmd) || cmd == "teardown" || cmd == "uninstall" || a.Agent || os.Getenv("CI") != "" || !update.Known(Version) ||
		slices.ContainsFunc(rest, func(s string) bool { return s == "--json" || s == "--quiet" || s == "-q" }) || !personAt(a) {
		return
	}
	if _, err := os.Stat(config.Dir()); err != nil { // not in use here
		return
	}
	f, err := a.load()
	if err != nil || updatesOff(f) != "" {
		return
	}
	if cmd != "updates" { // which says it itself
		if v, ok := update.Tell(updateFile(), Version, a.Now()); ok {
			_, how := howToUpdate()
			a.eprintf("\nocluso %s is out, you have %s. Only the latest release gets security fixes.\n%s\nNo more of this: ocluso updates off\n", v, shownVersion(), how)
		}
	}
	if update.Read(updateFile()).Due(a.Now()) {
		startCheck()
	}
}

// startCheck asks GitHub in a process that outlives this one. Tests replace it.
var startCheck = func() {
	if !testing.Testing() {
		startInBackground("_update")
	}
}

func shownVersion() string { return strings.TrimPrefix(Version, "v") }

// caskrooms is where Homebrew notes that it installed the app.
var caskrooms = []string{"/opt/homebrew/Caskroom/ocluso-app", "/usr/local/Caskroom/ocluso-app"}

// installedBy tells from the running program how it was installed: "source",
// "formula", "cask", or "app" and "archive" for the files of a release.
func installedBy(exe string) string {
	switch {
	case builtBy == "source":
		return "source"
	case strings.Contains(exe, "/Cellar/ocluso/"):
		return "formula"
	case strings.Contains(exe, ".app/Contents/"):
		if slices.ContainsFunc(caskrooms, func(d string) bool { _, err := os.Stat(d); return err == nil }) {
			return "cask"
		}
		return "app"
	}
	return "archive"
}

// updateCommands is what to type, where there is something to type.
var updateCommands = map[string]string{
	"formula": "brew update && brew upgrade ocluso",
	"cask":    "brew upgrade --cask ocluso-app",
	"source":  "git pull && ./install.sh",
}

// howToUpdate says how this ocluso was installed, and a line on how to update it.
func howToUpdate() (by, line string) {
	exe, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	by = installedBy(exe)
	return by, updateLine(by)
}

func updateLine(by string) string {
	switch by {
	case "app":
		return "Update: download Ocluso.zip from " + downloads
	case "archive":
		return "Update: download it from " + downloads
	case "source":
		return "Update, in the folder you cloned: " + updateCommands[by]
	}
	return "Update: " + updateCommands[by]
}

// updateInfo is what `ocluso _update` tells the Mac app.
type updateInfo struct {
	On      bool   `json:"on"`
	ByEnv   bool   `json:"by_env,omitempty"` // off, and not by the setting
	Current string `json:"current"`
	Latest  string `json:"latest,omitempty"`  // only if it is newer
	By      string `json:"by"`                // how this ocluso was installed (installedBy)
	Command string `json:"command,omitempty"` // "" where there is a page instead
}

// cmdUpdateCheck is the process that asks, at most once a day. The Mac app
// runs it too, with the CLI inside the app, and reads what is known.
func (a *App) cmdUpdateCheck() error {
	if a.Agent {
		return nil
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	off := updatesOff(f)
	by, _ := howToUpdate()
	info := updateInfo{On: off == "", ByEnv: off == "env", Current: shownVersion(), By: by, Command: updateCommands[by]}
	if off == "" && releasePage != "" && update.Known(Version) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		// No answer is nothing to report: the next one is asked for tomorrow.
		_ = update.Check(ctx, updateFile(), a.Now(), func(ctx context.Context) (update.Version, error) {
			return update.Latest(ctx, a.HTTP, releasePage)
		})
		if v, ok := update.Read(updateFile()).Known(); ok && update.Newer(v, Version) {
			info.Latest = v.String()
		}
	}
	return json.NewEncoder(a.Stdout).Encode(info)
}

// cmdUpdates is `ocluso updates [on|off]`.
func (a *App) cmdUpdates(in []string) error {
	p, err := parse(in, nil, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 1 {
		return usagef("usage: ocluso updates [on|off]")
	}
	if err := a.refuseAgent("ocluso updates"); err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	if len(p.pos) == 1 {
		on, err := parseOnOff(p.pos[0])
		if err != nil {
			return err
		}
		if on == f.Settings.UpdatesOff {
			if err := a.update(func(f *store.File) error { f.Settings.UpdatesOff = !on; return nil }); err != nil {
				return err
			}
			a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "updates " + onOff(!on) + " -> " + onOff(on)})
		}
		f.Settings.UpdatesOff = !on
	}
	switch updatesOff(f) {
	case "env":
		a.printf("Off: %s is set. Ocluso doesn't look for new versions.\n", update.OffEnv)
		return nil
	case "you":
		a.printf("Off: ocluso doesn't look for new versions. Releases: %s\n", downloads)
		return nil
	}
	a.printf("On: once a day, after a command you type, ocluso asks GitHub for the number of the latest release. It sends nothing about you, your keys or this computer, and installs nothing.\n")
	s := update.Read(updateFile())
	v, ok := s.Known()
	switch {
	case !update.Known(Version):
		a.printf("You have %s, a build without a version to compare.\n", shownVersion())
	case ok && update.Newer(v, Version):
		_, how := howToUpdate()
		a.printf("ocluso %s is out, you have %s.\n%s\n", v, shownVersion(), how)
	case ok:
		a.printf("You have %s. No newer one was known on %s.\n", shownVersion(), s.Asked.Local().Format("2 Jan at 15:04"))
	default:
		a.printf("You have %s. GitHub hasn't answered yet.\n", shownVersion())
	}
	a.printf("Turn it off: ocluso updates off\n")
	return nil
}

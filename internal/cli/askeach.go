package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// Ask each time: in a folder the user chose, or in scratch folders, an AI
// agent gets no key without Touch ID, at every use. The person in a terminal
// is not asked. It is stricter than a timed folder (`lock DIR --every`), a
// Touch ID key's own window and a level that asks: for agents here it wins
// over all three, and no window is offered or kept.
//
// The setting is kept with the timed folders (timed.json), which agents
// can't change: `lock` refuses them, the guard keeps them out of ocluso's
// settings folder, and turning it off takes Touch ID.

// scratchMark is how a scratch folder is named in the log, prompts and lists.
const scratchMark = "scratch folders"

// scratchFolders are where agents make and leave folders: the system's
// temporary folders, and agents' own scratch space.
func scratchFolders() []string {
	dirs := []string{"/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders"}
	if h := config.Home(); h != "" {
		dirs = append(dirs, filepath.Join(h, ".gemini", "tmp")) // Gemini CLI's per-project scratch
	}
	return dirs
}

// agentScratch reports whether dir is in a scratch folder. Your home is
// yours wherever it is, apart from agents' scratch space in it. A relative
// dir is never scratch: it would depend on where ocluso happens to run.
func agentScratch(dir string) bool {
	if !filepath.IsAbs(dir) {
		return false
	}
	home := ""
	if h := config.Home(); h != "" {
		home = physical(h)
	}
	sep := string(filepath.Separator)
	under := func(d, f string) bool { return d == f || strings.HasPrefix(d, f+sep) }
	for _, d := range uniq([]string{filepath.Clean(dir), physical(dir)}) {
		for _, s := range scratchFolders() {
			for _, f := range uniq([]string{s, physical(s)}) {
				if under(d, f) && (home == "" || !under(d, home) || under(f, home)) {
					return true
				}
			}
		}
	}
	return false
}

func uniq(in []string) []string {
	var out []string
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// eachPlace says where AI agents must ask at every use when they work in
// dir: the deepest chosen folder that holds it, or scratchMark. "" if none.
func eachPlace(ts timedSettings, dir string) string {
	best := ""
	for _, d := range uniq([]string{physical(dir), repoRoot(dir)}) {
		for _, f := range ts.AgentsEach {
			if (d == f || strings.HasPrefix(d, f+string(filepath.Separator))) && len(f) > len(best) {
				best = f
			}
		}
	}
	if best != "" {
		return tilde(best)
	}
	if ts.AgentsScratch && agentScratch(dir) {
		return scratchMark
	}
	return ""
}

// asksEachTime is eachPlace for this command: only AI agents ask, and not
// for a check, which sends a key only to its provider.
func (a *App) asksEachTime(ts timedSettings, dir string) string {
	if !a.Agent || a.checking {
		return ""
	}
	return eachPlace(ts, dir)
}

// openEach asks for Touch ID for the keys of g, for this command only.
// Refusals and approvals are logged with the reason.
func (a *App) openEach(g *timedGroup) error {
	var touches, names []string
	for _, t := range g.toks {
		names = append(names, t.Name)
		if isTouch(t) {
			touches = append(touches, t.Name)
		}
	}
	rule := "AI agents ask for Touch ID at every use in " + g.place
	deny := func(err error) error {
		var no keyring.ErrNotRead
		if !errors.As(err, &no) {
			err = keyring.ErrNotRead{Store: "Touch ID", Why: "AI agents ask for Touch ID at every use in " + g.place + ": " + err.Error()}
		}
		a.audit(audit.Entry{Event: "denied", Via: firstNonEmpty(a.use.via, "cli"), Tokens: names, Command: a.asked(), Cwd: a.askDir, Result: rule + ": " + err.Error()})
		a.timed.refuse(a.stateKey(g.scope), err)
		return err
	}
	if err := a.timed.refused(a.stateKey(g.scope)); err != nil {
		return err
	}
	switch {
	case a.noWindows:
		return deny(keyring.ErrNotRead{Store: "Touch ID", Why: rule + ", which works only for the command itself, not through the broker"})
	case a.kr != nil && a.kr.Background:
		return deny(keyring.ErrNotRead{Store: "Touch ID", Why: rule + ", and nobody is asked in the background"})
	}
	b, err := a.touch()
	if err != nil {
		return deny(err)
	}
	q := a.windowAsk(names) // no Offers: this once
	q.Title = q.Who + " wants to use the keys in\n" + g.place
	cmd, _, _ := a.promptParts(100)
	reason := fmt.Sprintf("give %s to the AI agent %s, to run “%s” in %s. AI agents ask at every use there.\n\nTo stop asking: %s",
		strings.Join(names, ", "), printable(a.AgentName), cmd, g.place, eachOffCmd(g.place))
	if _, _, _, err := b.OpenAll(touches, groupLabel(g), reason, q); err != nil {
		return deny(err)
	}
	dir := a.stateKey(a.workDir())
	for _, n := range names {
		a.timed.allow(dir, n)
	}
	a.audit(audit.Entry{Event: "unlock", Via: "touch-id", Tokens: names, Command: a.asked(), Cwd: a.askDir, Result: rule + "; approved for this command only"})
	return nil
}

// eachOffCmd is the command that turns the setting off for place.
func eachOffCmd(place string) string {
	if place == scratchMark {
		return "ocluso lock --scratch --agents --off"
	}
	return "ocluso lock " + place + " --agents --off"
}

// --- ocluso lock DIR --agents, ocluso lock --scratch --agents -----------------

func (a *App) lockAgents(p *args) error {
	scratch := p.has("scratch")
	switch {
	case !p.has("agents"):
		return usagef("--scratch is for AI agents: ocluso lock --scratch --agents")
	case p.has("session"):
		return usagef("--session closes windows; it goes alone: ocluso lock --session ID")
	case p.has("list") || p.has("json"):
		return usagef("--list goes alone: ocluso lock --list")
	case p.has("every"):
		return usagef("with --agents, AI agents ask at every use. To ask everyone once per window: ocluso lock FOLDER --every 1h")
	case scratch && len(p.pos) > 0:
		return usagef("choose a folder or --scratch: ocluso lock --scratch --agents")
	case !scratch && len(p.pos) != 1:
		return usagef("usage: ocluso lock FOLDER --agents [--off], or ocluso lock --scratch --agents [--off]")
	}
	if err := a.refuseOrLoosen(p.has("off"), "choosing where AI agents ask for Touch ID"); err != nil {
		return err
	}
	dir, place := "", scratchMark
	if !scratch {
		dir = p.pos[0]
		if strings.HasPrefix(dir, "~/") {
			dir = filepath.Join(config.Home(), dir[2:])
		}
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a folder", dir)
		}
		dir = repoRoot(dir)
		place = tilde(dir)
	}
	ts, err := readTimed()
	if err != nil { // a damaged file is never overwritten here: it may say more
		return err
	}
	on := scratch && ts.AgentsScratch || !scratch && slices.Contains(ts.AgentsEach, dir)
	if p.has("off") {
		if !on {
			a.printf("AI agents don't ask at every use in %s.\n", place)
			return nil
		}
		if err := a.confirmEachOff(place); err != nil {
			return err
		}
		if scratch {
			ts.AgentsScratch = false
		} else {
			ts.AgentsEach = slices.DeleteFunc(ts.AgentsEach, func(f string) bool { return f == dir })
		}
		if err := writeTimed(ts); err != nil {
			return err
		}
		a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Cwd: dir, Result: "AI agents no longer ask at every use in " + place})
		a.printf("AI agents no longer ask for Touch ID at every use in %s. Other settings there still apply (ocluso lock --list).\n", place)
		return nil
	}
	if on {
		a.printf("AI agents ask for Touch ID at every use in %s already.\n", place)
		return nil
	}
	if err := touchid.Ready(); err != nil {
		return err
	}
	if scratch {
		ts.AgentsScratch = true
	} else {
		ts.AgentsEach = append(ts.AgentsEach, dir)
		slices.Sort(ts.AgentsEach)
	}
	if err := writeTimed(ts); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Cwd: dir, Result: "AI agents ask at every use in " + place})
	if scratch {
		a.printf("AI agents now ask for Touch ID at every use of a key in scratch folders (%s).\n", strings.Join(tildes(scratchFolders()), ", "))
	} else {
		a.printf("AI agents now ask for Touch ID at every use of a key in %s and its subfolders.\n", place)
	}
	a.printf("You in a terminal are not asked. No approval lasts, and agents can't turn it off. Undo: %s\n", eachOffCmd(place))
	return nil
}

// confirmEachOff has the person approve fewer questions with Touch ID, as
// lowering a level does: a program that isn't recognised as an agent can't
// turn it off unseen either.
func (a *App) confirmEachOff(place string) error {
	if a.alreadyAsked() {
		return nil
	}
	b, err := a.touch()
	if err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	q := &touchid.Ask{Who: a.askerName(), Title: "Stop asking AI agents at every use in\n" + place + "?"}
	if _, _, _, err := b.OpenAll(nil, place, "stop asking AI agents for Touch ID at every use in "+place, q); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	return nil
}

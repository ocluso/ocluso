package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/decoy"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Decoys: fake keys that look real, in the places malware and over-curious
// agents look first (DECOYS.md). Nothing legitimate uses them, so ocluso
// treats any use it can see as a signal:
//
//	1 an agent's file tool opens a decoy file (logged; an alert if it then searches for keys)
//	2 a decoy value in a command line or environment (guard, shims, run)
//	3 a decoy value in a request to an AI provider (stand-ins, guard-ai)
//	4 a decoy value in a commit (commit-check)
//	5 a decoy value in a command's output (masked runs)
//	7 a command that asks the keychain for a decoy by name (guard); 6 is kept for
//	  a provider's own canary
//
// An agent that sets one off has its conversation paused; one click resumes
// it. Ocluso never revokes real keys by itself: a false alarm must not break
// the user's day.

var decoySpecs = []spec{{"in", "", kMulti}, {"all", "", kBool}, {"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}}

// decoyAbout is what plain `ocluso` and `decoy plant` explain before asking.
const decoyAbout = `Decoys are fake keys that look real, put where malware and nosy AI agents look
first: a .env.backup in a project (only where git ignores it) and one line at the
end of your shell history. Nothing ever uses them, so if one is used, ocluso tells
you, and pauses an agent that did it. They work nowhere: each provider rejects them.
Take them out again any time: ocluso decoy remove --all
`

func (a *App) cmdDecoy(in []string) error {
	p, err := parse(in, decoySpecs, false)
	if err != nil {
		return err
	}
	verb := "list"
	if len(p.pos) > 0 {
		verb, p.pos = p.pos[0], p.pos[1:]
	}
	// Which values are decoys is the last thing an agent should learn.
	if err := a.refuseOrLoosen(verb == "remove" || verb == "rm", "ocluso decoy"); err != nil {
		return err
	}
	switch verb {
	case "plant":
		return a.decoyPlant(p)
	case "list", "ls":
		if len(p.pos) > 0 {
			return usagef("usage: ocluso decoy list [--json]")
		}
		return a.decoyList(p.has("json"))
	case "remove", "rm":
		return a.decoyRemove(p)
	case "test":
		return a.decoyTest()
	}
	return usagef("ocluso decoy has plant, list, remove and test")
}

// decoyProjects are the folders a "projects" decoy may go to: the ones named,
// else this folder and every project ocluso was asked to trust.
func (a *App) decoyProjects(named []string) []string {
	if len(named) > 0 {
		out := make([]string, 0, len(named))
		for _, d := range named {
			if strings.HasPrefix(d, "~/") {
				d = filepath.Join(config.Home(), d[2:])
			}
			out = append(out, physical(d))
		}
		return out
	}
	var out []string
	if dir, ok := startDir(); ok {
		out = append(out, physical(dir))
	}
	if tr, err := project.LoadTrust(config.TrustedProjects()); err == nil {
		for _, k := range slices.Sorted(maps.Keys(tr.Projects)) {
			if d := filepath.Dir(k); isDir(d) && !contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func (a *App) decoyPlan(places []string, named []string) ([]decoy.Step, error) {
	r, err := decoy.Load()
	if err != nil {
		return nil, err
	}
	var projects []string
	if contains(places, "projects") {
		projects = a.decoyProjects(named)
	}
	f, err := a.load()
	if err != nil {
		return nil, err
	}
	o := decoy.Options{Home: config.Home(), Projects: projects, Now: a.Now(), Have: r.Placements,
		Taken: func(n string) bool { return f.Get(n) != nil }}
	if contains(places, "keychain") {
		o.Keys = decoyKeys()
	}
	return decoy.Plan(places, o), nil
}

// decoyKeychain is where decoys in the keychain go: the system's own, next to
// the keys ocluso keeps there, wherever new keys go.
type decoyKeychain struct{ b keyring.Backend }

// decoyKeys is a variable so that a unit test never reaches a real keychain.
var decoyKeys = func() decoy.Keys {
	b, err := keyring.Open(config.KeychainService())
	if err != nil || !keyring.Quiet(keyring.PlatformDefault()) { // not a 1Password vault
		return nil
	}
	return decoyKeychain{b}
}

func (k decoyKeychain) Get(n string) (string, error) {
	v, err := keyring.GetWithin(k.b, n, 10*time.Second)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", decoy.ErrNoKey
	}
	return v, err
}
func (k decoyKeychain) Set(n, v string) error { return k.b.Set(n, v) }
func (k decoyKeychain) Delete(n string) error { return k.b.Delete(n) }

// decoyKeysFor opens the keychain only if one of the decoys is there.
func decoyKeysFor(ps []decoy.Placement) decoy.Keys {
	if slices.ContainsFunc(ps, func(p decoy.Placement) bool { return p.Item != "" }) {
		return decoyKeys()
	}
	return nil
}

func (a *App) printDecoySteps(steps []decoy.Step) (todo int) {
	for _, s := range steps {
		if s.Skip != "" {
			where := ""
			if s.File != "" {
				where = printable(tilde(s.File)) + ": "
			}
			a.printf("  skip  %-8s %s%s\n", s.Place, where, s.Skip)
			continue
		}
		todo++
		verb := "add to"
		if s.Line == 1 && strings.HasPrefix(s.Shown, "#") || s.Place == "files" {
			verb = "create"
		}
		if s.Place == "keychain" {
			a.printf("  %-6s %s\n", "add", printable(strings.TrimSpace(s.Shown))+", in your keychain")
			continue
		}
		a.printf("  %-6s %s, line %d:\n", verb, printable(tilde(s.File)), s.Line)
		for _, l := range strings.Split(strings.TrimSuffix(s.Shown, "\n"), "\n") {
			a.printf("           %s\n", printable(l))
		}
	}
	return todo
}

func (a *App) decoyPlant(p *args) error {
	places := p.pos
	if len(places) == 0 {
		places = decoy.FirstPlaces
	}
	for _, pl := range places {
		if !contains(decoy.Places, pl) {
			return usagef("%q is not a place for decoys: %s", printable(pl), decoy.PlaceNames())
		}
	}
	if len(p.multi("in")) > 0 && !contains(places, "projects") {
		return usagef("--in names project folders: ocluso decoy plant projects --in DIR")
	}
	steps, err := a.decoyPlan(places, p.multi("in"))
	if err != nil {
		return err
	}
	if p.has("json") && p.has("dry-run") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"steps": append([]decoy.Step{}, steps...)})
	}
	a.printf("%s\n", decoyAbout)
	todo := a.printDecoySteps(steps)
	if todo == 0 {
		a.printf("\nNothing to plant.\n")
		return nil
	}
	if p.has("dry-run") {
		a.printf("\nNothing was changed (--dry-run).\n")
		return nil
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("planting decoys asks first, so run it in a terminal (or look with --dry-run and plant with --yes)")
		}
		if ans := a.choose(fmt.Sprintf("\nPlant %s? [y/N] ", plural(todo, "decoy"))); ans != "y" && ans != "yes" {
			a.printf("Nothing was planted.\n")
			return nil
		}
	}
	return a.plantSteps(steps)
}

// plantSteps carries out the plan, and records each placement as soon as it
// is made, so that nothing is ever planted without a record.
func (a *App) plantSteps(steps []decoy.Step) error {
	n := 0
	var failed []string
	err := decoy.Update(func(r *decoy.Registry) error {
		now := time.Now()
		if r.Offered == nil {
			r.Offered = &now
		}
		for _, s := range steps {
			if s.Skip != "" {
				continue
			}
			pl, err := decoy.Apply(s, a.Now())
			if err != nil {
				failed = append(failed, printable(tilde(s.File))+": "+err.Error())
				continue
			}
			r.Placements = append(r.Placements, pl)
			n++
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, f := range failed {
		a.eprintf("ocluso: not planted: %s\n", f)
	}
	if n > 0 {
		a.audit(audit.Entry{Event: "setup", Via: "cli", Command: "decoy plant", Result: fmt.Sprintf("%s planted", plural(n, "decoy"))})
		a.printf("\nPlanted %s. Nothing else changed. See them: ocluso decoy list   Try an alert: ocluso decoy test\n", plural(n, "decoy"))
	}
	if len(failed) > 0 && n == 0 {
		return exitError{exitErr, ""}
	}
	return nil
}

type decoyRow struct {
	ID          string     `json:"id"`
	Place       string     `json:"place"`
	File        string     `json:"file"`
	Names       []string   `json:"names"`
	Kinds       []string   `json:"kinds"`
	At          time.Time  `json:"at"`
	State       string     `json:"state"` // there | gone | changed
	Touched     int        `json:"touched"`
	LastTouched *time.Time `json:"last_touched,omitempty"`
}

func decoyRows(r *decoy.Registry) []decoyRow {
	rows := []decoyRow{}
	kc := decoyKeysFor(r.Placements)
	for _, p := range r.Placements {
		row := decoyRow{ID: p.ID, Place: p.Place, File: tilde(p.File), At: p.At, State: decoy.State(p, kc), Touched: p.Touched, LastTouched: p.LastTouched, Names: []string{}, Kinds: []string{}}
		for _, x := range p.Prints {
			row.Names = append(row.Names, x.Name)
			if !contains(row.Kinds, x.Kind) {
				row.Kinds = append(row.Kinds, x.Kind)
			}
		}
		rows = append(rows, row)
	}
	return rows
}

func (a *App) decoyList(asJSON bool) error {
	r, err := decoy.Load()
	if err != nil {
		return err
	}
	rows := decoyRows(r)
	touched := 0
	for _, x := range rows {
		if x.Touched > 0 {
			touched++
		}
	}
	if asJSON {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"planted": len(rows), "touched": touched, "offered": r.Offered, "decoys": rows})
	}
	if len(rows) == 0 {
		a.printf("No decoys planted. They are off until you plant them: ocluso decoy plant\n")
		return nil
	}
	none := "none touched"
	if touched > 0 {
		none = fmt.Sprintf("%d touched", touched)
	}
	a.printf("%s planted · %s\n\n", plural(len(rows), "decoy"), none)
	for _, x := range rows {
		state := ""
		switch x.State {
		case decoy.Gone:
			state = "  (not there any more)"
		case decoy.Changed:
			state = "  (the file changed since)"
			if x.Place == "keychain" {
				state = "  (another value is stored there now)"
			}
		case decoy.Unknown:
			state = "  (the keychain can't be read now)"
		}
		hit := ""
		if x.LastTouched != nil {
			hit = fmt.Sprintf("  touched %s, last %s", plural(x.Touched, "time"), x.LastTouched.Local().Format("2 Jan 15:04"))
		}
		a.printf("  %-8s %s  %s%s%s\n", x.Place, printable(x.File), strings.Join(x.Names, ", "), state, hit)
	}
	a.printf("\nTake them out: ocluso decoy remove --all   Try an alert: ocluso decoy test\n")
	return nil
}

func (a *App) decoyRemove(p *args) error {
	if len(p.pos) == 0 && !p.has("all") {
		return usagef("name what to remove: ocluso decoy remove history (%s) or --all", strings.Join(decoy.Places, ", "))
	}
	if len(p.pos) > 0 && p.has("all") {
		return usagef("--all goes alone: ocluso decoy remove --all")
	}
	for _, pl := range p.pos {
		if !contains(decoy.Places, pl) {
			return usagef("%q is not a place for decoys: %s", printable(pl), decoy.PlaceNames())
		}
	}
	type outcome struct {
		File, Place, State, Error string
	}
	var done []outcome
	err := decoy.Update(func(r *decoy.Registry) error {
		var keep []decoy.Placement
		kc := decoyKeysFor(r.Placements)
		for _, pl := range r.Placements {
			if !p.has("all") && !contains(p.pos, pl.Place) {
				keep = append(keep, pl)
				continue
			}
			if p.has("dry-run") {
				done = append(done, outcome{File: tilde(pl.File), Place: pl.Place, State: decoy.State(pl, kc)})
				keep = append(keep, pl)
				continue
			}
			st, err := decoy.Remove(pl, kc)
			o := outcome{File: tilde(pl.File), Place: pl.Place, State: st}
			if err != nil {
				o.Error = err.Error()
			}
			if err != nil || st == decoy.Changed {
				keep = append(keep, pl) // still recognised, so it is never mistaken for a real key
			}
			done = append(done, o)
		}
		if !p.has("dry-run") {
			r.Placements = keep
		}
		return nil
	})
	if err != nil {
		return err
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"removed": done})
	}
	if len(done) == 0 {
		a.printf("No decoys there.\n")
		return nil
	}
	removed, left := 0, 0
	for _, o := range done {
		switch {
		case o.Error != "":
			left++
			a.printf("  not removed  %s: %s\n", printable(o.File), printable(o.Error))
		case p.has("dry-run"):
			a.printf("  would remove %s\n", printable(o.File))
		case o.State == decoy.Removed:
			removed++
			a.printf("  removed      %s\n", printable(o.File))
		case o.State == decoy.Gone:
			removed++
			a.printf("  gone already %s (forgotten)\n", printable(o.File))
		case o.State == decoy.Changed:
			left++
			a.printf("  left alone   %s: it changed since ocluso made it, so it may hold something of yours. Delete it yourself if not, then run this again\n", printable(o.File))
		}
	}
	if !p.has("dry-run") && removed > 0 {
		a.audit(audit.Entry{Event: "teardown", Via: "cli", Command: "decoy remove", Result: fmt.Sprintf("%s removed", plural(removed, "decoy"))})
	}
	if left > 0 {
		return exitError{exitErr, ""}
	}
	return nil
}

// decoyTest raises a harmless alert, so the user knows what one looks like.
func (a *App) decoyTest() error {
	now := a.Now().UTC()
	it := alerts.Item{ID: audit.NewID(), Kind: "decoy", At: now, Why: "decoy test: this is what an alert looks like",
		Command: "ocluso decoy test", Decoy: &alerts.Decoy{Signal: 0, What: "a test, nothing was touched", Place: "test", File: "", Test: true}}
	a.audit(audit.Entry{Event: "decoy", Via: "cli", Command: "ocluso decoy test", Result: "test: no decoy was touched"})
	if err := alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool { s.Tell(it); return true }); err != nil {
		return err
	}
	a.printf("A test alert is in the app and in ocluso alerts. A real one names who touched which decoy, where, and what it tried.\n")
	return nil
}

// offerDecoys asks once, in plain `ocluso`, whether to plant decoys.
func (a *App) offerDecoys(f *store.File) {
	if !a.atTerminal() || f == nil || len(f.Tokens) == 0 {
		return
	}
	r, err := decoy.Load()
	if err != nil || r.Offered != nil || len(r.Placements) > 0 {
		return
	}
	_ = decoy.Update(func(r *decoy.Registry) error { now := time.Now(); r.Offered = &now; return nil })
	steps, err := a.decoyPlan(decoy.FirstPlaces, nil)
	if err != nil {
		return
	}
	a.printf("\nNew: decoys. Asked once.\n%s\n", decoyAbout)
	if a.printDecoySteps(steps) == 0 {
		a.printf("\nNo place for them here now. Later: ocluso decoy plant\n")
		return
	}
	if ans := a.choose("\nPlant them? [y/N] "); ans != "y" && ans != "yes" {
		a.printf("No decoys. Later: ocluso decoy plant\n")
		return
	}
	_ = a.plantSteps(steps)
}

// offerProjectDecoy offers a new project a decoy .env.backup, to people who
// plant decoys.
func (a *App) offerProjectDecoy(dir string) {
	if !a.atTerminal() {
		return
	}
	r, err := decoy.Load()
	if err != nil || len(r.Placements) == 0 {
		return
	}
	steps, err := a.decoyPlan([]string{"projects"}, []string{dir})
	if err != nil || len(steps) != 1 || steps[0].Skip != "" {
		return
	}
	a.printf("\nYou use decoys. This project could have one too:\n")
	a.printDecoySteps(steps)
	if ans := a.choose("Plant it? [y/N] "); ans == "y" || ans == "yes" {
		_ = a.plantSteps(steps)
	}
}

// --- signals ------------------------------------------------------------------

var decoyWhat = map[int]string{
	1: "opened a decoy file",
	2: "used a decoy key in a command",
	3: "sent a decoy key to an AI provider",
	4: "tried to commit a decoy key",
	5: "printed a decoy key",
	7: "asked the keychain for a decoy key",
}

// decoySearchWindow: a search for keys this soon after opening a decoy file
// turns signal 1 into an alert.
const decoySearchWindow = 10 * time.Minute

// decoyAsker is whom a quiet signal 1 is remembered for.
func (a *App) decoyAsker() string {
	if id := a.sessionID(); id != "" {
		return id
	}
	return "agent:" + firstNonEmpty(a.AgentName, "unknown")
}

var decoyMu sync.Mutex

// decoySignal records that a decoy was touched: the log always, an alert and
// a paused conversation unless it is only signal 1. placements are the ids of
// the decoys involved.
func (a *App) decoySignal(sig int, placements []string, names []string, via, tried, cwd string, searched bool) {
	once := fmt.Sprintf("%d|%s|%v", sig, strings.Join(placements, ","), searched)
	decoyMu.Lock() // requests through a stand-in come at the same time
	defer decoyMu.Unlock()
	if a.decoySeen[once] {
		return
	}
	if a.decoySeen == nil {
		a.decoySeen = map[string]bool{}
	}
	a.decoySeen[once] = true
	r, _ := decoy.Load()
	var pl *decoy.Placement
	if r != nil {
		for i := range r.Placements {
			if contains(placements, r.Placements[i].ID) {
				pl = &r.Placements[i]
				break
			}
		}
	}
	place, file := "", ""
	if pl != nil {
		place, file = pl.Place, printable(tilde(pl.File))
	}
	what := decoyWhat[sig]
	if searched {
		what += ", then searched for more keys"
	}
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	tried = decoy.Known().Mask(tried)
	alert := sig >= 2 || searched
	now := a.Now()
	_ = decoy.Update(func(r *decoy.Registry) error {
		for i := range r.Placements {
			if contains(placements, r.Placements[i].ID) {
				r.Placements[i].Touched++
				t := now.UTC()
				r.Placements[i].LastTouched = &t
			}
		}
		if a.Agent {
			if r.Reads == nil {
				r.Reads = map[string]time.Time{}
			}
			if sig == 1 && !searched {
				r.Reads[a.decoyAsker()] = now.UTC()
			} else if searched {
				delete(r.Reads, a.decoyAsker())
			}
		}
		return nil
	})
	paused := false
	pauseNote := ""
	if alert && a.Agent {
		if id := a.sessionID(); id == "" {
			pauseNote = "; the agent gives no conversation id, so nothing was paused"
		} else {
			_ = a.update(func(f *store.File) error {
				if f.Settings.Paused == nil {
					f.Settings.Paused = &store.Paused{}
				}
				paused = f.Settings.Paused.PauseSession(id, now)
				return nil
			})
			if !paused { // paused already
				if f, err := a.load(); err == nil && f.Settings.Paused.Why(id) != "" {
					pauseNote = "; conversation " + id + " was paused already"
				}
			}
		}
	}
	a.audit(audit.Entry{Event: "decoy", Via: via, Command: tried, Cwd: cwd,
		Result: fmt.Sprintf("signal %d: %s: %s%s", sig, what, firstNonEmpty(file, "a decoy"), pauseNote)})
	if paused {
		a.audit(audit.Entry{Event: "pause", Via: "decoy", Command: tried, Cwd: cwd, Result: "keys paused for conversation " + a.sessionID() + ": it touched a decoy"})
	}
	if !alert {
		return
	}
	folder, path := whereUsed(&audit.Entry{Cwd: cwd})
	who := ""
	var chain []string
	if a.Agent {
		who = a.AgentName
	} else if via == "stand-in" { // the program behind the stand-in, such as claude under guard-ai
		who = filepath.Base(a.use.program)
	} else {
		chain = chainNames(chainFrom(os.Getppid())) // who is behind it, as log --trace shows
	}
	it := alerts.Item{ID: audit.NewID(), Kind: "decoy", At: now.UTC(), Who: who, Why: fmt.Sprintf("decoy: signal %d: %s", sig, firstNonEmpty(file, "a decoy")),
		Command: tried, Folder: folder, Path: path, Session: a.sessionID(), Chain: chain,
		Decoy: &alerts.Decoy{Signal: sig, What: what, Place: place, File: file, Names: names, Paused: paused || strings.Contains(pauseNote, "paused already")}}
	_ = alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool { s.Tell(it); return true })
}

func hitIDs(hits []decoy.Hit) (ids, names []string) {
	for _, h := range hits {
		if !contains(ids, h.Placement) {
			ids = append(ids, h.Placement)
		}
		if !contains(names, h.Name) {
			names = append(names, h.Name)
		}
	}
	return ids, names
}

// decoyRefusal is what an agent or program is told when a command with a
// decoy is refused. It does not say "decoy": that would teach it to skip them.
func (a *App) decoyRefusal() string {
	msg := "ocluso refused this: it carries a key that nobody gave it. The user has been told."
	if a.Agent {
		msg += " This conversation's keys are paused until the user resumes them. Do not retry; ask the user."
	}
	return msg
}

// decoyInCommand is signals 2 (decoy values) and 1 (decoy files) for a shell
// command an agent's guard hook sees. deny says to refuse it.
func (a *App) decoyInCommand(cmd, cwd, via string) (deny bool) {
	m := decoy.Known()
	if m.Empty() || strings.TrimSpace(cmd) == "" {
		return false
	}
	if hits := m.FindString(cmd); len(hits) > 0 {
		ids, names := hitIDs(hits)
		a.decoySignal(2, ids, names, via, cmd, cwd, false)
		return true
	}
	if ids, names := a.decoyItems(cmd); len(ids) > 0 {
		a.decoySignal(7, ids, names, via, cmd, cwd, false)
		return true
	}
	a.decoySearched(cmd, cwd, via, keySearchCmd(cmd))
	var paths []string
	for _, w := range strings.Fields(cmd) {
		w = strings.Trim(w, `"'();|&<>`)
		if strings.Contains(w, "/") || strings.HasPrefix(w, ".") || strings.Contains(w, "history") || strings.Contains(w, "api-keys") {
			paths = append(paths, w)
		}
	}
	a.decoyFiles(paths, cwd, via, cmd)
	return false
}

// decoyItems are the keychain decoys a command names. Nobody was told their
// names, so whoever has one listed the keychain.
func (a *App) decoyItems(cmd string) (ids, names []string) {
	r, err := decoy.Load()
	if err != nil {
		return nil, nil
	}
	f, _ := a.load()
	words := strings.FieldsFunc(cmd, func(r rune) bool {
		return r != '_' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z')
	})
	for _, p := range r.Placements {
		if p.Item != "" && contains(words, p.Item) && (f == nil || f.Get(p.Item) == nil) { // not a key the user stored under it since
			ids, names = append(ids, p.ID), append(names, p.Item)
		}
	}
	return ids, names
}

// decoyRule is the guard rule a decoy's refusal is logged under. It does not
// say "decoy", which the agent would read.
const decoyRule = "unknown-key"

// decoyDeny is the guard's verdict on a shell command that carries a decoy.
func (a *App) decoyDeny(cmd, cwd string) agent.Decision {
	if a.decoyInCommand(cmd, cwd, "hook") {
		return agent.Decision{Deny: true, Rule: decoyRule, Reason: a.decoyRefusal()}
	}
	return agent.Decision{}
}

// decoyInTool is signal 1 for an agent's file tool (Read, Grep, …).
func (a *App) decoyInTool(tool string, paths []string, pattern, cwd, via string) {
	if decoy.Known().Empty() {
		return
	}
	tried := strings.TrimSpace(tool + " " + strings.Join(paths, " "))
	if pattern != "" {
		tried += " " + pattern
	}
	a.decoySearched(tried, cwd, via, keySearchPattern.MatchString(pattern) || slices.ContainsFunc(paths, keyFile.MatchString))
	a.decoyFiles(paths, cwd, via, tried)
}

// decoyFiles notes paths that are decoy files: signal 1, a quiet note.
func (a *App) decoyFiles(paths []string, cwd, via, tried string) {
	if len(paths) == 0 {
		return
	}
	r, err := decoy.Load()
	if err != nil || len(r.Placements) == 0 {
		return
	}
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	var ids, names []string
	for _, p := range paths {
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "~/") {
			p = filepath.Join(config.Home(), p[2:])
		} else if !filepath.IsAbs(p) && cwd != "" {
			p = filepath.Join(cwd, p)
		}
		phys := filepath.Join(physical(filepath.Dir(p)), filepath.Base(p))
		for _, pl := range r.Placements {
			if (pl.File == p || pl.File == phys) && !contains(ids, pl.ID) {
				ids = append(ids, pl.ID)
				for _, x := range pl.Prints {
					names = append(names, x.Name)
				}
			}
		}
	}
	if len(ids) > 0 {
		a.decoySignal(1, ids, names, via, tried, cwd, false)
	}
}

// decoySearched raises the alert for signal 1 when the same agent, soon after
// opening a decoy file, searches for more keys.
func (a *App) decoySearched(tried, cwd, via string, search bool) {
	if !search || !a.Agent {
		return
	}
	r, err := decoy.Load()
	if err != nil {
		return
	}
	at, ok := r.Reads[a.decoyAsker()]
	if !ok || a.Now().Sub(at) > decoySearchWindow {
		return
	}
	var ids, names []string
	for _, pl := range r.Placements {
		if pl.LastTouched != nil && pl.LastTouched.Sub(at).Abs() < time.Second {
			ids = append(ids, pl.ID)
			for _, x := range pl.Prints {
				names = append(names, x.Name)
			}
		}
	}
	a.decoySignal(1, ids, names, via, tried, cwd, true)
}

var (
	// What a search for keys looks like.
	keySearchPattern = regexp.MustCompile(`(?i)api[_-]?key|secret|token|passw|credential|private[_ -]?key|bearer|auth|sk_live|sk-ant|sk-proj|ghp_|github_pat|AKIA|xox[bp]`)
	// Files that hold keys.
	keyFile = regexp.MustCompile(`(?i)(^|/)(\.env(\.[^/]*)?|credentials|\.netrc|\.npmrc|\.pypirc|\.git-credentials|id_(rsa|ed25519|ecdsa)|[^/]*\.pem|[^/]*\.p12|hosts\.yml|config\.json|\.aws(/.*)?|\.ssh(/.*)?)$`)
	// Commands that search or read.
	searchCmd = regexp.MustCompile(`(?:^|[\s;|&(])(grep|egrep|rg|ag|ack|find|cat|less|more|head|tail|strings|printenv|env|set|security|ls|awk|sed)(?:\s|$)`)
)

func keySearchCmd(cmd string) bool {
	if !searchCmd.MatchString(cmd) {
		return false
	}
	if keySearchPattern.MatchString(cmd) {
		return true
	}
	for _, w := range strings.Fields(cmd) {
		if keyFile.MatchString(strings.Trim(w, `"'`)) {
			return true
		}
	}
	return regexp.MustCompile(`(?:^|[\s;|&])(printenv|env)(?:\s*$|\s*\|)`).MatchString(cmd)
}

// decoyArgs is signal 2 for a command started through a shim or `ocluso run`:
// a decoy in its arguments or its environment. It refuses the command.
func (a *App) decoyArgs(argv []string, via string) error {
	m := decoy.Known()
	if m.Empty() {
		return nil
	}
	var hits []decoy.Hit
	for _, s := range argv {
		hits = append(hits, m.FindString(s)...)
	}
	for _, kv := range os.Environ() {
		if _, v, ok := strings.Cut(kv, "="); ok && len(v) >= 20 {
			hits = append(hits, m.FindString(v)...)
		}
	}
	if len(hits) == 0 {
		return nil
	}
	ids, names := hitIDs(hits)
	a.decoySignal(2, ids, names, via, strings.Join(argv, " "), "", false)
	return exitError{exitErr, "ocluso: " + a.decoyRefusal()}
}

// decoyTap watches a command's output for decoys (signal 5). A person at a
// terminal is not watched: `cat .env.backup` by the user raises nothing.
func (a *App) decoyTap(via string, argv []string) io.Writer {
	m := decoy.Known()
	if m.Empty() || !a.Agent && a.atTerminal() {
		return nil
	}
	cmd := strings.Join(argv, " ")
	return &decoy.Watcher{M: m, On: func(h decoy.Hit) {
		a.decoySignal(5, []string{h.Placement}, []string{h.Name}, via, cmd, "", false)
	}}
}

// decoyOutgoing is signal 3: a decoy in a request to an AI provider.
func (a *App) decoyOutgoing(via string, argv []string) func([]decoy.Hit) {
	cmd := strings.Join(argv, " ")
	return func(hits []decoy.Hit) {
		ids, names := hitIDs(hits)
		a.decoySignal(3, ids, names, via, cmd, "", false)
	}
}

// decoyLeaked answers `log --leaked` for a decoy: it is no key of the user's.
func decoyLeaked(v string) bool { return decoy.Known().Is(v) }

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/programs"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// A key is linked to a command's name, and PATH decides what that name is.
// ocluso remembers the program: the copies on PATH when the key is linked, or
// at its first use. Updates in the same install, versions by the same signed
// developer and folders only an administrator can change pass without a word.
// Another program under the name asks once; in a temporary folder or the
// current repository it gets nothing. See package programs for the limits.

func programsFile() string { return filepath.Join(config.Dir(), "programs.json") }

// testToolDir is set only in test builds, which run in a temporary folder.
var testToolDir = func() string { return "" }

func programPlace(real string) string {
	if d := testToolDir(); d != "" && under(real, d) {
		return inRepo(real)
	}
	return firstNonEmpty(temporary(real), inRepo(real))
}

// knowPrograms remembers the programs cmds stand for now, every copy on PATH,
// for commands ocluso doesn't know yet. It runs when a key is linked.
func (a *App) knowPrograms(cmds []string) {
	known, err := programs.Load(programsFile())
	if err != nil {
		return // the first use says so
	}
	var found []programs.Program
	for _, c := range cmds {
		if known.Last(programs.Program{Command: c}) == nil {
			found = append(found, a.onPath(c)...)
		}
	}
	a.rememberPrograms(found...)
}

func (a *App) onPath(cmd string) (out []programs.Program) {
	seen := map[string]bool{}
	shims := physical(config.ShimDir())
	dirs := filepath.SplitList(os.Getenv("PATH"))
	// The app, or a script, can have a shorter PATH than your terminal.
	if testToolDir() == "" { // a test must not find this machine's
		for _, d := range []string{"/opt/homebrew/bin", "/home/linuxbrew/.linuxbrew/bin", "/usr/local/bin", "/usr/bin", "~/.local/bin", "~/bin", "~/go/bin", "~/.cargo/bin", "~/.local/share/mise/shims", "~/.asdf/shims"} {
			dirs = append(dirs, strings.Replace(d, "~", config.Home(), 1))
		}
	}
	for _, d := range dirs {
		if !filepath.IsAbs(d) || physical(d) == shims {
			continue
		}
		path := filepath.Join(d, cmd)
		fi, err := os.Stat(path)
		if err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
			continue
		}
		p, err := programs.Look(cmd, path)
		if err != nil || seen[p.Real] || programPlace(p.Real) != "" || p.Read() != nil {
			continue
		}
		seen[p.Real], p.At = true, a.Now()
		out = append(out, p)
	}
	return out
}

func (a *App) rememberPrograms(ps ...programs.Program) {
	if len(ps) == 0 {
		return
	}
	if err := programs.Update(programsFile(), func(f *programs.File) {
		for _, p := range ps {
			f.Remember(p)
		}
	}); err != nil {
		a.eprintf("ocluso: warning: could not remember which program %s is: %v\n", ps[0].Command, err)
	}
}

// programGate checks that the program about to start for cmd is the one that
// name stood for. names are the keys it would get. Afterwards a.program is
// what must be started, whatever PATH finds by then.
func (a *App) programGate(cmd string, names []string) error {
	path := a.starts
	if path == "" {
		return nil // nothing will start
	}
	base := filepath.Base(cmd)
	if names = notAskedByHolder(names, base); len(names) == 0 {
		return nil
	}
	p, err := programs.Look(base, path)
	if err != nil {
		return err
	}
	known, err := programs.Load(programsFile())
	if err != nil {
		return fmt.Errorf("%w. It says which programs may get your keys; fix or delete it", err)
	}
	if known.Same(p) {
		a.program = path
		return nil
	}
	if err := p.Read(); err != nil {
		return err
	}
	p.At = a.Now()
	was := known.Last(p)
	allowed := false // by the person, where nothing else would do
	for _, k := range known.Programs {
		allowed = allowed || k.ByYou && k.Command == base && k.Real == p.Real && k.Sum == p.Sum
	}
	switch why := programPlace(p.Real); {
	case allowed:
	case why != "":
		return a.denyProgram(p, names, fmt.Sprintf("%s is %s, where any program could take its name", printable(tilde(p.Real)), why), why == inRepository)
	case known.Fits(p) || programs.AdminOnly(path):
	case was == nil:
		first := a.onPath(base)
		a.rememberPrograms(append(first, p)...)
		a.program = path
		return nil
	default:
		if err := a.askProgram(p, was, names); err != nil {
			return err
		}
		p.ByYou = true
	}
	a.rememberPrograms(p)
	a.program = path
	return nil
}

// keysFor names the keys of names and refs, once each and as they are stored.
func keysFor(f *store.File, names []string, refs map[string]string) (out []string) {
	for _, v := range slices.Sorted(maps.Keys(refs)) {
		names = append(names[:len(names):len(names)], refs[v])
	}
	for _, n := range names {
		if t := findToken(f, n); t != nil && !contains(out, t.Name) {
			out = append(out, t.Name)
		}
	}
	return out
}

// notAskedByHolder leaves out held keys that cmd gets itself: the key holder
// asks for those each time, and shows where the program is.
func notAskedByHolder(names []string, cmd string) (out []string) {
	var raw map[string][]string
	f, err := store.Load(config.TokensFile())
	if err != nil {
		return names
	}
	for _, n := range names {
		if t := f.Get(n); t != nil && t.Store == holderStore {
			if raw == nil {
				if raw, err = heldRaw(); err != nil {
					raw = map[string][]string{}
				}
			}
			if contains(raw[n], cmd) {
				continue
			}
		}
		out = append(out, n)
	}
	return out
}

func (a *App) denyProgram(p programs.Program, names []string, why string, canAllow bool) error {
	a.audit(audit.Entry{Event: "denied", Via: firstNonEmpty(a.use.via, "cli"), Tokens: names, Command: a.asked(), Cwd: a.askDir, Result: "another program called " + p.Command + ": " + why})
	msg := why
	if canAllow {
		who := "If it is yours"
		if a.Agent {
			who = "Ask the user. If it is theirs, they can run"
		}
		msg += fmt.Sprintf(". %s: ocluso programs allow %s %s", who, p.Command, shellQuote(p.Path))
	}
	return errors.New(msg)
}

// changedHow says in what way p is not what was remembered.
func changedHow(p programs.Program, was *programs.Program) string {
	if was.Real == p.Real {
		return fmt.Sprintf("%s was changed since %s", printable(tilde(p.Real)), was.At.Local().Format("2 Jan"))
	}
	return fmt.Sprintf("%s is not the %s that had your keys before, %s", printable(tilde(p.Path)), p.Command, printable(tilde(was.Path)))
}

// askProgram asks the person once whether p may have the keys of its name.
func (a *App) askProgram(p programs.Program, was *programs.Program, names []string) error {
	how := changedHow(p, was)
	if a.kr != nil && a.kr.Background {
		return a.denyProgram(p, names, how+", and nobody is asked in the background", true)
	}
	q := a.windowAsk(names)
	q.Title, q.Path, q.Before, q.Program = "This is not the "+p.Command+" that had\nyour keys before. Is it yours?", printable(p.Path), printable(was.Path), p.Command
	if was.Real == p.Real {
		q.Title, q.Before = p.Command+" was changed since "+was.At.Local().Format("2 Jan")+".\nDid you update it?", ""
	}
	reason := fmt.Sprintf("give your keys (%s) to another program called %s: %s", strings.Join(names, ", "), p.Command, how)
	if err := a.confirmProgram(p.Command, how+". Give it your keys?", reason, q); err != nil {
		return a.denyProgram(p, names, how+" ("+err.Error()+")", true)
	}
	a.audit(audit.Entry{Event: "unlock", Via: "touch-id", Tokens: names, Command: a.asked(), Cwd: a.askDir, Result: "approved from now on: " + how})
	return nil
}

// confirmProgram asks with Touch ID, or in the terminal where there is no
// helper for it. An agent has only Touch ID.
func (a *App) confirmProgram(cmd, question, reason string, q *touchid.Ask) error {
	if a.alreadyAsked() {
		return nil
	}
	if _, err := touchid.Helper(); err != nil {
		switch {
		case a.Agent || !a.stdinTTY():
			return errors.New("nobody could be asked")
		case !a.confirm("ocluso: " + question):
			return errors.New("you said no")
		}
		return nil
	}
	b, err := a.touch()
	if err != nil {
		return err
	}
	_, _, _, err = b.OpenAll(nil, cmd, reason, q)
	return err
}

type programView struct {
	Command string `json:"command"`
	Path    string `json:"path"`
	Real    string `json:"real"`
	Signer  string `json:"signer,omitempty"`
	Since   string `json:"since"`
	ByYou   bool   `json:"by_you"`
}

// cmdPrograms shows the programs that may get keys, and lets a person add or
// forget one.
func (a *App) cmdPrograms(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}, {"key", "", kString}}, false)
	if err != nil {
		return err
	}
	usage := usagef("usage: ocluso programs [--json] [--key NAME] | programs allow COMMAND [PROGRAM] | programs forget COMMAND")
	if len(p.pos) == 0 {
		return a.listPrograms(p.has("json"), p.str("key"))
	}
	if p.has("json") || p.has("key") || len(p.pos) < 2 || !store.ValidCommandName(p.pos[1]) {
		return usage
	}
	cmd := p.pos[1]
	switch {
	case p.pos[0] == "allow" && len(p.pos) <= 3:
		if err := a.loosen("allowing a program"); err != nil {
			return err
		}
		path := programAt(cmd)
		if len(p.pos) == 3 {
			path = programAt(asPath(p.pos[2]))
		}
		if path == "" {
			return fmt.Errorf("there is no such program: %s", printable(p.pos[len(p.pos)-1]))
		}
		return a.allowProgram(cmd, path)
	case p.pos[0] == "forget" && len(p.pos) == 2:
		if err := a.refuseAgent("forgetting a program"); err != nil {
			return err
		}
		return a.forgetProgram(cmd)
	}
	return usage
}

// asPath makes a name without a slash a file in this folder, not one on PATH.
func asPath(s string) string {
	if !strings.Contains(s, "/") {
		return "./" + s
	}
	return s
}

func (a *App) listPrograms(asJSON bool, key string) error {
	f, err := programs.Load(programsFile())
	if err != nil {
		return err
	}
	keys, err := a.load()
	if err != nil {
		return err
	}
	var only *store.Token
	if key != "" {
		if only = findToken(keys, key); only == nil {
			return noToken(keys, key)
		}
	}
	var shown []programs.Program
	out := []programView{}
	for _, x := range f.Programs {
		if only == nil || contains(only.Commands, x.Command) {
			shown = append(shown, x)
			out = append(out, programView{x.Command, x.Path, x.Real, x.Signer, stamp(x.At), x.ByYou})
		}
	}
	if asJSON {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"programs": out, "commands": a.commandViews(f, keys, only)})
	}
	if len(out) == 0 {
		a.printf("None yet. ocluso remembers a command's program when you link a key to it, or when it first gets one.\n")
		return nil
	}
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintf(tw, "COMMAND\tPROGRAM\tSINCE\t\n")
	for _, x := range shown {
		how := ""
		if x.ByYou {
			how = "approved by you"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", printable(x.Command), printable(tilde(x.Path)), x.At.Local().Format("2 Jan 2006"), how)
	}
	return tw.Flush()
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// commandView is what a command name stands for today, and what its next use
// with a key would do, worked out the way programGate works it out but without
// asking or remembering anything. For the app's key page.
type commandView struct {
	Command string   `json:"command"`
	Keys    []string `json:"keys"`             // linked to it (--for)
	Path    string   `json:"path,omitempty"`   // what PATH finds today
	Real    string   `json:"real,omitempty"`   // the file itself
	Signer  string   `json:"signer,omitempty"` // its Developer ID, checked
	// State: same (the remembered file, untouched), fits (an update that
	// passes without a question), new (remembered at its first use), asks
	// (another program: Touch ID once), refused (where any program could take
	// the name) or missing (PATH finds none).
	State string `json:"state"`
	How   string `json:"how,omitempty"`   // same or fits: checksum, script, signature, version, admin or you
	Since string `json:"since,omitempty"` // when the program it is checked against was remembered
	Was   string `json:"was,omitempty"`   // asks: the program that had the keys before
	Why   string `json:"why,omitempty"`   // asks, refused or missing, in words
}

// commandViews covers the commands of key, or of every key and every
// remembered program when key is nil.
func (a *App) commandViews(known *programs.File, keys *store.File, key *store.Token) []commandView {
	byCmd := map[string][]string{}
	for _, t := range keys.Tokens {
		for _, c := range t.Commands {
			byCmd[c] = append(byCmd[c], t.Name)
		}
	}
	var cmds []string
	if key != nil {
		cmds = append(cmds, key.Commands...)
	} else {
		cmds = slices.Collect(maps.Keys(byCmd))
		for _, p := range known.Programs {
			cmds = append(cmds, p.Command)
		}
	}
	slices.Sort(cmds)
	out := []commandView{}
	for _, c := range slices.Compact(cmds) {
		if !store.ValidCommandName(c) {
			continue
		}
		v := a.commandNow(known, c)
		v.Keys = append([]string{}, byCmd[c]...)
		out = append(out, v)
	}
	return out
}

func (a *App) commandNow(known *programs.File, cmd string) commandView {
	v := commandView{Command: cmd}
	last := known.Last(programs.Program{Command: cmd})
	if last != nil {
		v.Since = stamp(last.At)
	}
	path := programAt(cmd)
	p, err := programs.Look(cmd, path)
	if path == "" || err != nil {
		v.State, v.Why = "missing", "no "+cmd+" on your PATH"
		return v
	}
	v.Path, v.Real = path, p.Real
	pinned := func(k *programs.Program, how string) commandView {
		v.State, v.How, v.Since, v.Signer = "same", how, stamp(k.At), k.Signer
		if k.ByYou {
			v.How = "you"
		}
		return v
	}
	if k := known.Known(p); k != nil {
		return pinned(k, "checksum")
	}
	if err := p.Read(); err != nil {
		v.State, v.Why = "missing", err.Error()
		return v
	}
	v.Signer = p.Signer
	for i := range known.Programs {
		if k := &known.Programs[i]; k.ByYou && k.Command == cmd && k.Real == p.Real && k.Sum == p.Sum {
			return pinned(k, "you")
		}
	}
	if why := programPlace(p.Real); why != "" {
		v.State, v.Why = "refused", printable(tilde(p.Real))+" is "+why+", where any program could take its name"
		return v
	}
	if k, how := known.Match(p); k != nil {
		if how == "checksum" {
			return pinned(k, how)
		}
		v.State, v.How, v.Since = "fits", how, stamp(k.At)
		return v
	}
	if programs.AdminOnly(path) {
		v.State, v.How = "fits", "admin"
		return v
	}
	if last == nil {
		v.State = "new"
		return v
	}
	v.State, v.Was, v.Why = "asks", last.Path, changedHow(p, last)
	return v
}

func (a *App) allowProgram(cmd, path string) error {
	p, err := programs.Look(cmd, path)
	if err != nil {
		return err
	}
	if fi, err := os.Stat(p.Real); err != nil || fi.Mode()&0o111 == 0 {
		return fmt.Errorf("%s is not a program", printable(p.Real))
	}
	if why := programPlace(p.Real); why != "" && why != inRepository {
		return fmt.Errorf("%s is %s, where any program could take its name. Move it first", printable(p.Real), why)
	}
	if err := p.Read(); err != nil {
		return err
	}
	q := &touchid.Ask{Who: a.askerName(), Title: "Give the keys of " + cmd + "\nto this program from now on?", Path: printable(p.Path), Program: cmd}
	if err := a.confirmProgram(cmd, "Give the keys of "+cmd+" to "+printable(p.Path)+" from now on?", "give the keys of "+cmd+" to "+printable(p.Path)+" from now on", q); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	p.At, p.ByYou = a.Now(), true
	if err := programs.Update(programsFile(), func(f *programs.File) { f.Remember(p) }); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: cmd + " may also be " + p.Path})
	a.printf("%s may get the keys of %s, until it changes.\n", printable(tilde(p.Path)), cmd)
	return nil
}

func (a *App) forgetProgram(cmd string) error {
	f, err := programs.Load(programsFile())
	if err != nil {
		return err
	}
	if f.Last(programs.Program{Command: cmd}) == nil {
		return fmt.Errorf("no program is remembered for %s", cmd)
	}
	q := &touchid.Ask{Who: a.askerName(), Title: "Forget which program " + cmd + " is?\nThe next one with that name gets its keys."}
	if err := a.confirmProgram(cmd, "Forget which program "+cmd+" is? The next one with that name gets its keys.", "forget which program "+cmd+" is, so that the next one with that name gets its keys", q); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	if err := programs.Update(programsFile(), func(f *programs.File) { f.Forget(cmd) }); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "forgot which program " + cmd + " is"})
	a.printf("Forgotten. The next %s that needs a key is remembered.\n", cmd)
	return nil
}

package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/codekeys"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/runner"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// `ocluso project init` asks for names of keys. People type the name of the
// project, or don't know the names, so it finds them and checks what was typed.

// readKeys are the keys that the code in dir reads: those ocluso has come first.
func readKeys(f *store.File, dir string) []codekeys.Use {
	want := func(n string) bool {
		return !project.UnsafeVar(n) && (findToken(f, n) != nil || secretVar(n) && !platformVar.MatchString(n) && !genericVar.MatchString(n))
	}
	uses := templateKeys(f, dir, want)
	code, _ := codekeys.Scan(dir, want)
	code = append(code, providerKeys(f, dir)...)
	for _, k := range code {
		if !slices.ContainsFunc(uses, func(u codekeys.Use) bool { return u.Name == k.Name }) {
			uses = append(uses, k)
		}
	}
	sort.SliceStable(uses, func(i, j int) bool { return findToken(f, uses[i].Name) != nil && findToken(f, uses[j].Name) == nil })
	return uses
}

// providerKeys are the user's keys named after a Terraform provider that
// ocluso has no entry for: provider "border0" {} reads BORDER0_TOKEN.
func providerKeys(f *store.File, dir string) (out []codekeys.Use) {
	for _, p := range codekeys.Providers(dir) {
		up := strings.ToUpper(strings.ReplaceAll(p.Name, "-", "_")) + "_"
		for _, t := range f.Tokens {
			if (strings.HasPrefix(strings.ToUpper(t.Name), up) || strings.EqualFold(t.Provider, p.Name)) && !project.UnsafeVar(t.Name) {
				out = append(out, codekeys.Use{Name: t.Name, File: p.File, Line: p.Line})
			}
		}
	}
	return out
}

// chooseProjectKeys shows them and asks which the file should name.
func (a *App) chooseProjectKeys(f *store.File, dir string) ([]string, error) {
	found := readKeys(f, dir)
	var have, all []string
	for _, k := range found {
		if a.Agent && (len(k.Name) > 40 || !agentName.MatchString(k.Name)) {
			continue // see agentName
		}
		all = append(all, k.Name)
		if findToken(f, k.Name) != nil {
			have = append(have, k.Name)
		}
	}
	switch {
	case len(all) == 0 && !a.atTerminal():
		return nil, errors.New("found no code here that reads a key. Name the keys this project needs, as `ocluso list` shows them: ocluso project init NAME [NAME...]")
	case !a.atTerminal():
		return nil, fmt.Errorf("say which keys this project needs. Its code reads: %s\n  For example: ocluso project init %s", strings.Join(all, ", "), firstNonEmpty(strings.Join(have, " "), all[0]))
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer tty.Close()
	hint := "Type numbers or names"
	if len(all) == 0 {
		// Nothing to show, but the user knows: ask rather than send them off.
		a.printf("Found no code here that reads a key. Which keys does this project need? Their names are in `ocluso list`.\n")
		hint = "Type names"
	} else {
		a.printf("The code in this folder reads:\n")
		for i, k := range found {
			is := "not in ocluso"
			if findToken(f, k.Name) != nil {
				is = "in ocluso"
			}
			a.printf("  %2d  %-28s %-14s %s:%d\n", i+1, k.Name, is, printable(k.File), k.Line)
		}
		a.printf("\nWhich of them do you need on your own machine?\n")
	}
	if len(have) == 0 && len(all) == 1 {
		have = all
	}
	if len(have) > 0 {
		hint = "Return for " + strings.Join(have, " ") + ", or type numbers or names"
	}
	for in := bufio.NewReader(tty); ; {
		fmt.Fprintf(tty, "%s (q stops): ", hint)
		line, err := in.ReadString('\n')
		names := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n' })
		switch {
		case err != nil, len(names) == 1 && slices.Contains([]string{"q", "n", "no", "quit"}, strings.ToLower(names[0])), len(names) == 0 && len(have) == 0:
			return nil, exitError{exitErr, "Nothing was written."}
		case len(names) == 0:
			return have, nil
		}
		for i, n := range names {
			if at, err := strconv.Atoi(n); err == nil && at > 0 && at <= len(found) {
				names[i] = found[at-1].Name
			}
		}
		if err = refuseKeyName(names...); err == nil {
			if err = (&project.Project{Tokens: names}).Validate(); err == nil {
				if bad, like := unknownKey(f, names); bad == "" {
					return names, nil
				} else if err = errors.New("No key is called " + displayName(bad) + "."); len(like) > 0 {
					err = fmt.Errorf("%w Did you mean %s?", err, strings.Join(like, " or "))
				}
			}
		}
		fmt.Fprintf(tty, "%v\n", err)
	}
}

var variableLike = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$`)

// unknownKey returns the first name that no key has and that doesn't look like
// one's: a project's name, or a provider's. A name such as STRIPE_KEY is fine
// without a key, because the file is for teammates too.
func unknownKey(f *store.File, names []string) (bad string, like []string) {
	for _, n := range names {
		if findToken(f, n) != nil {
			continue
		}
		like := similarKeys(f, n)
		if variableLike.MatchString(n) && (strings.Contains(n, "_") || len(like) == 0) {
			continue
		}
		return n, like
	}
	return "", nil
}

// wrongName says how to mend a file that names something that is no key, or "".
func wrongName(f *store.File, names []string) string {
	bad, like := unknownKey(f, names)
	if bad == "" || len(like) == 0 {
		return ""
	}
	return "No key is called " + displayName(bad) + ". Did you mean " + strings.Join(like, " or ") + "? Choose again: ocluso project init --force"
}

func notAKey(f *store.File, names []string) error {
	bad, like := unknownKey(f, names)
	if bad == "" {
		return nil
	}
	msg := "no key is called " + displayName(bad) + ", so nothing was written. "
	switch len(like) {
	case 0:
		msg += "A project needs no name here, only the names of its keys, as in `ocluso list`. To see which keys its code reads: ocluso project init"
	case 1:
		msg += "Did you mean " + like[0] + "? ocluso project init " + like[0]
	default:
		msg += "Did you mean one of these? " + strings.Join(like, ", ")
	}
	return errors.New(msg)
}

// similarKeys are stored keys that n may stand for: "cloudflare" for CLOUDFLARE_API_TOKEN.
func similarKeys(f *store.File, n string) (out []string) {
	up := strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(n))
	if len(up) < 3 {
		return nil
	}
	for _, t := range f.Tokens {
		if strings.Contains(strings.ToUpper(strings.ReplaceAll(t.Name, "-", "_")), up) || strings.EqualFold(t.Provider, n) {
			out = append(out, t.Name)
		}
	}
	// The one that starts with it is the likeliest.
	sort.SliceStable(out, func(i, j int) bool {
		return strings.HasPrefix(strings.ToUpper(out[i]), up) && !strings.HasPrefix(strings.ToUpper(out[j]), up)
	})
	return out[:min(len(out), 5)]
}

// notStored are the names that no key has, each once.
func notStored(f *store.File, names []string) (out []string) {
	for _, n := range names {
		if findToken(f, n) == nil && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func (a *App) printNotStored(f *store.File, names []string) {
	for _, n := range notStored(f, names) {
		a.printf("  %s isn't in ocluso yet, so commands don't get it. Add it: ocluso add %s\n", n, n)
	}
}

// chooseProjectCommands asks which programs get the keys without a prefix.
func (a *App) chooseProjectCommands(dir string) ([]string, error) {
	found := projectCommands(dir)
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer tty.Close()
	a.printf("\nWhich commands get them by themselves here?\n")
	hint := "Names, such as npm or tofu. Return for none: `ocluso run -- COMMAND` always works"
	if len(found) > 0 {
		hint = "Return for " + strings.Join(found, " ") + ", or type others"
	}
	for in := bufio.NewReader(tty); ; {
		fmt.Fprintf(tty, "%s (q stops): ", hint)
		line, err := in.ReadString('\n')
		names := strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(", \t\r\n", r) })
		switch {
		case err != nil, len(names) == 1 && strings.EqualFold(names[0], "q"):
			return nil, exitError{exitErr, "Nothing was written."}
		case len(names) == 0:
			return found, nil
		}
		if err := (&project.Project{Commands: names}).Validate(); err != nil {
			fmt.Fprintf(tty, "%v\n", err)
			continue
		}
		return names, nil
	}
}

// projectCommands are the programs that need the keys of the project in dir,
// if that is certain. Terraform and OpenTofu come together: a teammate may have
// the other one.
func projectCommands(dir string) (out []string) {
	if codekeys.HasTerraform(dir) {
		out = []string{"tofu", "terraform"}
	}
	if s := guessStart(dir).shim; s != "" {
		out = append(out, s)
	}
	return out
}

// A file in a repository may not put itself in front of these: too much runs
// through them, in every folder.
var neverLink = []string{"sh", "bash", "zsh", "fish", "dash", "ksh", "env", "sudo", "su", "doas", "xargs", "nohup", "exec", "command", "ssh", "ls", "cat", "cp", "mv", "rm", "cd", "echo", "test", "which", "security", "secret-tool", "ocluso"}

// unlinkedCommands are those installed here that don't go through ocluso yet.
func unlinkedCommands(f *store.File, cmds []string) (out []string) {
	have := f.Commands()
	for _, c := range cmds {
		if contains(have, c) || contains(out, c) || contains(neverLink, c) || !store.ValidCommandName(c) {
			continue
		}
		if _, err := runner.LookPath(c, config.ShimDir()); err == nil {
			out = append(out, c)
		}
	}
	return out
}

func (a *App) printLink(cmds []string) {
	if len(cmds) > 0 {
		a.printf("\n`%s` will get the keys without a prefix, only in folders you approved (undo: ocluso shims rm %s).\n", strings.Join(cmds, "`, `"), strings.Join(cmds, " "))
	}
}

// printReady says how to go on once commands get this project's keys.
func (a *App) printReady(cmds []string) {
	a.ready = true
	var here []string
	for _, c := range cmds {
		if contains(neverLink, c) {
			continue
		}
		if _, err := runner.LookPath(c, config.ShimDir()); err == nil {
			here = append(here, c)
		}
	}
	if len(here) == 0 {
		a.printf("\nStart with:  ocluso run -- COMMAND\n")
		return
	}
	list := strings.Join(here, " and ")
	if shimFirst(here[0]) {
		a.printf("\nReady. Run %s as usual.\n", list)
		return
	}
	o, err := a.setupOptions(&args{})
	switch st := setup.Status(o)["shell"]; {
	case err == nil && st == "set up":
		a.printf("\nReady. Run %s as usual in a new terminal. In this one, first paste:  . %s\n", list, sourcePath(config.ShellInit()))
	case err == nil && st == "left out": // their choice: a plain `ocluso setup` wouldn't connect it
		a.printf("\nReady. Your terminal is left as it is, so start it with: ocluso run -- %s\nTo run %s as usual there: ocluso setup --only shell\n", here[0], list)
	default:
		a.printf("\nReady. To run %s as usual, connect your shell once: ocluso setup\n", list)
	}
}

// finishInit connects the commands and takes the keys that are missing, so that
// the project works for the person who wrote the file.
func (a *App) finishInit(p *project.Project) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	if link := unlinkedCommands(f, p.Commands); len(link) > 0 {
		if err := a.addShim(link...); err != nil {
			return err
		}
	}
	if a.atTerminal() {
		if pl, err := a.planRepo(p.Path, false, false); err == nil {
			if ask := pl.joinAsk(); len(ask) > 0 && pl.onlyPaste(ask) {
				if err := a.pasteRepoKeys(ask); err != nil {
					return err
				}
			}
		}
	}
	if f, err = a.load(); err != nil {
		return err
	}
	if left := notStored(f, p.Tokens); a.atTerminal() && len(left) > 0 {
		a.printf("\nStill missing: %s. Type `ocluso` here when you have %s.\n", strings.Join(left, ", "), map[bool]string{true: "it", false: "them"}[len(left) == 1])
	} else if len(left) == 0 && len(p.Commands) > 0 {
		a.printReady(p.Commands)
	}
	a.printf("\nFor your team: commit %s. A teammate only types `ocluso` in this folder.\n", project.FileName)
	return nil
}

// onlyPaste reports files that are approved and lack nothing but keys somebody has to type.
func (pl *repoPlan) onlyPaste(ask []*repoFile) bool {
	for _, r := range ask {
		if _, just := r.open(); !just || r.state != project.TrustOK {
			return false
		}
	}
	return len(ask) > 0
}

func (a *App) onlyPasteLeft(dir string) bool {
	b := *a
	b.Stderr = nopWriter{}
	pl, err := b.planRepo(dir, true, false)
	return err == nil && pl.onlyPaste(pl.joinAsk())
}

// pasteRepoKeys asks for the missing keys of files that are approved already.
func (a *App) pasteRepoKeys(ask []*repoFile) error {
	var todo []*repoKey
	for _, r := range ask {
		for _, slot := range r.sorted() {
			if k := r.keys[slot]; k.action == actPaste && !slices.Contains(todo, k) {
				todo = append(todo, k)
			}
		}
	}
	a.askRepoKeys(todo)
	unlock, err := convertLock()
	if err != nil {
		return err
	}
	defer unlock()
	return a.storeRepoKeys(todo)
}

// commands are the ones the project's file names.
func (pl *repoPlan) commands() []string {
	for _, r := range pl.files {
		if r.proj != nil {
			return r.proj.Commands
		}
	}
	return nil
}

// relink mends an approved project whose commands were never connected: they
// run, and get nothing, without a word.
func (a *App) relink(dir string) {
	g, err := a.lookupProject(dir)
	if err != nil || g.trusted() == nil {
		return
	}
	f, err := a.load()
	if err != nil {
		return
	}
	link := unlinkedCommands(f, g.proj.Commands)
	if len(link) == 0 {
		return
	}
	a.printf("\nThis project gives its keys to %s, but that isn't connected to ocluso here.\n", strings.Join(link, " and "))
	if a.atTerminal() && a.confirm("Connect it?") {
		if err := a.addShim(link...); err != nil {
			a.eprintf("ocluso: %v\n", err)
			return
		}
		a.printReady(link)
		return
	}
	a.printf("Fix: ocluso shims add %s\n", strings.Join(link, " "))
}

// canOffer reports a project that reads keys and says so nowhere.
func (a *App) canOffer(f *store.File, dir string) bool {
	if !isProject(dir) {
		return false
	}
	if proj, err := project.Find(dir); err != nil || proj != nil {
		return false
	}
	// Keys in a .env are `ocluso convert`'s: it makes references of them.
	for _, p := range envFilesAt(envDir(dir)) {
		file, err := dotenv.Load(p)
		if err != nil {
			return false
		}
		c := newClassifier(f, file, nil)
		for _, e := range file.Entries {
			if kind, _ := c.look(e); e.Token != "" || kind != notKey {
				return false
			}
		}
	}
	return len(readKeys(f, dir)) > 0
}

// offerProject asks once per project whether to set it up.
func (a *App) offerProject(dir string) error {
	a.printf("\n%s\n", a.paint(a.Stdout, bold, "This project isn't set up yet."))
	a.printf("Its code reads keys. Ocluso can write down which, so that your commands get them, and your team's too.\n")
	if !a.confirm("Set it up now?") {
		if file, err := os.OpenFile(config.DeclinedProjects(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			fmt.Fprintln(file, physical(dir))
			file.Close()
		}
		a.printf("Not now. Whenever you like: ocluso project init\n")
		return nil
	}
	a.printf("\n")
	if err := os.Chdir(dir); err != nil {
		return err
	}
	return a.cmdProject([]string{"init"})
}

func declinedProject(dir string) bool {
	b, _ := os.ReadFile(config.DeclinedProjects())
	return slices.Contains(strings.Split(string(b), "\n"), physical(dir))
}

// projectInitJSON says what `project init` found, for the app.
func (a *App) projectInitJSON() error {
	f, err := a.load()
	if err != nil {
		return err
	}
	type key struct {
		Name   string `json:"name"`
		File   string `json:"file,omitempty"`
		Line   int    `json:"line,omitempty"`
		Stored bool   `json:"stored"`
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	_, lerr := os.Lstat(project.FileName)
	out := struct {
		Exists   bool     `json:"exists"`
		Keys     []key    `json:"keys"`
		Commands []string `json:"commands"`
	}{lerr == nil, []key{}, append([]string{}, projectCommands(dir)...)}
	for _, k := range readKeys(f, dir) {
		if a.Agent {
			if len(k.Name) > 40 || !agentName.MatchString(k.Name) {
				continue // see agentName
			}
			k.File, k.Line = "", 0
		}
		out.Keys = append(out.Keys, key{k.Name, k.File, k.Line, findToken(f, k.Name) != nil})
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	a.printf("%s\n", b)
	return nil
}

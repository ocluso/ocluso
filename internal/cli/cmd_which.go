package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/DeeAjayi/ocluso/internal/awsprofile"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// `ocluso which VARIABLE` says which key each folder gets for a variable, and
// why. It asks what the shims and `ocluso run` ask (shimKeys, runKeys,
// envKeys) once per folder and linked command, and only words the answer.

type whichView struct {
	Variable string         `json:"variable"`
	Keys     []whichKey     `json:"keys"` // every key that gives the variable somewhere
	Folders  []*whichFolder `json:"folders"`
	AnyOther *whichFolder   `json:"any_other"` // a folder nothing was said about
}

type whichKey struct {
	Name      string   `json:"name"`
	Commands  []string `json:"commands"`            // linked: they get it by themselves
	Only      []string `json:"only,omitempty"`      // a project-only key: its folders
	Elsewhere string   `json:"elsewhere,omitempty"` // with only: never (refused) | touch-id (asks each time)
}

type whichFolder struct {
	Folder  string      `json:"folder,omitempty"`
	Gets    []*whichGot `json:"gets"`     // usually one; more if commands get different keys; none if nothing gets the variable
	KeptOut []string    `json:"kept_out"` // project-only keys for this variable that are not for this folder
}

type whichGot struct {
	Key    string `json:"key"`
	Why    string `json:"why"`          // use | only | env | ocluso.toml | everywhere
	At     string `json:"at,omitempty"` // the folder or file that says so
	Status string `json:"status"`       // given | touch-id | refused | missing
	// Who gets it: linked commands by themselves, anything started with
	// `ocluso run -- CMD`, or, if neither, only `ocluso run -t KEY -- CMD`.
	Commands []string `json:"commands"`
	Run      bool     `json:"run"`
	ByName   bool     `json:"by_name"`
}

// canGive reports whether commands can get t in a variable at all.
func canGive(t *store.Token) bool {
	return t != nil && (t.KeyFile != nil && !t.SSH() || notPlain(t) == nil)
}

// varsOf lists the variables t is passed in for cmd, or for any command.
func varsOf(t *store.Token, cmd string, all bool) []string {
	switch {
	case t.AWSProfile != "":
		return awsprofile.EnvNames
	case all:
		return t.AllNames()
	}
	return t.EnvFor(cmd)
}

// gives is the key that s passes in v, or "": a name given for the variable
// goes before the key's own variables, as in resolveTokens.
func (s selection) gives(f *store.File, cmd, v string) string {
	if t := f.Get(s.aliases[v]); canGive(t) && t.AWSProfile == "" {
		return t.Name
	}
	out := ""
	for _, n := range s.names {
		if t := findToken(f, n); canGive(t) && contains(varsOf(t, cmd, false), v) {
			out = t.Name
		}
	}
	return out
}

// chosen says which choice for dir, with `ocluso use` or by --only, made s
// give key in v. key "" looks for one whose key is gone.
func (s selection) chosen(f *store.File, dir, key, v string) *whichGot {
	made := usesIn(f, dir)
	for _, c := range made {
		if c.vars[v] && contains(s.must, c.to) && (c.to == key || key == "" && f.Get(c.to) == nil) {
			return &whichGot{Key: c.to, Why: "use", At: c.dir}
		}
	}
	for _, c := range onlyChoices(f, dir, made) {
		if c.vars[v] && c.to == key && contains(s.must, key) {
			for _, o := range f.Get(key).Only {
				if inFolders([]string{o}, dir) {
					return &whichGot{Key: key, Why: "only", At: o}
				}
			}
		}
	}
	return nil
}

// whichIn is the key cmd gets for v in dir, or nil. run: started with `ocluso
// run -- cmd`; else through its shim.
func whichIn(f *store.File, gate projectGate, env envGate, dir, cmd, v string, run bool) *whichGot {
	proj := gate.trusted()
	extra := contains(f.Settings.ExtraShims, cmd)
	refs := map[string]string{}
	var sel selection
	if run {
		sel = runKeys(f, proj, dir, cmd, nil)
		maps.Copy(refs, env.refs)
	} else {
		if extra && proj != nil {
			modes := modeVars(envDir(dir))
			proj = projectWithout(proj, f, cmd, func(v string) bool { return repoVarHazard(v, cmd, modes) != "" })
		}
		sel = shimKeys(f, proj, dir, cmd, nil)
		if extra {
			for r, t := range env.refs {
				if repoVarHazard(r, cmd, modeVars(filepath.Dir(env.from[r]))) == "" && f.Get(t) != nil {
					refs[r] = t
				}
			}
		}
	}
	name := sel.gives(f, cmd, v)
	got := sel.chosen(f, dir, name, v)
	if got == nil && name != "" {
		got = &whichGot{Key: name, Why: "everywhere"}
		t := f.Get(name)
		if elsewhere(t, dir) {
			got.Why = "only"
		}
		if proj != nil && (run || proj.AppliesTo(cmd)) {
			for _, n := range append([]string{proj.Env[v]}, proj.Tokens...) {
				if n != "" && findToken(f, n) == t {
					got.Why, got.At = "ocluso.toml", proj.Path
				}
			}
		}
	}
	// What an approved .env file refers to comes after, as in addEnvRefs.
	if len(refs) > 0 {
		sel := envKeys(f, dir, cmd, refs)
		if c := sel.chosen(f, dir, sel.gives(f, cmd, v), v); c != nil {
			got = c
		}
		if n := refs[v]; n != "" {
			got = &whichGot{Key: n, Why: "env", At: env.from[v]}
		}
	}
	if got != nil {
		switch t := f.Get(got.Key); {
		case t == nil:
			got.Status = "missing"
		case !elsewhere(t, dir):
			got.Status = "given"
		case t.Elsewhere == store.ElsewhereTouchID:
			got.Status = "touch-id"
		default:
			got.Status = "refused"
		}
	}
	return got
}

// alikeCommands groups the linked commands that must get the same keys, so that
// each group is looked up once: what shimKeys and whichIn ask about a command is
// which keys are linked to it, in which variables, whether the declaration is
// for it, and whether it runs other programs.
func alikeCommands(f *store.File, proj *project.Project) [][]string {
	var out [][]string
	at := map[string]int{}
	for _, c := range f.Commands() {
		_, runs := tools[c]
		like := fmt.Sprint(runs, contains(f.Settings.ExtraShims, c), proj != nil && proj.AppliesTo(c))
		for i, t := range f.Tokens {
			if contains(t.Commands, c) || len(t.CommandEnv[c]) > 0 {
				like += fmt.Sprint(";", i, contains(t.Commands, c), t.CommandEnv[c])
			}
		}
		i, ok := at[like]
		if !ok {
			i = len(out)
			at[like], out = i, append(out, nil)
		}
		out[i] = append(out[i], c)
	}
	return out
}

// whichFolder answers for one folder. bare leaves out the .env files in it:
// they are for that folder alone.
func (a *App) whichFolder(f *store.File, dir, v string, bare bool) *whichFolder {
	w := &whichFolder{Folder: dir, Gets: []*whichGot{}, KeptOut: []string{}}
	add := func(g *whichGot) *whichGot {
		for _, o := range w.Gets {
			if o.Key == g.Key && o.Why == g.Why && o.At == g.At && o.Status == g.Status {
				return o
			}
		}
		g.Commands = []string{}
		w.Gets = append(w.Gets, g)
		return g
	}
	// A file that can't be read gives nothing, as in a shim.
	gate, _ := a.lookupProject(dir)
	var env envGate
	if !bare {
		if g, err := a.lookupEnv(dir, nil); err == nil {
			env = g
		}
	}
	for _, alike := range alikeCommands(f, gate.trusted()) {
		if g := whichIn(f, gate, env, dir, alike[0], v, false); g != nil {
			g = add(g)
			g.Commands = append(g.Commands, alike...)
			sort.Strings(g.Commands)
		}
	}
	if gate.openMsg() == "" { // else `ocluso run` refuses to start anything
		if g := whichIn(f, gate, env, dir, "", v, true); g != nil {
			add(g).Run = true
		}
	}
	for _, t := range f.Tokens {
		if !canGive(t) || !contains(varsOf(t, "", true), v) {
			continue
		}
		if elsewhere(t, dir) {
			w.KeptOut = append(w.KeptOut, t.Name)
		}
	}
	if len(w.Gets) == 0 { // no command gets one by itself
		for _, t := range f.Tokens {
			if canGive(t) && len(t.Only) == 0 && contains(varsOf(t, "", false), v) {
				add(&whichGot{Key: t.Name, Why: "everywhere", Status: "given"}).ByName = true
			}
		}
	}
	return w
}

// projectFolders lists the folders ocluso knows and that still exist: seen in
// the log, or named by a choice, an approval or a project-only key. A git
// worktree counts as its repository. The home folder and those above it are no
// projects: they stand for any other folder.
func (a *App) projectFolders(f *store.File) ([]string, error) {
	u, err := a.findUses(f)
	if err != nil {
		return nil, err
	}
	set, home := map[string]bool{}, physical(config.Home())
	add := func(d string) {
		if !filepath.IsAbs(d) || gone(d) {
			return
		}
		if d = physical(d); repoRoot(d) != envRoot(d) {
			d = u.roots.of(d)
		}
		if !gone(d) && d != home && !strings.HasPrefix(home, strings.TrimSuffix(d, "/")+"/") {
			set[d] = true
		}
	}
	for d := range u.folders {
		add(d)
	}
	for d := range f.Settings.Repos {
		add(d)
	}
	for _, t := range f.Tokens {
		for _, d := range t.Only {
			add(d)
		}
	}
	// An approval can be for a folder inside a repository. findUses has warned
	// if the list can't be read.
	if tr, err := project.LoadTrust(config.TrustedProjects()); err == nil {
		for p := range tr.Projects {
			add(filepath.Dir(p))
		}
		for p := range tr.EnvFiles {
			add(filepath.Dir(p))
		}
	}
	return keys(set), nil
}

// cmdWhich shows which key each folder gets for a variable. Like `where`,
// agents may run it: it holds names, never values.
func (a *App) cmdWhich(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return usagef("usage: ocluso which VARIABLE [--json], e.g. ocluso which OPENAI_API_KEY")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	name := strings.TrimPrefix(p.pos[0], "$")
	if !store.ValidEnvName(name) {
		if t := f.Get(name); t != nil && len(t.AllNames()) > 0 {
			return usagef("%s is a key, not a variable. It is passed in $%s: ocluso which %s", t.Name, t.AllNames()[0], t.AllNames()[0])
		}
		return usagef("%s is not a variable name; ocluso map shows the variables of your keys", printable(p.pos[0]))
	}
	folders, err := a.projectFolders(f)
	if err != nil {
		return err
	}
	// The files' problems are for the commands that need them, not once per folder here.
	stderr := a.Stderr
	a.Stderr = io.Discard
	view := whichView{Variable: name, Keys: []whichKey{}, Folders: []*whichFolder{}, AnyOther: a.whichFolder(f, physical(config.Home()), name, true)}
	view.AnyOther.Folder = ""
	for _, d := range folders {
		view.Folders = append(view.Folders, a.whichFolder(f, d, name, false))
	}
	a.Stderr = stderr
	named := map[string]bool{}
	for _, w := range append([]*whichFolder{view.AnyOther}, view.Folders...) {
		for _, g := range w.Gets {
			named[g.Key] = true
		}
	}
	for _, t := range f.Tokens {
		if !named[t.Name] && !(canGive(t) && contains(varsOf(t, "", true), name)) {
			continue
		}
		k := whichKey{Name: t.Name, Commands: append([]string{}, t.Commands...), Only: t.Only}
		if len(t.Only) > 0 {
			k.Elsewhere = firstNonEmpty(t.Elsewhere, "never")
		}
		view.Keys = append(view.Keys, k)
	}
	sort.Slice(view.Keys, func(i, j int) bool { return view.Keys[i].Name < view.Keys[j].Name })
	if p.has("json") {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(view)
	}
	a.printWhich(f, view)
	return nil
}

func (a *App) printWhich(f *store.File, view whichView) {
	if len(view.Keys) == 0 {
		a.printf("No key gives $%s. The variables of your keys: ocluso map\n", view.Variable)
		return
	}
	verb := "give"
	if len(view.Keys) == 1 {
		verb = "gives"
	}
	a.printf("%s %s $%s.\n\n", plural(len(view.Keys), "key"), verb, view.Variable)
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 3, ' ', 0)
	row := func(label string, w *whichFolder) {
		if len(w.Gets) == 0 {
			fmt.Fprintf(tw, "%s\tnone\t\t\n", label)
		}
		for _, g := range w.Gets {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", label, displayName(g.Key), g.reason(), g.who())
			label = ""
		}
	}
	same := 0
	for _, w := range view.Folders {
		if reflect.DeepEqual(w.Gets, view.AnyOther.Gets) {
			same++
			continue
		}
		row(folderLabel(w.Folder), w)
	}
	row("Any other folder", view.AnyOther)
	tw.Flush()
	if same > 0 {
		a.printf("\n%s ocluso knows: same as any other.\n", plural(same, "more folder"))
	}
	for _, n := range view.AnyOther.KeptOut {
		t := f.Get(n)
		s := scopeText(t)
		if t.Elsewhere != store.ElsewhereTouchID {
			s += "; refused elsewhere"
		}
		a.printf("\n%s: %s\n", n, s)
	}
}

// reason is why a folder gets the key, for people.
func (g *whichGot) reason() string {
	s := map[string]string{
		"use":         "your choice (ocluso use)",
		"only":        "a project-only key (--only)",
		"env":         "its approved " + filepath.Base(g.At),
		"ocluso.toml": "its approved " + project.FileName,
		"everywhere":  "your key for every project",
	}[g.Why]
	switch g.Status {
	case "missing":
		return s + "; no longer stored, so nothing is given"
	case "refused":
		if g.Why == "only" {
			return "refused: a project-only key, for other folders"
		}
		return s + "; refused: a project-only key, for other folders"
	case "touch-id":
		if g.Why == "only" {
			return "a project-only key, for other folders: asks for Touch ID each time"
		}
		return s + "; asks for Touch ID each time: a project-only key, for other folders"
	}
	return s
}

// who says which commands get the key.
func (g *whichGot) who() string {
	parts := append([]string{}, g.Commands...)
	if g.Run {
		parts = append(parts, "ocluso run")
	}
	if g.ByName {
		parts = append(parts, "only ocluso run -t "+shellQuoteIf(g.Key))
	}
	return strings.Join(parts, ", ")
}

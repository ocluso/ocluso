package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// A repository's .ocluso.toml is a request, written by whoever wrote the
// repository. projectGate is the answer: the declaration found for a
// directory and whether the user has approved it on this machine.
type projectGate struct {
	proj  *project.Project // nil when the directory has no declaration
	state string           // project.TrustOK | TrustNone | TrustChanged
	ready *project.Project // proj in terms of the user's own tokens; set only if approved
	open  []string         // approved, but no token stands for it yet
	uses  map[string]string
	asked bool // the user said no to it just now
}

// trusted returns the declaration only if the user approved it as it stands.
// Injection code must use this, never g.proj.
func (g projectGate) trusted() *project.Project {
	if g.proj != nil && g.state == project.TrustOK {
		return g.ready
	}
	return nil
}

// resolveProject replaces each requested name by the user's token that stands
// for it. A name that another repository's approval brought in does not count.
func resolveProject(proj *project.Project, uses map[string]string, f *store.File) (*project.Project, []string) {
	p := *proj
	p.Tokens, p.Env, p.From = nil, map[string]string{}, nil
	open := map[string]bool{}
	local := func(n string) string {
		if t := f.Get(uses[n]); standsFor(t, proj.Key(), proj.From[n]) || t != nil && proj.From[n] == "" {
			return t.Name
		}
		t := findToken(f, n)
		if t != nil && t.Repo != "" && t.Repo != proj.Key() || t == nil && proj.From[n] != "" {
			open[n] = true
			return ""
		}
		return n
	}
	want := append([]string{}, proj.Tokens...)
	for n := range proj.From {
		want = append(want, n)
	}
	sort.Strings(want)
	for _, n := range want {
		l := local(n)
		if l == n {
			p.Tokens = append(p.Tokens, n)
		} else if l != "" {
			p.Env[store.DefaultEnvName(n)] = l
		}
	}
	for v, n := range proj.Env {
		if l := local(n); l != "" {
			p.Env[v] = l
		}
	}
	return &p, keys(open)
}

// openMsg says which approved keys are not set up, or "".
func (g projectGate) openMsg() string {
	if len(g.open) == 0 || g.state != project.TrustOK {
		return ""
	}
	return fmt.Sprintf("%s asks for %s, which is not set up on this machine yet. Finish with: ocluso trust", printable(g.proj.Path), displayNames(g.open))
}

// blocked reports a declaration that exists but is not approved.
func (g projectGate) blocked() bool { return g.proj != nil && g.state != project.TrustOK }

// lookupProject finds the declaration that applies to dir and its trust
// state. If the trust store cannot be read, nothing is trusted.
func (a *App) lookupProject(dir string) (projectGate, error) {
	proj, err := project.Find(dir)
	if err != nil || proj == nil {
		return projectGate{}, err
	}
	tr, terr := project.LoadTrust(config.TrustedProjects())
	if terr != nil {
		a.eprintf("ocluso: warning: cannot read the trusted-projects list (%v); treating %s as untrusted\n", terr, project.FileName)
		return projectGate{proj: proj, state: project.TrustNone}, nil
	}
	g := projectGate{proj: proj, state: tr.State(proj)}
	if g.state == project.TrustOK {
		f, err := a.load()
		if err != nil {
			return projectGate{}, err
		}
		g.uses = tr.Projects[proj.Key()].Uses
		g.ready, g.open = resolveProject(proj, g.uses, f)
	}
	return g, nil
}

// denyProject tells the user (or agent) that a declaration was ignored, and
// records it. Called only when the declaration would have applied.
func (a *App) denyProject(g projectGate, via, command, cwd string) {
	if g.asked { // the file is on the screen already
		a.eprintf("ocluso: not trusted, so %s goes on without %s. Later: ocluso trust\n", filepath.Base(firstWord(command)), displayNames(g.proj.TokenNames()))
	} else {
		a.eprintf("ocluso: %s\n", a.untrustedMsg(g))
	}
	a.audit(audit.Entry{Event: "denied", Via: via, Tokens: g.proj.TokenNames(), Command: command, Cwd: cwd,
		Result: "project file not trusted (" + g.state + ")"})
}

func (a *App) untrustedMsg(g projectGate) string {
	why := trustWhy(g.state)
	names := g.proj.TokenNames()
	requested := displayNames(names)
	fix := "Review and allow it: ocluso trust"
	if a.Agent {
		// The file's author chose these names, and this text goes into an
		// agent's context: name only tokens the user really has.
		f, _ := a.load()
		requested = requestedForAgent(f, names)
		fix = "Ask the user to run `ocluso trust` in " + project.Printable(filepath.Dir(g.proj.Path)) + " (agents cannot approve it)"
	}
	return fmt.Sprintf("%s %s, so the tokens it requests (%s) were NOT injected. %s",
		project.Printable(g.proj.Path), why, requested, fix)
}

// trustNow is for a person who typed a command in a folder whose file is not
// approved, or changed since: it shows the same review as `ocluso trust` and
// asks, so they need not stop, approve and type the command again. Agents,
// scripts and CI get the refusal as before. It reports whether the file is
// approved now, and whether the user was asked.
func (a *App) trustNow(g projectGate, cmd string) (trusted, asked bool) {
	if !g.blocked() || !a.atTerminal() || os.Getenv("CI") != "" {
		return false, false
	}
	a.eprintf("ocluso: %s gets the keys of this folder once you allow them.\n", cmd)
	err := a.trustRepo(g.proj.Path, false, cmd)
	var no exitError
	if err != nil && !errors.As(err, &no) { // a no is said by denyProject
		a.eprintf("ocluso: %v\n", err)
	}
	return err == nil, true
}

// requestedForAgent names the requested tokens that exist on this machine
// and only counts the rest.
func requestedForAgent(f *store.File, names []string) string {
	var known []string
	other := 0
	for _, n := range names {
		if f != nil && (f.Get(n) != nil || f.ByEnv(n) != nil) {
			known = append(known, n)
		} else {
			other++
		}
	}
	switch {
	case len(known) == 0 && other == 0:
		return "none"
	case len(known) == 0:
		return fmt.Sprintf("%d not stored on this machine", other)
	case other > 0:
		return fmt.Sprintf("%s, and %d not stored on this machine", strings.Join(known, ", "), other)
	}
	return strings.Join(known, ", ")
}

// displayNames joins names for display. Load has already checked that they
// are plain names; anything else is quoted rather than printed raw.
func displayNames(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = displayName(n)
	}
	return strings.Join(out, ", ")
}

func displayName(n string) string {
	if keyring.ValidateName(n) == nil {
		return n
	}
	return project.Quote(n)
}

func printable(s string) string { return project.Printable(s) }

// trustLine is the one-line trust status shown by `project show` and `check`.
func trustLine(g projectGate) string {
	switch g.state {
	case project.TrustOK:
		return "trusted on this machine"
	case project.TrustChanged:
		return "CHANGED since you trusted it: nothing it declares is injected until you run `ocluso trust` again"
	case project.TrustReplaced:
		return "REPLACED: this directory is not the one you trusted at this path; nothing is injected until you run `ocluso trust` again"
	}
	return "NOT TRUSTED: nothing it declares is injected until you run `ocluso trust`"
}

// describeKey prints one requested key, with its address in full.
func (a *App) describeKey(head string, k *repoKey, f *store.File) {
	a.printf("%s %s\n", head, k.what(f))
	if k.addr != "" {
		if k.old != "" {
			a.printf("             was  %s\n             now  %s\n", printable(k.old), k.addr)
		} else {
			a.printf("             %s\n", k.addr)
		}
	}
}

// describeRequest prints what a declaration asks for.
func (a *App) describeRequest(r *repoFile, f *store.File) {
	proj := r.proj
	a.printf("%s asks for:\n", printable(proj.Path))
	for _, n := range proj.TokenNames() {
		name := displayName(n)
		if r.state == project.TrustChanged && !contains(r.grant.Tokens, n) {
			name += " (new)" // what the change asks for
		}
		a.describeKey(fmt.Sprintf("  token    %-28s", name), r.keys[n], f)
	}
	envs := make([]string, 0, len(proj.Env))
	for e := range proj.Env {
		envs = append(envs, e)
	}
	sort.Strings(envs)
	for _, e := range envs {
		a.printf("  alias    $%s = %s\n", displayName(e), displayName(proj.Env[e]))
	}
	if len(proj.Commands) == 0 {
		a.printf("  for      EVERY shimmed command run in this directory tree, and `ocluso run -- CMD`\n")
	} else {
		a.printf("  for      %s (and `ocluso run -- CMD`) in this directory tree\n", displayNames(proj.Commands))
	}
}

// describeEnv prints what an env file refers to.
func (a *App) describeEnv(q *repoFile, f *store.File) {
	r := q.env
	a.printf("%s refers to:\n", printable(r.Path))
	for _, v := range q.sorted() {
		k := q.keys[v]
		a.describeKey(fmt.Sprintf("  $%-28s = token %-28s", v, displayName(firstNonEmpty(k.token, k.name))), k, f)
	}
	if file, err := dotenv.Load(firstNonEmpty(q.template, r.Path)); err == nil {
		for _, e := range file.Entries {
			if e.BadAddr {
				a.printf("  line %d is left to your app: %s\n", e.Line, e.Problem)
			}
		}
	}
	extra := ""
	if len(f.Settings.ExtraShims) > 0 && contains(defaultEnvFiles, filepath.Base(r.Path)) {
		extra = ", and for " + strings.Join(f.Settings.ExtraShims, ", ") + " (your `ocluso shims add` commands) started there"
	}
	how := "`ocluso run -- CMD` in this directory tree"
	if !contains(defaultEnvFiles, filepath.Base(r.Path)) {
		how = "`ocluso run --env-file` with this file"
	}
	a.printf("  for      %s%s\n", how, extra)
}

func (a *App) cmdTrust(in []string) error {
	p, err := parse(in, []spec{{"yes", "y", kBool}, {"list", "l", kBool}, {"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if p.has("list") {
		return a.trustList(p.has("json"))
	}
	if err := a.loosen("approving a repository's token requests"); err != nil {
		return err
	}
	if len(p.pos) > 1 {
		return usagef("usage: ocluso trust [DIR | FILE] [--yes] | trust --list")
	}
	dir := "."
	if len(p.pos) == 1 {
		dir = p.pos[0]
	}
	if done, err := a.trustConfig(p, dir); done {
		return err
	}
	return a.trustRepo(dir, p.has("yes"), "")
}

// trustRepo shows what the files at dir ask for and, once the user says yes
// (or yes was given), approves them: `ocluso trust`, and a shim that asks
// before it starts cmd (then the command goes on, so nothing says how to start).
func (a *App) trustRepo(dir string, yes bool, cmd string) error {
	pl, err := a.planRepo(dir, false, false)
	if err != nil {
		return err
	}
	if len(pl.files) == 0 {
		return fmt.Errorf("nothing to approve: no %s found in %s or its parents, and no ocluso:// references in the .env files there", project.FileName, printable(dir))
	}
	// Show only what still needs an answer.
	var ask []*repoFile
	for _, r := range pl.files {
		open, justPaste := r.open()
		if r.state == project.TrustOK && (!open || justPaste) {
			if cmd == "" {
				a.printf("%s is already trusted.\n", printable(r.path()))
			}
			continue
		}
		ask = append(ask, r)
	}
	if len(ask) > 0 {
		a.printAsk(pl, ask)
		a.printLink(pl.link)
		what := "this file"
		if len(ask) > 1 {
			what = "these files"
		}
		if !yes {
			if !a.stdinTTY() {
				return errors.New("trust asks for confirmation, so run it in a terminal (or pass --yes after reading the request above)")
			}
			if !a.confirm("Trust " + what + "?") {
				return exitError{exitErr, "Not trusted; nothing changed."}
			}
		} else {
			for _, r := range ask {
				for _, k := range r.keys {
					if d := danger(k.addr); d != "" && (k.action == actRead || k.action == actUpdate) {
						return fmt.Errorf("not trusted; nothing changed: %s %s. Approve it without --yes", k.addr, d)
					}
				}
			}
		}
		if err := a.approveRepo(pl, ask, !yes); err != nil {
			return err
		}
		if cmd != "" {
			a.printf("Trusted (undo: ocluso untrust%s). Going on with %s.\n\n", dirArg(dir), cmd)
		} else {
			a.printf("Trusted. Undo with: ocluso untrust%s\n", dirArg(dir))
		}
	}
	if len(pl.link) > 0 { // approved earlier counts too: the file said which commands
		if err := a.addShim(pl.link...); err != nil {
			return err
		}
		if cmd == "" {
			a.printReady(pl.link)
		}
	}
	for _, r := range ask {
		if r.env != nil && contains(defaultEnvFiles, filepath.Base(r.env.Path)) {
			a.printf("%s", otherModes(filepath.Dir(r.env.Path), r.env.Refs))
		}
	}
	if m := missingKeys(pl.files); len(m) > 0 {
		then := ""
		for _, r := range pl.files {
			for _, k := range r.keys {
				if k.token == "" && k.addr != "" {
					then = "; ocluso trust" // so that it takes the place of the address
				}
			}
		}
		a.printf("Still to add: ocluso add %s%s\n", strings.Join(m, "; ocluso add "), then)
	}
	return nil
}

// findRequests returns what can be approved at target: a folder's
// .ocluso.toml and env files, or just the file that was named.
func (a *App) findRequests(target string) (*project.Project, []*envRequest, error) {
	files, named := []string{}, false
	var proj *project.Project
	var err error
	if fi, serr := os.Lstat(target); serr == nil && !fi.IsDir() && filepath.Base(target) != project.FileName {
		if st, e := os.Stat(target); e != nil || !st.IsDir() { // not a symlink to a folder
			files, named = []string{target}, true
		}
	}
	if !named {
		if proj, err = project.Find(target); err != nil {
			return nil, nil, err
		}
		if filepath.Base(target) != project.FileName {
			files = envFilesAt(envDir(target))
		}
	}
	var envs []*envRequest
	for _, p := range files {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, nil, err
		}
		refs, err := dotenv.Refs(abs)
		if err != nil {
			if named || proj == nil && !errors.Is(err, dotenv.ErrNotFile) {
				return nil, nil, err
			}
			a.eprintf("ocluso: warning: %v (file ignored)\n", err)
			continue
		}
		if len(refs) > 0 {
			envs = append(envs, &envRequest{EnvFile: project.EnvFile{Path: abs, Refs: refs}, named: named})
		}
	}
	return proj, envs, nil
}

// describeChange says why an approval given before no longer counts.
func (a *App) describeChange(state string, g project.Grant) {
	switch state {
	case project.TrustChanged:
		what := displayNames(g.Tokens) + " for " + scopeOf(g.Commands)
		if len(g.From) > 0 {
			what += "; kept at " + refPairs(g.From)
		}
		if len(g.Refs) > 0 {
			what = refPairs(g.Refs)
		}
		a.printf("This file has changed since you trusted it on %s (then: %s).\n", g.TrustedAt.Local().Format("2006-01-02"), what)
	case project.TrustReplaced:
		a.printf("You trusted a file at this path on %s, but this is a different directory now. Check that it is the repository you expect.\n",
			g.TrustedAt.Local().Format("2006-01-02"))
	}
}

func refPairs(refs map[string]string) string {
	set := map[string]bool{}
	for v, t := range refs {
		if project.IsAddress(t) {
			set["$"+displayName(v)+" = "+printable(t)] = true
			continue
		}
		set["$"+displayName(v)+" = "+displayName(t)] = true
	}
	return strings.Join(keys(set), ", ")
}

func dirArg(dir string) string {
	if dir == "." {
		return ""
	}
	return " " + shellQuote(dir)
}

func scopeOf(commands []string) string {
	if len(commands) == 0 {
		return "every command"
	}
	return displayNames(commands)
}

func (a *App) cmdUntrust(in []string) error {
	if err := a.refuseAgent("changing which repositories are trusted"); err != nil {
		return err
	}
	p, err := parse(in, nil, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 1 {
		return usagef("usage: ocluso untrust [DIR | FILE]")
	}
	target := "."
	if len(p.pos) == 1 {
		target = p.pos[0]
	}
	// Accept a directory inside the project, or a file's own path (which may
	// be gone: a deleted repo's approval can still be removed).
	path := target
	if filepath.Base(target) != project.FileName {
		if proj, _ := project.Find(target); proj != nil {
			path = proj.Path
		} else {
			path = filepath.Join(target, project.FileName)
		}
	}
	var gone []string
	if err := project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error {
		if tr.RevokeEnv(target) { // one env file was named
			gone = append(gone, target)
			return nil
		}
		if tr.Revoke(path) {
			gone = append(gone, path)
		}
		if filepath.Base(target) != project.FileName {
			for _, e := range append(tr.EnvFilesIn(target), envFilesAt(envDir(target))...) {
				if tr.RevokeEnv(e) {
					gone = append(gone, e)
				}
			}
		}
		if len(gone) == 0 {
			return fmt.Errorf("%s is not in the trusted list (see `ocluso trust --list`)", printable(target))
		}
		return nil
	}); err != nil {
		return err
	}
	defer func() { a.noteEntries(gone) }()
	for _, g := range gone {
		a.audit(audit.Entry{Event: "untrust", Via: "cli", Cwd: filepath.Dir(g), Result: "removed trust for " + filepath.Base(g)})
		a.printf("No longer trusted: %s\n", printable(g))
	}
	return nil
}

// noteEntries says which entries an approval had brought in. They stay.
func (a *App) noteEntries(files []string) {
	f, err := a.load()
	if err != nil {
		return
	}
	for _, t := range f.Tokens {
		for _, g := range files {
			if t.Repo != "" && t.Repo == (&project.EnvFile{Path: g}).Key() {
				a.printf("  %s (%s) was added for it and stays. If nothing else needs it: ocluso rm %s\n", t.Name, printable(t.From), t.Name)
			}
		}
	}
}

func (a *App) trustList(asJSON bool) error {
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return fmt.Errorf("cannot read the trusted-projects list: %v", err)
	}
	type row struct {
		Path      string   `json:"path"`
		State     string   `json:"state"` // trusted | changed | missing
		TrustedAt string   `json:"trusted_at"`
		Tokens    []string `json:"tokens"`
		Commands  []string `json:"commands"`
		// Refs is set for an env file: variable -> token.
		Refs map[string]string `json:"refs,omitempty"`
		File bool              `json:"config_file,omitempty"`
		From map[string]string `json:"from,omitempty"` // token -> address, from .ocluso.toml
		// Approved, and still nothing arrives: no key has the name, or `ocluso trust` has to finish it.
		NotStored []string `json:"not_stored,omitempty"`
		NotSetUp  []string `json:"not_set_up,omitempty"`
		// For a .ocluso.toml changed since it was approved: what it asks for
		// now, so the request can be read before it is approved again.
		NowTokens   []string `json:"now_tokens,omitempty"`
		NowCommands []string `json:"now_commands,omitempty"`
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	rows := []row{}
	for path, g := range tr.Projects {
		r := row{Path: path, State: project.TrustOK, TrustedAt: g.TrustedAt.Format("2006-01-02T15:04:05Z"),
			Tokens: append([]string{}, g.Tokens...), Commands: append([]string{}, g.Commands...), From: g.From}
		if _, err := os.Lstat(path); err != nil {
			r.State = "missing"
		} else if proj, err := project.Load(path); err != nil {
			r.State = project.TrustChanged
		} else {
			r.State = tr.State(proj)
			if r.State == project.TrustOK {
				ready, open := resolveProject(proj, g.Uses, f)
				r.NotStored, r.NotSetUp = notStored(f, ready.TokenNames()), open
			} else {
				r.NowTokens, r.NowCommands = proj.TokenNames(), append([]string{}, proj.Commands...)
			}
		}
		rows = append(rows, r)
	}
	for path, g := range tr.EnvFiles {
		r := row{Path: path, State: project.TrustChanged, TrustedAt: g.TrustedAt.Format("2006-01-02T15:04:05Z"),
			Tokens: append([]string{}, g.Tokens...), Commands: []string{}, Refs: g.Refs}
		if _, err := os.Lstat(path); err != nil {
			r.State = "missing"
		} else if refs, err := dotenv.Refs(path); err == nil {
			e := &project.EnvFile{Path: path, Refs: refs}
			if r.State = tr.EnvState(e); r.State == project.TrustOK {
				ready, open := resolveRefs(refs, g.Uses, e.Key(), f)
				r.NotSetUp = keys(open)
				var names []string
				for _, t := range ready {
					names = append(names, t)
				}
				r.NotStored = notStored(f, names)
			}
		}
		rows = append(rows, r)
	}
	for path, g := range tr.Files {
		rows = append(rows, row{Path: path, State: a.fileStateNow(f, tr, path), TrustedAt: g.TrustedAt.Format("2006-01-02T15:04:05Z"),
			Tokens: g.Names(), Commands: append([]string{}, g.Commands...), File: true})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
	if asJSON {
		b, _ := json.MarshalIndent(rows, "", "  ")
		a.printf("%s\n", b)
		return nil
	}
	if len(rows) == 0 {
		a.printf("No trusted project files. Approve one with `ocluso trust` inside the repository.\n")
		return nil
	}
	for _, r := range rows {
		if r.File {
			a.printf("%s\n  %s since %s: %s for %s\n", printable(r.Path), r.State, r.TrustedAt[:10], displayNames(r.Tokens),
				firstNonEmpty(strings.Join(r.Commands, ", "), "ocluso run --file"))
			continue
		}
		if r.Refs != nil {
			a.printf("%s\n  %s since %s: %s\n", printable(r.Path), r.State, r.TrustedAt[:10], refPairs(r.Refs))
			continue
		}
		a.printf("%s\n  %s since %s: %s for %s\n", printable(r.Path), r.State, r.TrustedAt[:10], displayNames(r.Tokens), scopeOf(r.Commands))
		if len(r.From) > 0 {
			a.printf("  kept at: %s\n", refPairs(r.From))
		}
	}
	return nil
}

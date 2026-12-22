package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/conffile"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/runner"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Keys in config files other than .env. Some programs take a value from a
// variable by themselves; those files are "linked": ocluso sets the variable
// for that program in that folder. For every other file, `ocluso run --file`
// fills in ocluso:// references through a pipe.
//
// The file is a request either way (see project/configfile.go). Only what
// FileState calls approved may reach a program.

// Kinds of files. The first four are linked.
const (
	kindTfvars  = "tfvars"
	kindNpmrc   = "npmrc"
	kindYarnrc  = "yarnrc"
	kindCompose = "compose"
	kindEnv     = "env"
	kindFile    = "file"
)

// linkCommands get the variables of a linked file.
var linkCommands = map[string][]string{
	kindTfvars:  {"tofu", "terraform"},
	kindNpmrc:   {"npm", "npx"},
	kindYarnrc:  {"yarn"},
	kindCompose: {"docker", "docker-compose"},
}

var (
	composeRe   = regexp.MustCompile(`^(?:docker-)?compose(?:\.[A-Za-z0-9_-]+)*\.ya?ml$`)
	envNameRe   = regexp.MustCompile(`(?i)^\.env(?:\..*)?$|\.env$`)
	configExtRe = regexp.MustCompile(`(?i)\.(?:jsonc?|ya?ml|toml|xml|plist|csproj|props|targets|hcl|tf|tofu|tfvars|ini|cfg|conf|cnf|config|properties)$`)
	sectionRe   = regexp.MustCompile(`(?m)^[ \t]*\[[^\]\n]+\][ \t]*\r?$`)
	tfMarkRe    = regexp.MustCompile(`(?m)^[ \t]*# [A-Za-z_][A-Za-z0-9_-]* comes from ocluso as (TF_VAR_[A-Za-z_][A-Za-z0-9_]*)\b`)
	npmUseRe    = regexp.MustCompile(`^//[^=\s]+:_(?:authToken|auth|password)$`)
	onlyVarRe   = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?\?[^{}]*)?\}$`)
)

// configDoc is a config file as read once. What is checked and what is used
// is this copy.
type configDoc struct {
	path string // in its physical folder, so that a file has one name here
	kind string
	file *dotenv.File
	conf *conffile.File
	app  *App
	vars map[int]string // by line: the variable to prefer for a value, if the caller has one
}

// configKind tells what a file is, by its name or else by its content.
func configKind(path string, file *dotenv.File) string {
	base := filepath.Base(path)
	switch {
	case base == "terraform.tfvars" || strings.HasSuffix(base, ".auto.tfvars"):
		return kindTfvars
	case base == ".npmrc":
		return kindNpmrc
	case base == ".yarnrc.yml":
		return kindYarnrc
	case composeRe.MatchString(base):
		return kindCompose
	case envNameRe.MatchString(base):
		return kindEnv
	case configExtRe.MatchString(base) || conffile.FormatOf(path, file.Src) != conffile.Text || sectionRe.MatchString(file.Src):
		return kindFile
	}
	for _, e := range file.Entries {
		if e.Var != "" && !e.BadRef {
			return kindEnv // what `--env-file` and `convert` always took
		}
	}
	return kindFile
}

func (a *App) loadConfig(path string) (*configDoc, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	abs = filepath.Join(physical(filepath.Dir(abs)), filepath.Base(abs))
	file, err := dotenv.Load(abs)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("there is no file %s", printable(path))
	}
	if err != nil {
		return nil, err
	}
	return a.newConfigDoc(abs, file)
}

func (a *App) newConfigDoc(abs string, file *dotenv.File) (*configDoc, error) {
	d := &configDoc{path: abs, kind: configKind(abs, file), file: file, app: a}
	format := conffile.FormatOf(abs, file.Src)
	if d.kind == kindEnv {
		format = conffile.Text
	}
	var err error
	if d.conf, err = conffile.Parse(format, file.Src); err != nil {
		return nil, fmt.Errorf("%s can't be read: %w", printable(abs), err)
	}
	return d, nil
}

// asks returns the variables a linked file takes its keys from.
// near says which token a variable already has in a file beside this one.
func (d *configDoc) asks(f *store.File) (vars []string, near map[string]string) {
	set := map[string]bool{}
	near = map[string]string{}
	if d.kind == kindTfvars {
		for _, m := range tfMarkRe.FindAllStringSubmatch(d.file.Src, -1) {
			set[m[1]] = true
		}
	}
	if d.kind == kindCompose { // one that another file of this project is linked to
		if tr, err := project.LoadTrust(config.TrustedProjects()); err == nil {
			for p, g := range tr.Files {
				if !strings.HasPrefix(filepath.Dir(d.path)+"/", filepath.Dir(p)+"/") || p == d.path || configKind(p, &dotenv.File{}) != kindCompose {
					continue
				}
				for v, t := range g.Env {
					if l, _ := d.uses(map[string]string{v: t}); len(l) > 0 {
						set[v], near[v] = true, t
					}
				}
			}
		}
	}
	for _, v := range d.conf.Values {
		text := v.Text
		switch d.kind {
		case kindNpmrc:
			if !npmUseRe.MatchString(v.Path) {
				continue
			}
		case kindYarnrc:
			if v.Key != "npmAuthToken" && v.Key != "npmAuthIdent" {
				continue
			}
		case kindCompose:
			if _, ok := composeSecretFrom(d, v); ok {
				text = "${" + v.Text + "}"
				break
			}
			_, _, val, ok := composeEntry(v)
			if !ok {
				continue
			}
			text = val
		default:
			continue
		}
		if m := onlyVarRe.FindStringSubmatch(text); m != nil && (d.kind != kindCompose || secretVar(m[1]) || f.Get(m[1]) != nil) {
			set[m[1]] = true
		}
	}
	for _, v := range keys(set) {
		if !project.UnsafeVar(v) {
			vars = append(vars, v)
		}
	}
	return vars, near
}

// composeEntry splits an environment entry of a Compose service, written as
// "KEY: value" or "- KEY=value".
func composeEntry(v conffile.Value) (service, key, val string, ok bool) {
	rest, ok := strings.CutPrefix(v.Path, "services.")
	if !ok {
		return "", "", "", false
	}
	if s, ok := strings.CutSuffix(rest, ".environment[]"); ok {
		k, val, has := strings.Cut(v.Text, "=")
		return s, k, val, has && store.ValidEnvName(k)
	}
	i := strings.LastIndex(rest, ".environment.")
	if i < 0 || !store.ValidEnvName(rest[i+len(".environment."):]) {
		return "", "", "", false
	}
	return rest[:i], rest[i+len(".environment."):], v.Text, true
}

// uses returns every line that names one of vars, with its place, and which of
// them the file really fills in. A line without a $ counts too: in a Compose
// file, "- NAME" hands the variable to a container, and so does every line that
// names a secret made from it. In a package manager's settings every line
// counts: a registry, proxy or plugin decides who gets the key.
func (d *configDoc) uses(vars map[string]string) (lines []string, found map[string]bool) {
	found = map[string]bool{}
	place := map[int]string{}
	var secrets []*regexp.Regexp
	for _, v := range d.conf.Values {
		place[v.Line] = v.Path
		if name, ok := composeSecretFrom(d, v); ok && vars[v.Text] != "" {
			secrets = append(secrets, regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])`+regexp.QuoteMeta(name)+`(?:[^A-Za-z0-9_.-]|$)`))
		}
	}
	res := map[string]*regexp.Regexp{}
	for v := range vars {
		res[v] = regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(v) + `(?:[^A-Za-z0-9_]|$)`)
	}
	for i, l := range strings.Split(d.file.Src, "\n") {
		l = strings.TrimSpace(l)
		hit := false
		for _, re := range secrets {
			hit = hit || re.MatchString(l)
		}
		for v := range vars {
			if !strings.Contains(l, v) {
				continue
			}
			for _, m := range res[v].FindAllStringSubmatch(l, -1) {
				hit = true
				found[v] = found[v] || m[1] == "$" || m[1] == "{" || d.kind == kindCompose
			}
		}
		if hit || l != "" && (d.kind == kindNpmrc || d.kind == kindYarnrc) {
			lines = append(lines, place[i+1]+"\t"+l)
		}
	}
	return lines, found
}

// composeSecretFrom tells whether v is the source of a Compose secret, as
// "secrets: NAME: environment: VAR", and returns NAME.
func composeSecretFrom(d *configDoc, v conffile.Value) (string, bool) {
	rest, ok := strings.CutPrefix(v.Path, "secrets.")
	if d.kind != kindCompose || !ok {
		return "", false
	}
	name, ok := strings.CutSuffix(rest, ".environment")
	return name, ok && name != "" && store.ValidEnvName(v.Text)
}

// request works out what the file asks for. Variables keep the tokens the user
// approved for them before; all adds those the file has besides.
func (d *configDoc) request(f *store.File, g project.FileGrant, all bool) (*project.ConfigFile, error) {
	c := &project.ConfigFile{Path: d.path, Env: map[string]string{}}
	var err error
	if c.Refs, err = d.conf.Refs(); err != nil {
		return nil, fmt.Errorf("%s: %w", printable(d.path), err)
	}
	if len(c.Refs) > 0 && d.file.Link {
		return nil, fmt.Errorf("%s is a symlink, and ocluso:// references only count in a regular file; name the real one", printable(d.path))
	}
	for v, t := range g.Env {
		c.Env[v] = t
	}
	if all {
		vars, near := d.asks(f)
		for _, v := range vars {
			if c.Env[v] == "" {
				c.Env[v] = firstNonEmpty(near[v], d.suggest(f, v))
			}
		}
	}
	if d.kind != kindTfvars {
		var found map[string]bool
		c.Uses, found = d.uses(c.Env)
		for v := range c.Env {
			if !found[v] {
				delete(c.Env, v)
			}
		}
	}
	if len(c.Env) == 0 {
		c.Uses = nil
	} else {
		c.Commands = linkCommands[d.kind]
	}
	return c, nil
}

// suggest names the token for a variable nobody linked yet: the one convert
// made for this folder, or else the user's own of that name. Never an entry
// that another repository's approval brought in.
func (d *configDoc) suggest(f *store.File, v string) string {
	name := v
	if n, ok := strings.CutPrefix(v, "TF_VAR_"); ok {
		name = envStyle(n)
	}
	here := folderName(filepath.Dir(d.path), name)
	if t := f.Get(here); t != nil && t.Repo == "" {
		return here
	}
	t, err := d.app.tokenFor(f, name, d.path)
	if t == nil && err == nil {
		if t = f.ByEnv(name); t == nil {
			return name
		}
		_, err = d.app.mayUse(t, d.path)
	}
	if err != nil || t.AWSProfile != "" || t.Kube != nil || t.KeyFile != nil {
		return here
	}
	return t.Name
}

// mayUse refuses an entry that was made for another repository's address. It
// counts for its own repository, through the .ocluso.toml approved for this
// folder (returned if it has an approved one).
func (a *App) mayUse(t *store.Token, path string) (*projectGate, error) {
	mine, gate := (&project.ConfigFile{Path: path}).Key(), (*projectGate)(nil)
	if g, err := a.lookupProject(filepath.Dir(path)); err == nil && g.trusted() != nil {
		gate, mine = &g, g.proj.Key()
	}
	if t != nil && t.Repo != "" && t.Repo != mine {
		return gate, fmt.Errorf("%s was added for %s, not for %s. Store a key of your own under another name and use that name in the file", t.Name, printable(tilde(filepath.Dir(t.Repo))), printable(path))
	}
	return gate, nil
}

// tokenFor returns the user's token for a name in the config file at path, or
// nil if there is none. The .ocluso.toml approved for this folder may already
// say which one that is.
func (a *App) tokenFor(f *store.File, name, path string) (*store.Token, error) {
	t := f.Get(name)
	g, err := a.mayUse(t, path)
	if g != nil && contains(g.proj.TokenNames(), name) {
		if u := f.Get(g.uses[name]); u != nil && (u.Repo == "" || u.Repo == g.proj.Key()) {
			return u, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

// needsLink reports whether this use of a program reads the linked file, so
// that a dev server doesn't get a registry's key. yarn reads it every time and
// stops if the variable is missing, and so does Compose, also to build or stop.
func needsLink(kind, cmd string, args []string) bool {
	switch {
	case kind == kindNpmrc:
		return installs(cmd, args) // all but running the project's own scripts
	case kind == kindCompose && cmd == "docker":
		return contains(args, "compose") || contains(args, "stack")
	}
	return true
}

// ownProject returns a file between here and the linked file's folder that
// makes here a project of its own: its program then reads that one, whose
// addresses nobody approved.
func ownProject(kind, here, dir string) string {
	for d := here; d != dir && d != filepath.Dir(d); d = filepath.Dir(d) {
		entries, err := os.ReadDir(d)
		if err != nil {
			return d
		}
		for _, e := range entries {
			n := e.Name()
			own := false
			switch kind {
			case kindNpmrc:
				own = n == ".npmrc" || n == "package-lock.json" || n == "npm-shrinkwrap.json" || n == "package.json" && !inWorkspace(dir, d)
			case kindYarnrc:
				own = n == ".yarnrc.yml" || n == "yarn.lock"
			case kindCompose:
				own = composeRe.MatchString(n)
			}
			if own {
				return filepath.Join(d, n)
			}
		}
	}
	return ""
}

// inWorkspace reports whether root's package.json lists the package in dir.
func inWorkspace(root, dir string) bool {
	b, ok := readSmall(filepath.Join(root, "package.json"))
	var p struct{ Workspaces json.RawMessage }
	if !ok || json.Unmarshal(b, &p) != nil {
		return false
	}
	var list []string
	var long struct{ Packages []string }
	if json.Unmarshal(p.Workspaces, &list) != nil && json.Unmarshal(p.Workspaces, &long) == nil {
		list = long.Packages
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil {
		return false
	}
	for _, w := range list {
		w = strings.TrimSuffix(strings.TrimPrefix(w, "./"), "/")
		if before, _, deep := strings.Cut(w, "**"); deep && strings.HasPrefix(rel, before) {
			return true
		}
		if ok, _ := filepath.Match(w, rel); ok {
			return true
		}
	}
	return false
}

// addLinks adds the variables that linked files around here need for cmd (""
// = `ocluso run`, with any command) to g, as if an approved env file had them.
// They win over .env: the user linked them to this program.
func (a *App) addLinks(f *store.File, g *envGate, cmd string, args []string, via, command string) bool {
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil || len(tr.Files) == 0 {
		return false // a damaged list was reported already, and nothing is approved
	}
	var paths []string
	for p, fg := range tr.Files {
		if len(fg.Env) > 0 && (cmd == "" || contains(fg.Commands, cmd)) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	decided := map[string]bool{}
	tool, targs := cmd, args
	if tool == "" && len(args) > 0 { // `ocluso run -- npm ...`
		tool, targs = filepath.Base(args[0]), args[1:]
	}
	noted := map[string]bool{}
	skip := func(fg project.FileGrant, why string) {
		for v := range fg.Env {
			g.drop = append(g.drop, v)
		}
		if !noted[why] {
			noted[why] = true
			a.eprintf("ocluso: %s not set: %s\n", strings.Join(dollars(fg.Env), ", "), why)
		}
	}
	// The folder the program works in: npm --prefix other, tofu -chdir=other.
	here, unsure := workDir(tool, targs)
	if tool == "npm" || tool == "npx" {
		for _, w := range targs {
			n, _, _ := strings.Cut(strings.TrimLeft(w, "-"), "=")
			if w == "--" {
				break
			}
			if strings.HasPrefix(w, "-") && len(n) >= 5 && (strings.HasPrefix("userconfig", n) || strings.HasPrefix("globalconfig", n)) {
				unsure = "other npm settings (" + printable(w) + ") decide where it connects to"
			}
		}
	}
	if here != physical(".") {
		for _, p := range paths { // an outer run may have set these for another folder
			for v := range tr.Files[p].Env {
				g.drop = append(g.drop, v)
			}
		}
	}
	// As for .env: outside a git repository only the folder itself counts. An
	// archive unpacked below a linked folder is somebody else's code.
	top := envRoot(here)
	if _, err := os.Lstat(filepath.Join(top, ".git")); err != nil {
		top = here
	}
	for d := here; len(paths) > 0; d = filepath.Dir(d) {
		for _, p := range paths {
			kind := configKind(p, &dotenv.File{})
			if filepath.Dir(p) != d || kind == kindTfvars && d != here || cmd != "" && !needsLink(kind, cmd, args) { // tofu reads it only in its own folder
				continue
			}
			fg := tr.Files[p]
			if unsure != "" {
				skip(fg, unsure)
				continue
			}
			if n := ownProject(kind, here, d); n != "" {
				if cmd != "" {
					skip(fg, printable(n)+" is closer than "+printable(p))
				}
				continue
			}
			if kind == kindCompose && contains(fg.Commands, tool) {
				if why := a.composeOK(tr, p, fg, targs); why != "" {
					skip(fg, why)
					continue
				}
			}
			c := &project.ConfigFile{Path: p, Env: fg.Env, Commands: fg.Commands}
			doc, err := (*configDoc)(nil), error(nil)
			if _, serr := os.Lstat(p); serr == nil || kind != kindTfvars {
				if errors.Is(serr, os.ErrNotExist) {
					continue
				}
				if doc, err = a.loadConfig(p); err == nil {
					c, err = doc.request(f, fg, false)
				}
			}
			if err != nil {
				a.eprintf("ocluso: warning: %v, so %s is not set\n", err, strings.Join(dollars(fg.Env), ", "))
				continue
			}
			if state := tr.FileState(c); state != project.TrustOK {
				a.denyFile(p, state, fg.Names(), via, command)
				continue
			}
			for v, t := range c.Env {
				if decided[v] {
					continue
				}
				if _, err := a.mayUse(f.Get(t), p); err != nil {
					a.eprintf("ocluso: $%s not set: %v\n", v, err)
					continue
				}
				decided[v] = true
				g.links = append(g.links, t)
				delete(g.open, v)
				if g.refs == nil {
					g.refs = map[string]string{}
				}
				if g.from == nil {
					g.from = map[string]string{}
				}
				if g.sets == nil {
					g.sets = map[string]bool{}
				}
				g.refs[v], g.from[v], g.sets[v] = t, p, true
			}
		}
		if d == top || d == filepath.Dir(d) { // a repository inside this one is somebody else's code
			break
		}
	}
	if cwd := physical("."); here != cwd && len(decided) == 0 {
		for _, p := range paths {
			if filepath.Dir(p) == cwd && contains(tr.Files[p].Commands, tool) && (cmd == "" || needsLink(configKind(p, &dotenv.File{}), cmd, args)) {
				skip(tr.Files[p], tool+" works in "+printable(tilde(here))+", and this key is for "+printable(tilde(cwd)))
			}
		}
	}
	return len(decided) > 0
}

func dollars(m map[string]string) []string {
	out := []string{}
	for v := range m {
		out = append(out, "$"+displayName(v))
	}
	sort.Strings(out)
	return out
}

// denyFile tells the user (or agent) that a file's keys were not used.
func (a *App) denyFile(path, state string, names []string, via, command string) {
	shownNames, fix := displayNames(names), "Review and allow it: ocluso trust "+shellQuote(path)
	if a.Agent {
		f, _ := a.load()
		shownNames = requestedForAgent(f, names)
		fix = "Ask the user to run `ocluso trust " + printable(path) + "` (agents cannot approve it)"
	}
	a.eprintf("ocluso: %s %s, so the tokens it asks for (%s) were NOT used. %s\n", printable(path), trustWhy(state), shownNames, printable(fix))
	a.audit(audit.Entry{Event: "denied", Via: via, Tokens: names, Command: command, Result: "config file not trusted (" + state + ")"})
}

// --- ocluso run --file ----------------------------------------------------------

// filledFiles are config files ready to be handed to a command.
type filledFiles struct {
	argv    []string
	env     map[string]string
	pipes   []*runner.Pipe
	paths   []string
	names   []string
	secrets []redact.Secret
}

// checkFileArgs reads --file [VAR=]FILE options.
func checkFileArgs(specs, argv []string) (vars, files []string, err error) {
	bare := 0
	for _, s := range specs {
		v, path, ok := strings.Cut(s, "=")
		if !ok || !store.ValidEnvName(v) {
			v, path = "", s
			bare++
		}
		if path == "" {
			return nil, nil, usagef("--file expects FILE or VAR=FILE")
		}
		if v != "" && contains(vars, v) {
			return nil, nil, usagef("--file sets $%s twice", v)
		}
		vars, files = append(vars, v), append(files, path)
	}
	marks := 0
	for _, x := range argv {
		marks += strings.Count(x, "{}")
	}
	switch {
	case bare > 1:
		return nil, nil, usagef("only one --file can stand for {}; give the others a variable: --file VAR=FILE")
	case bare == 1 && marks == 0:
		return nil, nil, usagef("put {} where the command takes the file, e.g. ocluso run --file config.yml -- app --config {}\n  (or --file VAR=FILE, for a program that looks for the path in $VAR)")
	case bare == 1 && marks > 1:
		return nil, nil, usagef("the file can be read only once, so use {} once")
	}
	return vars, files, nil
}

// fillFiles fills in the references of approved files. Nothing is started if
// a file is not approved or a key can't be read.
func (a *App) fillFiles(f *store.File, specs, argv []string) (*filledFiles, error) {
	out := &filledFiles{argv: argv, env: map[string]string{}}
	if len(specs) == 0 {
		return out, nil
	}
	vars, files, err := checkFileArgs(specs, argv)
	if err != nil {
		return nil, err
	}
	stop := func(err error) (*filledFiles, error) { return nil, fmt.Errorf("not run: %w", err) }
	tr := a.loadTrust("config files")
	var docs []*configDoc
	want := map[string]bool{}
	names := map[string]string{} // name in a file -> the user's token
	for _, path := range files {
		d, err := a.loadConfig(path)
		if err != nil {
			return stop(err)
		}
		refs, err := d.conf.Refs()
		if err != nil {
			return stop(fmt.Errorf("%s: %w", printable(path), err))
		}
		if len(refs) == 0 {
			return stop(fmt.Errorf("%s has no ocluso:// references. Put ocluso://NAME where a key belongs, or start the program without --file", printable(path)))
		}
		state, asked := "", []string{}
		if d.kind == kindEnv {
			r, err := d.file.Refs()
			if err != nil {
				return stop(err)
			}
			for _, t := range r {
				if strings.Contains(t, "://") {
					return stop(fmt.Errorf("%s says where a key is kept (%s), which --file can't fill in; use --env-file", printable(path), "manager://..."))
				}
			}
			req := &project.EnvFile{Path: d.path, Refs: r}
			state, asked = tr.EnvState(req), req.Names()
			for v, t := range r {
				if u := tr.EnvFiles[req.Key()].Uses[v]; u != "" && state == project.TrustOK {
					if names[t] != "" && names[t] != u {
						return stop(fmt.Errorf("%s stands for two different keys in these files", t))
					}
					names[t] = u
				}
			}
			for _, t := range refs {
				if !contains(asked, t) { // on a line that a later one overrides, so not in the approval
					return stop(fmt.Errorf("%s sets a variable with a reference more than once; keep one line", printable(path)))
				}
			}
		} else {
			c, err := d.request(f, tr.Files[(&project.ConfigFile{Path: d.path}).Key()], false)
			if err != nil {
				return stop(err)
			}
			state, asked = tr.FileState(c), c.Names()
		}
		if state != project.TrustOK {
			a.denyFile(d.path, state, asked, "run", strings.Join(argv, " "))
			return nil, exitError{exitErr, "ocluso: the command was not run"}
		}
		for _, t := range refs {
			want[t] = true
			if names[t] != "" {
				continue
			}
			own, err := a.tokenFor(f, t, d.path)
			if err != nil {
				return stop(err)
			}
			if names[t] = t; own != nil {
				names[t] = own.Name
			}
		}
		docs = append(docs, d)
	}
	values, err := a.fileValues(f, keys(want), names, files[0])
	if err != nil {
		return stop(err)
	}
	var data [][]byte
	plain := map[string]string{}
	for n, v := range values {
		plain[n] = v.value
		out.secrets = append(out.secrets, redact.Secret{Name: v.token, Value: v.value})
		if !contains(out.names, v.token) {
			out.names = append(out.names, v.token)
		}
	}
	sort.Strings(out.names)
	for i, d := range docs {
		text, forms, err := d.conf.Fill(plain)
		if err != nil {
			return stop(fmt.Errorf("%s: %w", printable(files[i]), err))
		}
		for n, l := range forms {
			for _, s := range l {
				if s != plain[n] { // a value with quotes in it looks different in the file
					out.secrets = append(out.secrets, redact.Secret{Name: values[n].token, Value: s})
				}
			}
		}
		data = append(data, []byte(text))
	}
	if out.pipes, err = runner.NewPipes(data...); err != nil {
		return stop(err)
	}
	out.argv = append([]string{}, argv...)
	for i, p := range out.pipes {
		out.paths = append(out.paths, printable(files[i]))
		if vars[i] != "" {
			out.env[vars[i]] = p.Path()
			continue
		}
		for j := range out.argv {
			out.argv[j] = strings.Replace(out.argv[j], "{}", p.Path(), 1)
		}
	}
	return out, nil
}

type fileValue struct{ token, value string }

// fileValues reads the keys for the names in a file; own says which of the
// user's tokens each stands for. `ocluso use` counts here too: the usual key
// must not step in for the one chosen for this folder.
func (a *App) fileValues(f *store.File, names []string, own map[string]string, file string) (map[string]fileValue, error) {
	if err := policyBroken(); err != nil {
		return nil, err
	}
	if err := a.sameConfig(); err != nil {
		return nil, err
	}
	kr, err := a.keyring()
	if err != nil {
		return nil, err
	}
	out := map[string]fileValue{}
	var missing []string
	choices := usesIn(f, ".")
	for _, n := range names {
		use := own[n]
		mine := []string{n, use}
		if t := f.Get(use); t != nil {
			mine = append(mine, t.AllNames()...)
		}
		for _, c := range choices {
			for _, v := range mine {
				if c.vars[v] || c.from == n {
					use = c.to
				}
			}
		}
		t := f.Get(use)
		if t == nil {
			missing = append(missing, use)
			continue
		}
		if why := a.barred(t); why != "" {
			a.audit(audit.Entry{Event: "denied", Via: "cli", Tokens: []string{t.Name}, Command: cmdline(), Result: why})
			return nil, fmt.Errorf("token %s is %s; ask the user to run this command", t.Name, why)
		}
		if err := notPlain(t); err != nil {
			return nil, err
		}
		if t.AWSProfile != "" {
			return nil, fmt.Errorf("%s is an AWS profile, which can't fill one value; use `ocluso run -t %s`", t.Name, t.Name)
		}
		if shortLived(f, t) {
			return nil, fmt.Errorf("%s is short-lived, which can't fill one value in a file", t.Name)
		}
		if wantsStandIn(t) {
			return nil, fmt.Errorf("programs only get a stand-in for %s, and a file would give them the real key. Take it out of the file: the program finds the stand-in in its usual variable with `ocluso run -t %s`", t.Name, t.Name)
		}
		v := a.held(t)
		if v == "" {
			if v, err = kr.Fetch(t.Name); err != nil {
				return nil, firstErr(approvalErr(err), fmt.Errorf("cannot read %s from %s: %v", t.Name, storeLabel(kr.StoreName(t.Name)), err))
			}
		}
		if policyNeeds(t, v) {
			return nil, copyRefused(t, v)
		}
		if v == "" || dotenv.IsRef(v) {
			return nil, fmt.Errorf("%s holds no key; store it again: ocluso rotate %s", t.Name, t.Name)
		}
		out[n] = fileValue{t.Name, v}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%s refers to %s not stored on this machine: %s\n  Add it: ocluso add %s", printable(file),
			plural(len(missing), "key"), strings.Join(missing, ", "), strings.Join(missing, "; ocluso add "))
	}
	return out, nil
}

// keepStandIns refuses files that hold a key the command may only use through
// a stand-in, also under another name. all = --stand-in without a name.
func (r *filledFiles) keepStandIns(res *resolved, all bool) error {
	if len(r.pipes) == 0 {
		return nil
	}
	if all {
		return errors.New("--stand-in is for keys in variables, and --file gives the command the real ones. Name the key that needs a stand-in: --stand-in=NAME")
	}
	through := strings.Split(res.env[standInEnv], ",")
	for _, s := range res.secrets {
		if !res.standIn || !contains(through, s.Name) {
			continue
		}
		for _, x := range r.secrets {
			if strings.Contains(x.Value, s.Value) {
				return fmt.Errorf("the command gets a stand-in for %s, but the file would give it the same key as %s", s.Name, x.Name)
			}
		}
	}
	return nil
}

// explain says what may have gone wrong with a file that was really a pipe.
func (r *filledFiles) explain(a *App, code int) {
	for i, p := range r.pipes {
		switch {
		case p.Unread == len(p.Data):
			a.eprintf("ocluso: the command did not read %s, so it ran WITHOUT those settings and keys. It may want a real file, or not look at that option or variable.\n", r.paths[i])
		case p.Unread > 0:
			a.eprintf("ocluso: the command stopped reading %s halfway.\n", r.paths[i])
		case code > 0 && code < 128:
			a.eprintf("ocluso: note: the command failed. If it complained about %s: it got it as a pipe, which can be read once, has no file extension and can't be changed.\n", r.paths[i])
		}
	}
}

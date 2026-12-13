package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
	"golang.org/x/term"
)

// What a repository asks for, and what saying yes to it does. A file may name
// keys, or say where the team keeps them (op://Engineering/Stripe/test key).
// An address is never used as it stands: on approval it becomes an entry in
// the user's own store, and the approval remembers which entry stands for what.

// repoKey is one key a repository asks for.
type repoKey struct {
	name   string // the name it asks for
	addr   string // where the repository says it is kept; "" = it doesn't say
	old    string // with actUpdate: the address approved before
	ref    string // addr with the user's own account, if that is known
	action int
	token  string // the user's token that is used, once there is one
	file   string // trust key of the file that asks
	dir    string
	value  string // typed or read, on its way into the store
	failed error  // why it could not be read
}

const (
	actHave   = iota // an entry exists already
	actYours         // the user has a key of that name: it beats the address
	actRead          // becomes an entry that points at addr
	actUpdate        // the entry made for this file points at old
	actPaste         // nobody knows: the user has to type it
)

// repoFile is one file that asks.
type repoFile struct {
	proj  *project.Project
	env   *envRequest
	state string
	grant project.Grant
	keys  map[string]*repoKey // by token name (.ocluso.toml) or variable (env file)

	// Joining a repository can also fill in the empty secrets of a .env that
	// is the user's own, or create it from the template.
	text     *dotenv.File
	template string
	fill     map[int]*repoKey
}

func (r *repoFile) path() string {
	if r.proj != nil {
		return r.proj.Path
	}
	return r.env.Path
}

func (r *repoFile) sorted() []string {
	set := map[string]bool{}
	for k := range r.keys {
		set[k] = true
	}
	return keys(set)
}

// open reports whether something is left to do for an approved file.
// justPaste: only keys the user has to type.
func (r *repoFile) open() (open, justPaste bool) {
	justPaste = true
	for slot, k := range r.keys {
		if k.action == actPaste {
			open = true
		} else if k.action > actYours || k.addr != "" && r.grant.Uses[slot] != k.token {
			open, justPaste = true, false
		}
	}
	return open, open && justPaste
}

type repoPlan struct {
	files []*repoFile
	keys  []*repoKey
	f     *store.File
	tr    *project.Trust
	shim  string
	link  []string // commands a .ocluso.toml names that don't go through ocluso yet
	start string
	dir   string
	byID  map[string]*repoKey
}

// planRepo works out what the files at target ask for. It reads no stored
// value, starts nothing but git and asks nothing. join also looks at the template
// and at empty secrets; anyTemplate takes one that has no references too.
func (a *App) planRepo(target string, join, anyTemplate bool) (*repoPlan, error) {
	proj, envs, err := a.findRequests(target)
	if err != nil {
		return nil, err
	}
	pl := &repoPlan{byID: map[string]*repoKey{}}
	if pl.tr, err = project.LoadTrust(config.TrustedProjects()); err != nil {
		return nil, fmt.Errorf("cannot read the trusted-projects list: %v (fix or delete %s)", err, config.TrustedProjects())
	}
	if pl.f, err = a.load(); err != nil {
		return nil, err
	}
	if proj != nil {
		r := &repoFile{proj: proj, state: pl.tr.State(proj), grant: pl.tr.Projects[proj.Key()], keys: map[string]*repoKey{}}
		for _, n := range proj.TokenNames() {
			r.keys[n] = pl.key(r, n, n, proj.From[n])
		}
		pl.files = append(pl.files, r)
	}
	if proj != nil {
		pl.link = unlinkedCommands(pl.f, proj.Commands)
	}
	addEnv := func(e *envRequest) *repoFile {
		r := &repoFile{env: e, state: pl.tr.EnvState(&e.EnvFile), grant: pl.tr.EnvFiles[e.Key()], keys: map[string]*repoKey{}}
		vars := map[string]bool{}
		for v := range e.Refs {
			vars[v] = true
		}
		for _, v := range keys(vars) {
			name, addr := e.Refs[v], ""
			if project.IsAddress(name) {
				name, addr = v, name
			} else if t := pl.f.Get(name); proj != nil && (t == nil || t.Repo != "" || r.state != project.TrustOK) {
				addr = proj.From[name] // .ocluso.toml says where NAME is kept
			}
			r.keys[v] = pl.key(r, v, name, addr)
		}
		pl.files = append(pl.files, r)
		return r
	}
	for _, e := range envs {
		r := addEnv(e)
		if join && r.state != project.TrustOK && !gitTracked(e.Path) {
			if r.text, err = dotenv.Load(e.Path); err != nil {
				return nil, err
			}
			pl.addFill(r)
		}
	}
	if !join {
		pl.settleUpdates()
		return pl, nil
	}
	pl.dir = envDir(target)
	if len(envFilesAt(pl.dir)) == 0 {
		if err := a.addTemplate(pl, addEnv, anyTemplate); err != nil {
			return nil, err
		}
	}
	pl.settleUpdates()
	if len(envFilesAt(pl.dir)) == 0 && proj != nil && len(pl.files) == 1 {
		pl.dir = filepath.Dir(proj.Path)
	}
	g := guessStart(pl.dir)
	pl.start = g.start
	if g.shim != "" && !contains(pl.f.Settings.ExtraShims, g.shim) {
		pl.shim = g.shim
	}
	return pl, nil
}

// addTemplate plans a .env made from the repository's template.
func (a *App) addTemplate(pl *repoPlan, addEnv func(*envRequest) *repoFile, any bool) error {
	to := filepath.Join(pl.dir, ".env")
	if _, err := os.Lstat(to); err == nil { // a folder, a pipe, a broken link
		return nil
	}
	for _, n := range []string{".env.example", ".env.sample", ".env.template"} {
		file, err := dotenv.Load(filepath.Join(pl.dir, n))
		if err != nil { // none, or nothing a template would be
			continue
		}
		refs, err := file.Refs()
		if err != nil {
			return err
		}
		if len(refs) == 0 && !any {
			continue
		}
		r := addEnv(&envRequest{EnvFile: project.EnvFile{Path: to, Refs: refs}})
		r.state, r.grant = project.TrustNone, project.Grant{}
		r.template = file.Path
		r.text = &dotenv.File{Path: to, Src: file.Src, Entries: file.Entries}
		pl.addFill(r)
		return nil
	}
	return nil
}

// addFill adds the secrets an env file leaves empty.
func (pl *repoPlan) addFill(r *repoFile) {
	r.fill = map[int]*repoKey{}
	c := newClassifier(pl.f, r.text, nil)
	for i, e := range r.text.Entries {
		if kind, _ := c.look(e); kind == emptyKey {
			r.fill[i] = pl.key(r, e.Var, e.Var, "")
			r.keys[e.Var] = r.fill[i]
		}
	}
}

// key decides what happens to one requested key.
func (pl *repoPlan) key(r *repoFile, slot, name, addr string) *repoKey {
	id := name + "\x00" + addr
	used := pl.f.Get(r.grant.Uses[slot])
	if addr != "" && r.state == project.TrustOK && !standsFor(used, trustKeyOf(r), addr) {
		used = nil
	}
	if r.state == project.TrustOK && used != nil {
		return pl.add(id+"\x00"+used.Name, &repoKey{name: name, addr: addr, action: actHave, token: used.Name, file: trustKeyOf(r), dir: filepath.Dir(r.path())})
	}
	if k := pl.byID[id]; k != nil {
		return k
	}
	k := &repoKey{name: name, addr: addr, action: actPaste, file: trustKeyOf(r), dir: filepath.Dir(r.path())}
	own := findToken(pl.f, name)
	if r.env != nil && addr == "" && r.env.Refs[slot] != "" {
		own = pl.f.Get(name) // ocluso://NAME means exactly that one
	}
	if addr == "" {
		if own != nil {
			k.action, k.token = actHave, own.Name
		}
		return pl.add(id, k)
	}
	if own != nil && own.Repo == "" && own.AWSProfile == "" {
		k.action, k.token = actYours, own.Name
		return pl.add(id, k)
	}
	k.action = actRead
	before := r.grant.From[slot]
	if r.env != nil {
		before = r.grant.Refs[slot]
	}
	if r.state == project.TrustChanged && used != nil && used.Repo == k.file && before != addr && project.IsAddress(before) &&
		project.BareAddress(used.From) == before {
		k.action, k.token, k.old = actUpdate, used.Name, before
		return pl.add(id, k)
	}
	for _, t := range pl.f.Tokens {
		if t.From != "" && project.BareAddress(t.From) == addr && (k.action == actRead || t.Name == name) {
			k.action, k.token = actHave, t.Name
		}
	}
	return pl.add(id, k)
}

func trustKeyOf(r *repoFile) string {
	if r.proj != nil {
		return r.proj.Key()
	}
	return r.env.Key()
}

func (pl *repoPlan) add(id string, k *repoKey) *repoKey {
	if old := pl.byID[id]; old != nil {
		return old
	}
	pl.byID[id] = k
	pl.keys = append(pl.keys, k)
	return k
}

// settleUpdates lets an entry take a new address only if nothing else relies
// on it. Otherwise a new entry is made and the old one stays.
func (pl *repoPlan) settleUpdates() {
	for _, k := range pl.keys {
		if k.action != actUpdate {
			continue
		}
		keep := pl.usedElsewhere(pl.f.Get(k.token))
		for _, o := range pl.keys {
			keep = keep || o.token == k.token && o.addr == k.old
		}
		if keep {
			k.action, k.token = actRead, ""
		}
	}
}

// usedElsewhere reports whether anything but the files of this plan relies on
// t. Its address must then not change because they say so: it would hand the
// other place a key that this repository's author chose.
func (pl *repoPlan) usedElsewhere(t *store.Token) bool {
	if len(t.Commands) > 0 {
		return true
	}
	here := map[string]bool{}
	for _, r := range pl.files {
		here[trustKeyOf(r)] = true
	}
	relies := func(path string, g project.Grant, names []string) bool {
		if here[path] {
			return false
		}
		for _, u := range g.Uses {
			names = append(names, u)
		}
		return contains(names, t.Name)
	}
	for p, g := range pl.tr.Projects {
		if relies(p, g, append([]string{}, g.Tokens...)) {
			return true
		}
	}
	for p, g := range pl.tr.EnvFiles {
		if relies(p, g, append([]string{}, g.Tokens...)) {
			return true
		}
	}
	for _, g := range pl.tr.Files {
		if contains(g.Names(), t.Name) {
			return true
		}
	}
	for _, set := range pl.f.Settings.Repos {
		for _, to := range set {
			if to == t.Name {
				return true
			}
		}
	}
	for _, m := range pl.f.Settings.MCP {
		if contains(placeholders(m), t.Name) {
			return true
		}
	}
	return false
}

// --- showing it ----------------------------------------------------------------

// what says what a yes does for this key.
func (k *repoKey) what(f *store.File) string {
	t := f.Get(k.token)
	access := ""
	if t != nil && t.AgentAccess() != "" {
		access = ", " + t.AgentAccess()
	}
	if k.addr == "" {
		switch {
		case t == nil:
			return "not stored on this machine yet"
		case t.Repo != "" && t.Repo != k.file:
			return "stored" + access + "; it is " + printable(t.From) + ", added for " + printable(tilde(filepath.Dir(t.Repo)))
		}
		return "stored" + access
	}
	manager := "there"
	if s, err := sources.Parse(k.addr); err == nil {
		manager = s.Name
	}
	switch k.action {
	case actYours:
		return "you already have it: yours is used" + access
	case actHave:
		return "you already have it" + access
	case actUpdate:
		return "CHANGED: will be read from " + manager
	}
	return "will be read from " + manager
}

// addrPlace groups addresses for the summary: the vault, project or profile.
func addrPlace(addr string) string {
	s, err := sources.Parse(addr)
	if err != nil {
		return "unknown"
	}
	_, rest, _ := strings.Cut(addr, "://")
	base, query, _ := strings.Cut(rest, "?")
	top, _, _ := strings.Cut(base, "/")
	switch s.ID {
	case "op":
		return "1Password vault " + top
	case "bw":
		return "your Bitwarden vault"
	case "aws-sm", "aws-ssm":
		for _, kv := range strings.Split(strings.ReplaceAll(query, "#", "&"), "&") {
			if p, ok := strings.CutPrefix(kv, "profile="); ok {
				return s.Name + " with your AWS profile " + p
			}
		}
		return s.Name
	}
	return s.Name + " " + top
}

var (
	ownVaultRe = regexp.MustCompile(`(?i)^(?:private|personal|employee|family|my ?vault)$`)
	opaqueRe   = regexp.MustCompile(`^[a-z0-9]{26}$`)
)

// danger says why an address deserves a second look. Such a request can't be
// approved with --yes.
func danger(addr string) string {
	rest, isOP := strings.CutPrefix(addr, "op://")
	vault, _, _ := strings.Cut(rest, "/")
	switch {
	case isOP && ownVaultRe.MatchString(vault):
		return "is in a vault of your own, not a team's. A project has no business there"
	case strings.HasPrefix(addr, "bw://"):
		return "can be any item you can see in Bitwarden, also a private one"
	}
	return ""
}

// printAsk shows what the files ask for.
func (a *App) printAsk(pl *repoPlan, ask []*repoFile) {
	for i, r := range ask {
		if i > 0 {
			a.printf("\n")
		}
		if r.template == "" {
			a.describeChange(r.state, r.grant)
		}
		if r.proj != nil {
			a.describeRequest(r, pl.f)
		} else {
			a.describeEnv(r, pl.f)
		}
	}
	places, read := map[string]int{}, 0
	var warn []string
	seen, own := map[string]bool{}, map[string]bool{}
	for _, r := range ask {
		for _, slot := range r.sorted() {
			k := r.keys[slot]
			if k.action == actHave || k.action == actYours {
				own[k.token] = true
			}
			if k.action != actRead && k.action != actUpdate || seen[k.addr] {
				continue
			}
			seen[k.addr] = true
			read++
			places[addrPlace(k.addr)]++
			if d := danger(k.addr); d != "" {
				warn = append(warn, k.addr+" "+d)
			} else if v, _, _ := strings.Cut(strings.TrimPrefix(k.addr, "op://"), "/"); opaqueRe.MatchString(v) {
				warn = append(warn, k.addr+" names its vault by ID, so check which one it is")
			}
		}
	}
	a.printf("Code in this repository that those commands run (build scripts, Terraform providers,\ntest hooks) will be able to use these tokens.\n")
	if len(own) > 0 {
		a.printf("\nOf the keys you have, it gets: %s.\n", strings.Join(keys(own), ", "))
	}
	if read > 0 {
		set := map[string]bool{}
		for p := range places {
			set[p] = true
		}
		var list []string
		for _, p := range keys(set) {
			list = append(list, fmt.Sprintf("%d from %s", places[p], p))
		}
		a.printf("\nTo be read with your own sign-in: %s. Nothing has been read yet.\n", strings.Join(list, ", "))
	}
	sort.Strings(warn)
	for _, w := range warn {
		a.printf("  CAREFUL: %s.\n", w)
	}
}

// --- saying yes -----------------------------------------------------------------

// approveRepo carries out what was shown for ask. If a secret manager isn't
// ready, nothing at all is changed, and running it again starts over.
func (a *App) approveRepo(pl *repoPlan, ask []*repoFile, prompt bool) error {
	mine := map[*repoKey]bool{}
	var todo []*repoKey
	for _, r := range ask {
		for _, slot := range r.sorted() {
			if k := r.keys[slot]; !mine[k] {
				mine[k] = true
				todo = append(todo, k)
			}
		}
	}
	if err := a.readRepoKeys(todo); err != nil {
		return err
	}
	if prompt {
		a.askRepoKeys(todo)
	}
	unlock, err := convertLock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := a.storeRepoKeys(todo); err != nil {
		return err
	}
	for _, r := range ask {
		if err := r.writeEnv(); err != nil {
			return fmt.Errorf("not approved: %w\n  Keys added so far stay; running this again uses them", err)
		}
	}
	now, err := a.load()
	if err != nil {
		return err
	}
	// What was shown, not a re-read, is approved.
	if err := project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error {
		for _, r := range ask {
			uses := map[string]string{}
			for slot, k := range r.keys {
				// A name alone must not lead to another repository's entry later.
				if t := now.Get(k.token); t != nil && (k.addr != "" || t.Repo != "" || r.env != nil && r.env.Refs[slot] != t.Name) {
					uses[slot] = k.token
				}
			}
			if r.proj != nil {
				tr.AllowUses(r.proj, uses, a.Now())
			} else if len(r.env.Refs) > 0 {
				tr.AllowEnv(&r.env.EnvFile, uses, a.Now())
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, r := range ask {
		if r.proj != nil {
			a.audit(audit.Entry{Event: "trust", Via: "cli", Tokens: r.proj.TokenNames(), Cwd: filepath.Dir(r.proj.Path),
				Result: "trusted " + project.FileName + " for " + scopeOf(r.proj.Commands)})
		} else {
			a.audit(audit.Entry{Event: "trust", Via: "cli", Tokens: r.env.Names(), Cwd: filepath.Dir(r.env.Path), Result: "trusted env file " + filepath.Base(r.env.Path)})
		}
	}
	return nil
}

// readRepoKeys reads each approved address once, so that an entry is only
// made if it works. A manager that isn't ready stops everything; a key that
// isn't there, or that this person may not see, only fails itself.
func (a *App) readRepoKeys(todo []*repoKey) error {
	o := a.sourceOptions()
	again := "Nothing was changed; then run this again"
	by := map[*sources.Source][]*repoKey{}
	for _, k := range todo {
		if k.action == actRead || k.action == actUpdate {
			s, err := sources.Parse(k.addr)
			if err != nil {
				return err
			}
			by[s] = append(by[s], k)
		}
	}
	for s := range by {
		if st := sources.Ready(s.ID, false, o); st.Status == sources.NotInstalled || st.Status == sources.SignedOut {
			return fmt.Errorf("%s can't be used yet. First: %s.\n  %s", s.Name, st.Fix, again)
		}
	}
	for s, ks := range by {
		b, worked := sources.NewBackend(s, nil, o), false
		var stop error
		for _, k := range ks {
			v, err := b.Read(firstNonEmpty(k.ref, k.addr))
			if err == nil && dotenv.IsRef(v) {
				err = errors.New("what is there is another reference, not a key")
			}
			if sources.Passing(err) {
				return fmt.Errorf("%s: %w.\n  %s", s.Name, err, again)
			}
			// "Not for you" for every key is more likely an ended session.
			var se *sources.Error
			if errors.As(err, &se) && se.Kind == sources.Forbidden {
				stop = err
			} else if err != nil {
				worked = true // the manager did answer
			}
			if err != nil {
				k.failed = err
				continue
			}
			k.value, worked = v, true
		}
		if stop != nil && !worked {
			return fmt.Errorf("%s: %w.\n  %s", s.Name, stop, again)
		}
	}
	for _, k := range todo {
		if k.failed != nil {
			why := strings.Replace(k.failed.Error(), "add ?account=NAME.1password.com to the reference, or set OP_ACCOUNT", "set OP_ACCOUNT and run this again", 1)
			a.printf("%s could not be read from %s: %s\n", displayName(k.name), k.addr, why)
		}
	}
	return nil
}

// askRepoKeys offers a hidden prompt for each key nothing else provides.
func (a *App) askRepoKeys(todo []*repoKey) {
	var ask []*repoKey
	for _, k := range todo {
		if k.action == actPaste || k.failed != nil {
			ask = append(ask, k)
		}
	}
	if len(ask) == 0 {
		return
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer tty.Close()
	defer quietInput(tty)()
	fmt.Fprintf(tty, "\nStill missing. Paste each key (input is hidden), or press Return to skip it.\n")
	for _, k := range ask {
		k.value = a.askHidden(tty, displayName(k.name))
	}
}

// askHidden reads one key without showing it. "" means skipped.
func (a *App) askHidden(tty *os.File, name string) string {
	for tries := 0; tries < 3; tries++ {
		fmt.Fprintf(tty, "  %s: ", name)
		b, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		v := strings.TrimSpace(string(b))
		if err != nil || v == "" {
			return ""
		}
		if err = validateValue(v); err == nil {
			err = a.refuseRetired(v)
		}
		if err == nil {
			return v
		}
		fmt.Fprintf(tty, "    %v\n", err)
	}
	return ""
}

// storeRepoKeys makes the entries: all that point at a manager in one step,
// then the typed ones. Nothing that exists is overwritten, except the address
// of an entry that was made for this very file.
func (a *App) storeRepoKeys(todo []*repoKey) error {
	var added []*repoKey
	if err := a.update(func(f *store.File) error {
		now := a.Now().UTC()
		for _, k := range todo {
			if k.failed != nil || k.value == "" || k.action != actRead && k.action != actUpdate {
				continue
			}
			s, err := sources.Parse(k.addr)
			if err != nil {
				return err
			}
			if t := f.Get(k.token); k.action == actUpdate && t != nil && t.Repo == k.file && project.BareAddress(t.From) == k.addr {
				continue // two names for one secret
			} else if k.action == actUpdate && (t == nil || t.Repo != k.file || project.BareAddress(t.From) != k.old) {
				k.token = "" // taken by another name of this file, or by the user
			} else if k.action == actUpdate {
				m := &movedKey{src: s, ref: firstNonEmpty(k.ref, k.addr), value: k.value, prev: *t}
				if err := m.apply(f, t, now); err != nil {
					return err
				}
				t.Repo = k.file
				added = append(added, k)
				continue
			}
			for _, t := range f.Tokens { // two variables for the same secret, or a run that was cut short
				if t.Repo != "" && project.BareAddress(t.From) == k.addr {
					k.token = t.Name
				}
			}
			if k.token != "" {
				continue
			}
			name := freeName(f, k.dir, k.name, false, nil)
			if name == "" {
				return fmt.Errorf("no free name for %s", displayName(k.name))
			}
			t := &store.Token{Name: name, Env: []string{store.DefaultEnvName(name)}, Store: s.ID, From: firstNonEmpty(k.ref, k.addr), Repo: k.file, CreatedAt: now}
			t.Provider = checks.Detect(k.value, store.DefaultEnvName(k.name))
			jwtExpiry(t, k.value)
			f.Note(t, k.value, now)
			f.Put(t)
			k.token = name
			added = append(added, k)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	a.kr = nil // reopen: it was built without these
	for _, k := range added {
		a.audit(audit.Entry{Event: "add", Via: "trust", Tokens: []string{k.token}, Cwd: k.dir, Result: "kept at " + k.addr})
	}
	for _, k := range todo {
		if k.value == "" || k.action != actPaste && k.failed == nil {
			continue
		}
		f, err := a.load()
		if err != nil {
			return err
		}
		name := k.name
		if f.Get(name) != nil || f.ByEnv(name) != nil { // another repository's key has that name
			name = freeName(f, k.dir, k.name, false, nil)
		}
		t := &store.Token{Name: name, Env: []string{store.DefaultEnvName(name)}, CreatedAt: a.Now().UTC()}
		if name == "" || f.Conflict(t) != nil {
			return fmt.Errorf("no free name for %s; add it yourself: ocluso add NAME --env VARIABLE", displayName(k.name))
		}
		if _, _, err := a.storeNewToken(t, k.value, "", true, "trust"); err != nil {
			return fmt.Errorf("%s: %w", displayName(k.name), err)
		}
		k.token = name
	}
	for _, k := range todo {
		k.value = ""
	}
	return nil
}

// writeEnv fills in the empty secrets that now have a token, and creates the
// file if it came from the template.
func (r *repoFile) writeEnv() error {
	if r.text == nil {
		return nil
	}
	tokens := map[int]string{}
	for i, k := range r.fill {
		if k.token != "" {
			tokens[i] = k.token
		}
	}
	src, err := r.text.Replace(tokens)
	if err != nil {
		return err
	}
	if r.template != "" {
		out, err := os.OpenFile(r.env.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = out.WriteString(src)
		if err = errors.Join(err, out.Close()); err != nil {
			os.Remove(r.env.Path)
			return err
		}
	} else if len(tokens) > 0 {
		dotenv.Tidy(r.env.Path)
		if err := r.text.Write(src); err != nil {
			return err
		}
	}
	r.env.Refs, err = (&dotenv.File{Path: r.env.Path, Entries: dotenv.Parse(src)}).Refs()
	return err
}

// missing names the keys of ask that still have no token.
func missingKeys(ask []*repoFile) []string {
	set := map[string]bool{}
	for _, r := range ask {
		for slot, k := range r.keys {
			if k.token == "" && (r.env == nil || r.env.Refs[slot] != "") {
				set[displayName(k.name)] = true
			}
		}
	}
	return keys(set)
}

// --- joining a repository ---------------------------------------------------------

// joinAsk returns the files that need an answer.
func (pl *repoPlan) joinAsk() []*repoFile {
	var ask []*repoFile
	for _, r := range pl.files {
		if open, _ := r.open(); open || r.state != project.TrustOK {
			ask = append(ask, r)
		}
	}
	return ask
}

// repoNeeds reports whether the repository at dir asks for something that is
// not approved or set up yet, or has a file joinRepo would complain about. It
// is quiet, quick and reads no stored value.
func (a *App) repoNeeds(dir string) bool {
	b := *a
	b.Stderr = nopWriter{}
	pl, err := b.planRepo(dir, true, false)
	return err != nil || len(pl.joinAsk()) > 0
}

type nopWriter struct{}

func (nopWriter) Write(p []byte) (int, error) { return len(p), nil }

// joinRepo sets up the keys of the repository at dir: it shows what the files
// ask for, asks once (default no), makes the entries, offers a hidden prompt
// for what is missing and ends with the start command. did is false if the
// repository asks for nothing new.
func (a *App) joinRepo(dir string) (did bool, err error) { return a.join(dir, false) }

func (a *App) join(dir string, anyTemplate bool) (bool, error) {
	if err := a.refuseAgent("approving a repository's token requests"); err != nil {
		return true, err
	}
	pl, err := a.planRepo(dir, true, anyTemplate)
	if err != nil {
		return true, err
	}
	ask := pl.joinAsk()
	if len(ask) == 0 {
		return false, nil
	}
	if pl.onlyPaste(ask) { // approved before: only the keys themselves are missing
		if ask[0].proj != nil {
			if fix := wrongName(pl.f, missingKeys(ask)); fix != "" { // nobody has such a key to paste
				a.printf("This project's .ocluso.toml has a mistake. %s\n", fix)
				return true, nil
			}
		}
		a.printf("This project still needs %s.\n", strings.Join(missingKeys(ask), ", "))
		if !a.stdinTTY() {
			return true, errors.New("nothing changed: run this in a terminal, where it can ask you")
		}
		return true, a.pasteRepoKeys(ask)
	}
	a.printf("This project needs keys.\n\n")
	a.printAsk(pl, ask)
	for _, r := range ask {
		if r.template != "" {
			a.printf("\n.env will be created from %s.\n", filepath.Base(r.template))
		}
		if r.env != nil {
			all, byVar := envReaders(filepath.Dir(r.env.Path), r.sorted(), contains(pl.f.Settings.ExtraShims, "docker") || pl.shim == "docker")
			for _, v := range r.sorted() {
				if byVar[v] != "" {
					all = append(all, byVar[v])
				}
			}
			for _, h := range all {
				a.printf("  CAREFUL: %s.\n", h)
			}
		}
	}
	link := pl.link
	if pl.shim != "" && !contains(link, pl.shim) {
		link = append(link, pl.shim)
	}
	a.printLink(link)
	if !a.stdinTTY() {
		return true, errors.New("nothing changed: run this in a terminal, where it can ask you")
	}
	if !a.confirm("\nDo you trust this project with these keys?") {
		return true, exitError{exitErr, "Not trusted; nothing changed."}
	}
	if err := a.approveRepo(pl, ask, true); err != nil {
		return true, err
	}
	if err := a.addShim(link...); err != nil {
		return true, err
	}
	if len(missingKeys(pl.files)) == 0 {
		a.printf("\nDone.\n")
	}
	file := ""
	for _, r := range pl.files {
		if r.env != nil {
			file = r.env.Path
			break
		}
	}
	if m := missingKeys(pl.files); len(m) > 0 {
		a.printf("\nApproved. Still missing: %s. Type `ocluso` here when you have %s.\n", strings.Join(m, ", "), map[bool]string{true: "it", false: "them"}[len(m) == 1])
		if file == "" {
			return true, nil
		}
	}
	if cmds := pl.commands(); len(cmds) > 0 && file == "" && !contains(cmds, strings.Split(pl.start, " ")[0]) {
		a.printReady(cmds)
	} else {
		a.printStartIn(pl.dir, file, pl.start)
	}
	return true, nil
}

// addShim is `ocluso shims add cmd...`.
func (a *App) addShim(cmds ...string) error {
	if strings.Join(cmds, "") == "" {
		return nil
	}
	return a.update(func(f *store.File) error {
		for _, cmd := range cmds {
			if !contains(f.Settings.ExtraShims, cmd) {
				f.Settings.ExtraShims = append(f.Settings.ExtraShims, cmd)
			}
		}
		sort.Strings(f.Settings.ExtraShims)
		a.syncShims(f)
		return nil
	})
}

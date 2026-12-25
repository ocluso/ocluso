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
	"syscall"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/fileview"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// convert takes the keys out of .env files: each is stored and the file keeps
// VAR=ocluso://NAME. planConvert and applyConvert neither ask nor print, so
// that `ocluso start` can use them too.

// convertChange is what happens to one variable. It never shows a value.
type convertChange struct {
	Var    string `json:"var"`
	Action string `json:"action"`          // store | reuse | add | keep | vault
	From   string `json:"from,omitempty"`  // with vault: the address written to the file
	Token  string `json:"token,omitempty"` // the name it is, or will probably be, stored under
	Reason string `json:"reason,omitempty"`
	Line   int    `json:"line"`
	// Grant marks a reuse that gives this folder a key it did not hold before.
	Grant bool `json:"grant,omitempty"`
	// Hazard is something in the folder that breaks if this line becomes a reference.
	Hazard string `json:"hazard,omitempty"`
	entry  int
	plain  string // what a config file holds, whether it can be moved or not
	// possible: why plain is only a possible key; "" if it is sure
	possible string
	value    string // to store; for "add", what the user typed
}

type convertFile struct {
	File    string           `json:"file"`
	Changes []*convertChange `json:"changes"`
	InGit   bool             `json:"in_git"`
	Hazards []string         `json:"hazards"`         // what converting this file could break; shown before the question
	Error   string           `json:"error,omitempty"` // why the file was left alone
	Done    bool             `json:"done"`
	Trust   string           `json:"trust,omitempty"`  // filled in for JSON: trusted, or what stands in the way
	Notes   []string         `json:"notes,omitempty"`  // filled in for JSON
	Change  *fileview.Change `json:"change,omitempty"` // what happens to the file, or did; filled in for JSON
	notes   []string
	trust   string
	file    *dotenv.File
	uses    map[string]string // variable -> token, for an address just written
}

type convertPlan struct {
	Files  []*convertFile `json:"files"`
	Shim   string         `json:"shim,omitempty"`  // command to add, as with `ocluso shims add`
	Start  string         `json:"start,omitempty"` // how the app is started, if that is certain
	Next   []string       `json:"next,omitempty"`  // after --yes: how to start the app, or what to approve first
	Others []string       `json:"others"`          // env files left alone because `ocluso run` doesn't read them unasked
	refs   bool           // some file has approved references, now or after this
	named  bool           // the user named the files

	// Replace: after --yes, the keys that came out of plain text and are
	// still the same keys, until `ocluso replace` or `rotate`.
	Replace []string `json:"replace,omitempty"`
}

type convertOptions struct {
	dir     string   // the folder to convert, when files is empty
	files   []string // named files
	only    []string
	noShim  bool
	need    map[string][]string // file, which may not exist yet -> variables it shall have
	careful bool                // nobody looks at the plan (--yes): leave out hazards, and give no stored key to an empty line
}

// todo counts the changes that need no more input, and those that need a value.
func (p *convertPlan) todo() (ready, add int) {
	for _, f := range p.Files {
		for _, c := range f.Changes {
			switch c.Action {
			case "store", "reuse":
				ready++
			case "add":
				add++
			}
		}
	}
	return ready, add
}

// stores names the keys the plan takes out of plain text: those are left to
// replace afterwards.
func (p *convertPlan) stores() (names []string) {
	for _, f := range p.Files {
		for _, c := range f.Changes {
			if (c.Action == "store" || c.Action == "reuse") && c.value != "" && c.Token != "" && !contains(names, c.Token) {
				names = append(names, c.Token)
			}
		}
	}
	return names
}

func (f *convertFile) todo() int {
	ready, add := (&convertPlan{Files: []*convertFile{f}}).todo()
	return ready + add
}

// planConvert works out what to do. It reads stored values only from the OS
// keychain, so it never causes a fingerprint or sign-in prompt.
func (a *App) planConvert(o convertOptions) (*convertPlan, error) {
	f, err := a.load()
	if err != nil {
		return nil, err
	}
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return nil, fmt.Errorf("cannot read the trusted-projects list: %v (fix or delete %s)", err, config.TrustedProjects())
	}
	pl := &convertPlan{Files: []*convertFile{}, Others: []string{}, named: len(o.files) > 0}
	files := o.files
	// A key taken out of .env.production would not come back by itself, so
	// only the files that `ocluso run` reads are converted unasked.
	if len(files) == 0 {
		dir := envDir(firstNonEmpty(o.dir, "."))
		files = envFilesAt(dir)
		for _, p := range envFilesListed(dir) {
			if !contains(files, p) {
				pl.Others = append(pl.Others, p)
			}
		}
	}
	st, err := a.newConvertStore(f, false)
	if err != nil {
		return nil, err
	}
	done, set := map[string]bool{}, map[string]bool{}
	for _, path := range files {
		if exampleRe.MatchString(path) && len(o.files) > 0 {
			return nil, fmt.Errorf("%s is a template. Copy it to .env first, then: ocluso convert", printable(path))
		}
		var v *dotenvView
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) && o.need[path] != nil {
			v = &dotenvView{File: path, Trust: "none", file: dotenv.New(path)}
		} else if v, err = a.viewDotenv(f, tr, path); err != nil {
			return nil, err
		}
		if done[v.File] {
			continue
		}
		done[v.File] = true
		if names := o.need[path]; names != nil && v.file != nil {
			v.file = v.file.With(names)
		}
		cf := &convertFile{File: v.File, Changes: []*convertChange{}, Hazards: []string{}, InGit: v.InGit, trust: v.Trust, file: v.file, Error: v.Problem}
		pl.Files = append(pl.Files, cf)
		if v.file == nil {
			continue
		}
		pl.refs = pl.refs || v.Trust == project.TrustOK
		c := newClassifier(f, v.file, o.only)
		for i, e := range v.file.Entries {
			if e.Var != "" {
				set[e.Var] = true
			}
			kind, why := c.look(e)
			if kind == notKey || len(o.only) > 0 && !contains(o.only, e.Var) {
				continue
			}
			ch := &convertChange{Var: e.Var, Line: e.Line, entry: i, Reason: why}
			switch kind {
			case keptKey:
				ch.Action = "keep"
			case plainKey:
				ch.Action, ch.value = "store", e.Value
				if ch.Token = st.known(e.Value); ch.Token != "" {
					ch.Action, ch.Reason = "reuse", "the same key is already stored"
				} else if ch.Token = freeName(f, filepath.Dir(v.File), e.Var, false, st.planned); ch.Token != "" {
					st.planned[ch.Token], st.names[e.Value] = true, ch.Token
				}
			case emptyKey:
				ch.Action, ch.Reason = "add", "no value yet"
				if t := findToken(f, e.Var); t != nil && t.AWSProfile == "" && t.Kube == nil && t.KeyFile == nil && t.Repo == "" {
					ch.Action, ch.Token, ch.Grant = "reuse", t.Name, true
					ch.Reason = "your stored key of that name; this folder's code gets it"
					if o.careful && !contains(o.only, e.Var) {
						ch.Action, ch.Reason = "keep", "has no value; to give it your stored "+t.Name+", run this without --yes or with --only "+e.Var
					}
				}
			}
			cf.Changes = append(cf.Changes, ch)
		}
		cf.findHazards(f, c, o)
		if cf.todo() > 0 {
			pl.refs = pl.refs || v.Trust == "none"
			if err := v.file.Writable(); err != nil && cf.Error == "" {
				cf.Error = err.Error()
			}
		}
	}
	for _, x := range o.only {
		if !set[x] {
			return nil, fmt.Errorf("none of these files sets $%s", displayName(x))
		}
	}
	if len(pl.Files) > 0 {
		g := guessStart(filepath.Dir(pl.Files[0].File))
		pl.Start = g.start
		// A shim reads only the default files of the folder it is used in.
		if g.shim != "" && !o.noShim && !contains(f.Settings.ExtraShims, g.shim) && contains(defaultEnvFiles, filepath.Base(pl.Files[0].File)) {
			pl.Shim = g.shim
		}
	}
	return pl, nil
}

// findHazards fills in what converting the file could break. When nobody
// looks at the plan, such changes are left out unless they were named.
func (cf *convertFile) findHazards(f *store.File, c *classifier, o convertOptions) {
	var vars []string
	for _, ch := range cf.Changes {
		if why := shimHazard(ch.Var, c.modes); c.shims && why != "" {
			cf.Hazards = append(cf.Hazards, ch.Var+" "+why)
		}
		if ch.Action != "keep" {
			vars = append(vars, ch.Var)
		}
	}
	if len(vars) == 0 || !c.shims {
		return
	}
	all, byVar := envReaders(filepath.Dir(cf.File), vars, contains(f.Settings.ExtraShims, "docker"))
	cf.Hazards = append(cf.Hazards, all...)
	for _, ch := range cf.Changes {
		if ch.Action == "keep" {
			continue
		}
		if ch.Hazard = byVar[ch.Var]; ch.Hazard != "" {
			cf.Hazards = append(cf.Hazards, ch.Hazard)
		} else if len(all) > 0 {
			ch.Hazard = all[0]
		}
		if ch.Hazard != "" && o.careful && !contains(o.only, ch.Var) {
			ch.Action, ch.Grant, ch.Reason = "keep", false, "could break something: "+ch.Hazard+". Run this without --yes, or choose it with --only "+ch.Var
		}
	}
}

// applyConvert carries out the plan. Each file is done completely or not at
// all; a file that fails gets an Error and does not stop the others.
func (a *App) applyConvert(pl *convertPlan) error {
	if err := a.refuseAgent("converting env files"); err != nil {
		return err
	}
	unlock, err := convertLock()
	if err != nil {
		return err
	}
	defer unlock()
	a.kr = nil // another convert may have stored keys since
	f, err := a.load()
	if err != nil {
		return err
	}
	st, err := a.newConvertStore(f, true)
	if err != nil {
		return err
	}
	var errs []error
	refs := false
	for _, cf := range pl.Files {
		had := cf.todo()
		if cf.Error == "" {
			if err := a.convertOne(cf, st); err != nil {
				cf.Error = err.Error()
			}
		}
		if cf.Error != "" && had > 0 {
			errs = append(errs, errors.New(cf.Error))
		}
		refs = refs || cf.Done || cf.trust == project.TrustOK
	}
	if refs {
		errs = append(errs, a.addShim(pl.Shim))
	}
	return errors.Join(errs...)
}

// values are the keys of a file, to be hidden where it is shown.
func (cf *convertFile) values() (out []string) {
	for _, c := range cf.Changes {
		if c.value != "" {
			out = append(out, c.value)
		}
	}
	return out
}

// planChange works out what converting would do to the file, and leaves it alone.
func (cf *convertFile) planChange() {
	if cf.file == nil || cf.Error != "" {
		return
	}
	tokens := map[int]string{}
	for _, c := range cf.Changes {
		if (c.Action == "store" || c.Action == "reuse") && c.Token != "" {
			tokens[c.entry] = c.Token
		}
	}
	before, err := readShown(cf.File)
	if err != nil || len(tokens) == 0 {
		return
	}
	after, err := cf.file.Replace(tokens)
	if err != nil {
		return
	}
	kind := fileview.KindOf(cf.File)
	if kind == "" {
		kind = fileview.Env
	}
	cf.Change = fileview.Diff(kind, before, cf.file.Trim(after), append(cf.values(), knownIn(cf.File, before)...))
}

// convertLock makes conversions wait for each other: two at once could pick
// the same free name for different keys.
func convertLock() (func(), error) { return lockFile("convert.lock") }

// lockFile waits until no other ocluso holds the lock of that name.
func lockFile(name string) (func(), error) {
	if err := config.EnsureDir(); err != nil {
		return nil, err
	}
	lf, err := os.OpenFile(filepath.Join(config.Dir(), name), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		lf.Close()
		return nil, err
	}
	return func() { lf.Close() }, nil
}

// convertOne stores the keys of one file, checks that each can be read back,
// and only then changes the file. If it stops anywhere before that, the file
// is untouched, and running it again finds the stored copies.
func (a *App) convertOne(cf *convertFile, st *convertStore) error {
	tokens := map[int]string{}
	var todo []*convertChange
	for _, c := range cf.Changes {
		if c.Action == "store" || c.Action == "reuse" || c.Action == "add" && c.value != "" {
			tokens[c.entry] = "X"
			todo = append(todo, c)
		}
	}
	if len(todo) == 0 {
		return nil
	}
	if _, err := cf.file.Replace(tokens); err != nil { // before storing anything
		return fmt.Errorf("%s: %w", shown(cf.File), err)
	}
	dotenv.Tidy(cf.File)
	if !cf.file.Same() {
		return fmt.Errorf("%s changed meanwhile, so it was left alone; run this again", shown(cf.File))
	}
	same := func(err error) error {
		return fmt.Errorf("%s was not changed: %w\n  Keys stored so far stay stored; running this again uses them", shown(cf.File), err)
	}
	var failed error
	var plain []*convertChange // the file itself held the key
	all := todo
	todo = nil
	for _, c := range all {
		if c.value != "" && c.Action != "add" {
			plain = append(plain, c)
		}
		if c.value != "" {
			name, isNew, err := st.put(filepath.Dir(cf.File), c.Var, c.value, c.Action == "add")
			if err != nil { // too long for the keychain, say: the others can still go
				failed = errors.Join(failed, fmt.Errorf("%s: %w", c.Var, err))
				cf.notes = append(cf.notes, fmt.Sprintf("%s stays in the file: %v", c.Var, err))
				c.Action, c.Reason = "keep", "could not be stored: "+err.Error()
				delete(tokens, c.entry)
				continue
			}
			c.Token = name
			if isNew {
				c.Action = "store"
			} else {
				c.Action = "reuse"
			}
		}
		tokens[c.entry] = c.Token
		todo = append(todo, c)
	}
	if len(todo) == 0 {
		return same(failed)
	}
	f, err := a.load()
	if err != nil {
		return same(err)
	}
	for _, c := range todo {
		if f.Get(c.Token) == nil {
			return same(fmt.Errorf("%s is no longer stored", c.Token))
		}
		if c.value == "" {
			continue
		}
		if l := f.Locked(c.value); l != nil && l.Name == c.Token {
			continue
		}
		if !st.holds(c.Token, c.value) {
			return same(fmt.Errorf("the stored copy of %s could not be read back", c.Var))
		}
	}
	before, _ := readShown(cf.File) // "" for a file that is made now
	out, err := cf.file.Replace(tokens)
	if err == nil {
		out = cf.file.Trim(out)
		err = cf.file.Write(out)
	}
	if err != nil {
		return same(err)
	}
	cf.Done = true
	cf.Change = a.keepChange(cf.File, "Moved "+plural(len(todo), "key")+" into ocluso", before, out, cf.values())
	used := map[string]bool{}
	for _, c := range todo {
		used[c.Token] = true
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: keys(used), Cwd: filepath.Dir(cf.File), Result: "moved keys out of " + cf.File})
	a.approveConverted(cf, out)
	var removed []string
	for _, c := range plain {
		if c.Action != "keep" {
			removed = append(removed, c.Token)
		}
	}
	a.countRemoved(removed)
	if cf.InGit {
		cf.notes = append(cf.notes, "This file is in git: the old keys stay in its history, so they MUST be replaced at their provider.",
			"Teammates who pull the change need ocluso, with keys of the same names.")
	}
	return nil
}

// approveConverted approves the references just written. References that were
// in the file before, written by somebody else, are not waved through with them.
func (a *App) approveConverted(cf *convertFile, src string) {
	note := func(f string, args ...any) { cf.notes = append(cf.notes, fmt.Sprintf(f, args...)) }
	written := &dotenv.File{Path: cf.File, Src: src, Entries: dotenv.Parse(src)} // not a re-read
	refs, err := written.Refs()
	if err != nil {
		note("Not approved yet: %v", err)
		return
	}
	if contains(defaultEnvFiles, filepath.Base(cf.File)) {
		if o := otherModes(filepath.Dir(cf.File), refs); o != "" {
			note("%s", strings.TrimSpace(o))
		}
	}
	if cf.trust != "none" && cf.trust != project.TrustOK {
		note("It already had references you have not approved. Review them: ocluso trust %s", typedPath(cf.File))
		return
	}
	req := &project.EnvFile{Path: cf.File, Refs: refs}
	if err := project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error {
		before, uses := tr.EnvFiles[req.Key()], map[string]string{}
		for v, t := range refs {
			if before.Refs[v] == t && before.Uses[v] != "" { // not touched: what stood for it still does
				uses[v] = before.Uses[v]
			} else if !project.IsAddress(t) {
				uses[v] = t
			}
		}
		for v, t := range cf.uses {
			uses[v] = t
		}
		tr.AllowEnv(req, uses, a.Now())
		return nil
	}); err != nil {
		note("Could not approve it (%v). Run: ocluso trust %s", err, typedPath(cf.File))
		return
	}
	cf.trust = project.TrustOK
	a.audit(audit.Entry{Event: "trust", Via: "cli", Tokens: req.Names(), Cwd: filepath.Dir(cf.File), Result: "trusted " + filepath.Base(cf.File) + " written by convert"})
}

// convertStore finds or creates a stored token for each value.
type convertStore struct {
	a       *App
	kr      *keyring.Router
	names   map[string]string // value -> token name
	planned map[string]bool   // names the plan has given out
}

// newConvertStore reads the stored values to compare with. Only when the work
// is really done does that include 1Password, which may ask for a fingerprint.
func (a *App) newConvertStore(f *store.File, all bool) (*convertStore, error) {
	kr, err := a.keyring()
	if err != nil {
		return nil, err
	}
	s := &convertStore{a: a, kr: kr, names: map[string]string{}, planned: map[string]bool{}}
	for _, t := range f.Tokens {
		where := kr.StoreName(t.Name)
		if t.AWSProfile != "" || t.Kube != nil || t.KeyFile != nil || where != keyring.PlatformDefault() && !(all && where == keyring.OnePasswordName) {
			continue
		}
		// A key you made off-limits to agents is reused first: another copy
		// of it would get round that.
		if v, err := kr.Get(t.Name); err == nil && v != "" && (s.names[v] == "" || t.AgentDenied) {
			s.names[v] = t.Name
		}
	}
	return s, nil
}

// known returns the token that has value already. One behind Touch ID is
// recognised by its fingerprint: storing a second copy would get round it.
func (s *convertStore) known(value string) string {
	if n, ok := s.names[value]; ok && n != "" {
		return n
	}
	if f, err := s.a.load(); err == nil {
		if t := f.Locked(value); t != nil {
			return t.Name
		}
		// One kept in another secret manager is not read here either: its
		// fingerprint, noted when it was written or last used, tells.
		for _, t := range f.Tokens {
			if t.From != "" && len(value) >= 20 && f.Seen(t, value) {
				return t.Name
			}
		}
	}
	return ""
}

// holds reports whether the key stored as name is value, before a file gives
// its copy up. A key kept in another secret manager was read back there when
// it was written, so its fingerprint is asked instead of the manager.
func (s *convertStore) holds(name, value string) bool {
	if f, err := s.a.load(); err == nil {
		if t := f.Get(name); t != nil && t.From != "" {
			return f.Seen(t, value)
		}
	}
	got, err := s.kr.Get(name)
	return err == nil && got == value
}

// folderName puts the folder before a name. API_KEY in a folder called openai
// must not become OPENAI_API_KEY, which programs and people take for yours.
func folderName(dir, variable string) string {
	long := firstNonEmpty(suffix(filepath.Base(dir)), "APP") + "_" + variable
	if likeAService(long) {
		long = "APP_" + long
	}
	return long
}

// likeAService reports whether a variable starts like one that belongs to a
// well-known service or program.
func likeAService(v string) bool {
	first, _, _ := strings.Cut(strings.ToUpper(v), "_")
	if strings.Contains(" GH GL GOOGLE GCP GCLOUD AZURE ARM DOCKER HF HUGGINGFACE HUGGING KUBE VAULT NODE YARN PNPM PIP PYPI TWINE CARGO GEM GIT SSH GPG DATABASE PG MYSQL POSTGRES REDIS OP BW TF ", " "+first+" ") {
		return true
	}
	for _, p := range checks.All() {
		if strings.EqualFold(p.Name, first) {
			return p.Name != "custom" && p.Name != "jwt"
		}
	}
	return false
}

// freeName picks a name nothing uses. It says which folder the key belongs
// to: a key that came with a repository must not become "your" OPENAI_API_KEY
// everywhere. Only for a key the user typed (own) is the plain name tried first.
func freeName(f *store.File, dir, variable string, own bool, taken map[string]bool) string {
	long := folderName(dir, variable)
	if len(long) > 120 {
		long = "APP_" + variable
	}
	for i := 0; i < 50; i++ {
		name := long
		if i == 0 && own {
			name = variable
		} else if i > 1 {
			name = fmt.Sprintf("%s_%d", long, i)
		}
		t := &store.Token{Name: name, Env: []string{store.DefaultEnvName(name)}}
		if !taken[name] && validName(name) == nil && f.Get(name) == nil && f.ByEnv(name) == nil && f.Conflict(t) == nil {
			return name
		}
	}
	return ""
}

// put returns the name value is stored under, storing it if needed. Nothing
// that exists is ever overwritten, not even a value ocluso has no record of.
func (s *convertStore) put(dir, variable, value string, own bool) (name string, isNew bool, err error) {
	if n := s.known(value); n != "" {
		return n, false, nil
	}
	f, err := s.a.load()
	if err != nil {
		return "", false, err
	}
	taken := map[string]bool{}
	for {
		name := freeName(f, dir, variable, own, taken)
		if name == "" {
			return "", false, errors.New("no free name for it; store it yourself: ocluso add NAME")
		}
		// The same value without a record: a convert was killed halfway.
		if got, err := s.kr.Get(name); err == nil && got != value {
			taken[name] = true
			continue
		} else if err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return "", false, err
		}
		t := &store.Token{Name: name, Env: []string{store.DefaultEnvName(name)}, CreatedAt: s.a.Now().UTC()}
		if _, _, err := s.a.storeKey(t, value, true, "convert"); err != nil {
			return "", false, err
		}
		s.names[value] = name
		return name, true, nil
	}
}

// --- the command -------------------------------------------------------------

// cmdConvert converts, and then leads into replacing the keys it took out of
// files: until their providers refuse the old values, those are only moved.
func (a *App) cmdConvert(in []string) error {
	err := a.convert(in)
	if contains(in, "--json") {
		return err
	}
	return errors.Join(err, a.leadToReplace(a.convertAsked))
}

func (a *App) convert(in []string) error {
	if err := a.refuseAgent("converting env files"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"only", "", kMulti}, {"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}, {"no-shim", "", kBool}, {"example", "", kBool}, {"vault", "", kString}, {"need", "", kMulti}}, false)
	if err != nil {
		return err
	}
	if p.has("json") && !p.has("dry-run") && !p.has("yes") {
		return usagef("--json needs --dry-run or --yes")
	}
	only := p.multi("only")
	var needIn map[string][]string
	if need := p.multi("need"); len(need) > 0 {
		if len(p.pos)+len(only) > 0 || p.has("yes") || p.has("dry-run") || p.has("example") || p.has("vault") {
			return usagef("usage: ocluso convert --need NAME[,NAME...]")
		}
		if !a.stdinTTY() {
			return errors.New("--need asks for the key, so run it in a terminal")
		}
		if done, err := a.needPlan(need); done {
			return err
		}
		f, err := a.load()
		if err != nil {
			return err
		}
		only, needIn = need, a.needFiles(f, need)
	}
	if done, err := a.convertConfig(p); done {
		return err
	}
	if p.has("example") {
		if p.has("json") || p.has("only") || len(p.pos) > 1 {
			return usagef("usage: ocluso convert --example [FILE] [--vault VAULT] [--dry-run] [--yes]")
		}
		return a.convertExample(p)
	}
	if p.has("vault") {
		return a.convertVault(p)
	}
	ask := !p.has("yes") && !p.has("dry-run")
	files := p.pos
	if needIn != nil {
		files = nil
		for path := range needIn {
			files = append(files, path)
		}
		sort.Strings(files)
	}
	pl, err := a.planConvert(convertOptions{files: files, need: needIn, only: only, noShim: p.has("no-shim"), careful: p.has("yes")})
	if err != nil {
		return err
	}
	if p.has("json") {
		if p.has("yes") && !p.has("dry-run") {
			err = a.applyConvert(pl)
			out, said := a.Stdout, &strings.Builder{}
			a.Stdout = said
			a.printStart(pl)
			a.Stdout = out
			pl.Next = strings.Split(strings.TrimSpace(said.String()), "\n")
			pl.Replace = a.movedNow
		}
		for _, cf := range pl.Files {
			cf.Trust, cf.Notes = cf.trust, cf.notes
			if p.has("dry-run") {
				cf.planChange()
			}
		}
		return errors.Join(err, json.NewEncoder(a.Stdout).Encode(pl))
	}
	if len(pl.Files) == 0 {
		dir := envDir(".")
		hint := "name the file: ocluso convert FILE"
		for _, n := range []string{".env.example", ".env.sample", ".env.template"} {
			if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
				hint = "start from the template: cp " + n + " .env && ocluso convert"
				break
			}
		}
		if ask && a.stdinTTY() && strings.HasPrefix(hint, "start from") && len(p.pos) == 0 {
			if did, err := a.join(dir, true); did { // create it from the template
				return err
			}
		}
		return fmt.Errorf("no .env or .env.local in %s; %s", printable(tilde(dir)), hint)
	}
	a.printConvertPlan(pl)
	ready, add := pl.todo()
	var blocked []error
	for _, cf := range pl.Files {
		if cf.Error != "" && (pl.named || cf.todo() > 0) {
			blocked = append(blocked, errors.New(cf.Error))
		} else if cf.Error != "" {
			a.printf("\nSkipped: %s\n", cf.Error)
		}
	}
	if err := errors.Join(blocked...); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	if ready+add == 0 && (pl.Shim == "" || !pl.refs) {
		if len(only) > 0 && !pl.refs {
			return exitError{exitErr, "Nothing was changed."}
		}
		a.printStart(pl)
		return nil
	}
	if p.has("dry-run") {
		a.printf("\nDry run: nothing was changed.\n")
		return nil
	}
	if ask {
		if !a.stdinTTY() {
			return errors.New("nothing changed: look at it with --dry-run, then run it again with --yes")
		}
		if !a.confirm("\nGo ahead?") {
			return errors.New("aborted; nothing changed")
		}
		a.convertAsked = true
		a.askMissing(pl)
	} else if ready == 0 && pl.Shim == "" {
		a.printf("\nNothing was changed. Run this without --yes to type the missing keys.\n")
		return nil
	}
	err = a.applyConvert(pl)
	a.printConverted(pl)
	return err
}

// askMissing offers a hidden prompt for each key that has no value yet.
func (a *App) askMissing(pl *convertPlan) {
	if _, add := pl.todo(); add == 0 {
		return
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer tty.Close()
	defer quietInput(tty)()
	fmt.Fprintf(tty, "\nThese have no value yet. Paste each key (input is hidden), or press Return to skip it.\n")
	typed := map[string]string{}
	for _, cf := range pl.Files {
		for _, c := range cf.Changes {
			if c.Action != "add" {
				continue
			}
			if v, again := typed[c.Var]; again { // the same variable in .env and .env.local
				c.value = v
				continue
			}
			c.value = a.askHidden(tty, c.Var)
			typed[c.Var] = c.value
		}
	}
}

func (a *App) printConvertPlan(pl *convertPlan) {
	ready, add := pl.todo()
	switch {
	case ready+add == 0:
		a.printf("No keys to convert.\n")
	case add == 0:
		a.printf("%s to convert:\n", plural(ready, "key"))
	case ready == 0:
		a.printf("%s without a value:\n", plural(add, "key"))
	default:
		a.printf("%s to convert, %s without a value:\n", plural(ready, "key"), plural(add, "key"))
	}
	for _, cf := range pl.Files {
		if len(cf.Changes) == 0 {
			continue
		}
		note := ""
		if cf.InGit {
			note = "  (tracked by git: these keys may be somebody else's, and they stay in the history)"
		}
		a.printf("\n%s%s\n", shown(cf.File), note)
		for _, c := range cf.Changes {
			what := ""
			switch c.Action {
			case "store":
				what = "store it as " + c.Token
			case "reuse":
				what = "use " + c.Token + " (" + c.Reason + ")"
			case "add":
				what = "no value yet"
			case "keep":
				what = "stays: it " + c.Reason
			}
			a.printf("  %-28s %s\n", c.Var, what)
		}
	}
	for _, cf := range pl.Files {
		for _, h := range cf.Hazards {
			a.printf("\nCAREFUL: %s.", h)
		}
		if len(cf.Hazards) > 0 {
			a.printf("\n")
		}
	}
	if len(pl.Others) > 0 {
		a.printf("\nNot included: %s. `ocluso run` reads such a file only with --env-file; name it to convert it.\n", strings.Join(shownAll(pl.Others), ", "))
	}
	if ready+add > 0 {
		a.printf("\nKeys go into ocluso and the file keeps ocluso://NAME. Nothing else in it changes, and no plain copy is kept.\n" +
			"An app started without ocluso then gets the text ocluso://NAME instead of the key.\n")
	}
	if stores := pl.stores(); len(stores) > 0 {
		a.printf("A moved key is still the same key, and old copies of the file still hold it. Afterwards, replace at %s: %s (ocluso replace)\n",
			map[bool]string{true: "its provider", false: "their providers"}[len(stores) == 1], strings.Join(stores, ", "))
	}
	if pl.Shim != "" && pl.refs {
		a.printf("`%s` will get the keys by itself, only in folders whose .env you approved (undo: ocluso shims rm %s).\n", pl.Shim, pl.Shim)
	}
}

func shownAll(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = shown(p)
	}
	return out
}

func (a *App) printConverted(pl *convertPlan) {
	moved := false
	f, _ := a.load()
	for _, cf := range pl.Files {
		if !cf.Done {
			continue
		}
		a.printf("\n%s is converted:\n", shown(cf.File))
		for _, c := range cf.Changes {
			if c.Action != "store" && c.Action != "reuse" {
				continue
			}
			moved = moved || c.value != "" && cf.file.Entries[c.entry].Value == c.value
			note := ""
			if f != nil && f.Get(c.Token) != nil && f.Get(c.Token).AgentAccess() != "" {
				note = "  (" + f.Get(c.Token).AgentAccess() + ")"
			}
			a.printf("  %-28s %s%s\n", c.Var, dotenv.Scheme+c.Token, note)
		}
		for _, n := range cf.notes {
			a.printf("  %s\n", n)
		}
	}
	if moved {
		a.printf("\nTo put one back by hand: ocluso copy NAME, then paste it over the ocluso:// text.\n")
	}
	a.printStart(pl)
}

// printStart ends with the command that starts the app with its keys. It
// leaves out the prefix only if this terminal would really find the shim.
func (a *App) printStart(pl *convertPlan) {
	var with *convertFile
	for _, cf := range pl.Files {
		if cf.Done || cf.trust != "none" {
			with = cf
			break
		}
	}
	if with == nil {
		return
	}
	if with.trust != project.TrustOK {
		a.printf("\nReview and approve the references: ocluso trust %s\n", typedPath(with.File))
		return
	}
	a.printStartIn(filepath.Dir(with.File), with.File, pl.Start)
}

// printStartIn is printStart for the app in dir. file is the env file that
// holds its references, or "" if .ocluso.toml has them all.
func (a *App) printStartIn(dir, file, usual string) {
	start := firstNonEmpty(usual, "COMMAND")
	if uses, _ := regexp.MatchString(`(?m)^\s*(?:-\s*)?env_file\s*:`, composeText(dir)); uses && file != "" {
		a.printf("\nDocker Compose passes env_file: on as it is, so a container would get the text ocluso://NAME.\n" +
			"List those keys under environment: too, as `- NAME` without a value.\n" +
			"A container keeps the keys of its environment as long as it exists, stopped or not: `docker inspect`\n" +
			"shows them until it is removed. Remove the stopped ones there: docker compose rm\n")
	}
	cd := ""
	if dir != envDir(".") && (file != "" || dir != envRoot(".")) {
		cd = "cd " + typedPath(dir) + " && "
	}
	if file != "" && !contains(defaultEnvFiles, filepath.Base(file)) {
		a.printf("\nStart the app:  ocluso run --env-file %s -- %s\n", typedPath(file), start)
		return
	}
	f, err := a.load()
	bare, _, _ := strings.Cut(usual, " ")
	if file != "" {
		refs, _ := dotenv.Refs(file)
		set := map[string]bool{}
		for v := range refs {
			set[v] = true
		}
		modes := modeVars(dir)
		for _, v := range keys(set) {
			if why := shimHazard(v, modes); why != "" {
				a.printf("\nStart the app:  %socluso run -- %s\nThe prefix is needed for %s: it %s.\n", cd, start, v, why)
				return
			}
		}
	}
	if err == nil && bare != "" && contains(f.Settings.ExtraShims, bare) {
		if shimFirst(bare) {
			a.printf("\nStart the app as usual:  %s%s\n", cd, start)
			return
		}
		a.printf("\nStart the app:  %socluso run -- %s\n", cd, start)
		if strings.Contains(":"+os.Getenv("PATH")+":", ":"+config.ShimDir()+":") {
			a.printf("Another %s comes first on your PATH here, so the prefix is needed.\n", bare)
		} else {
			o, err := a.setupOptions(&args{})
			switch st := setup.Status(o)["shell"]; {
			case err == nil && st == "set up":
				a.printf("In a new terminal, `%s` alone is enough.\n", start)
			case err == nil && st == "left out": // their choice: a plain `ocluso setup` wouldn't connect it
				a.printf("To leave out `ocluso run --`, connect your terminal: ocluso setup --only shell\n")
			default:
				a.printf("To leave out `ocluso run --`, connect your shell once: ocluso setup\n")
			}
		}
		return
	}
	a.printf("\nStart the app:  %socluso run -- %s\n", cd, start)
}

// shimFirst reports whether this terminal runs our shim for cmd.
func shimFirst(cmd string) bool {
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if fi, err := os.Stat(filepath.Join(d, cmd)); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return physical(d) == physical(config.ShimDir())
		}
	}
	return false
}

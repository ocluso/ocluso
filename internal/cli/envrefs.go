package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/awsprofile"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/dotenv"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/redact"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/standin"
	"github.com/ocluso/ocluso/internal/store"
)

// References in .env files: API_KEY=ocluso://API_KEY. The file is a request,
// like .ocluso.toml: envGate.refs holds only what the user approved, and
// nothing else may reach injection.

// defaultEnvFiles are read by `ocluso run` and shims, later ones winning.
var defaultEnvFiles = []string{".env", ".env.local"}

type envGate struct {
	refs    map[string]string // variable -> token, from approved files
	from    map[string]string // variable -> the file that decides it
	sets    map[string]bool   // every variable the files assign, in any way
	blocked []*envRequest     // files whose references were not approved
	named   bool              // the user named the files (--env-file)
	open    map[string]bool   // approved variables no token stands for yet
	ignored []string          // lines with an address that can't be used
	links   []string          // tokens that a linked config file brings in
	drop    []string          // variables of linked files that are not for this command
}

type envRequest struct {
	project.EnvFile
	state string
	named bool
}

// envRoot is the top of the working tree that dir is in, or dir itself.
// Unlike repoRoot it never jumps to another checkout: a ".git" file that came
// with a download could point at a folder whose .env you approved.
func envRoot(dir string) string {
	dir = physical(dir)
	home := physical(config.Home())
	for d := dir; d != home && d != filepath.Dir(d); d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return d
		}
	}
	return dir
}

// envDir is the folder whose env files apply in dir: dir if it has any, else
// the repository's root.
func envDir(dir string) string {
	dir = physical(dir)
	if len(envFilesAt(dir)) > 0 {
		return dir
	}
	return envRoot(dir)
}

// envFilesAt lists the default env files in dir. A folder called .env is
// usually a Python environment.
func envFilesAt(dir string) []string {
	var out []string
	for _, n := range defaultEnvFiles {
		p := filepath.Join(dir, n)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

// loadTrust reads the approvals. If that fails, nothing is approved.
func (a *App) loadTrust(what string) *project.Trust {
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		a.eprintf("ocluso: warning: cannot read the trusted-projects list (%v); treating %s as untrusted\n", err, what)
		return &project.Trust{}
	}
	return tr
}

// lookupEnv reads the references that apply in dir, or those in files.
func (a *App) lookupEnv(dir string, files []string) (envGate, error) {
	g := envGate{refs: map[string]string{}, from: map[string]string{}, sets: map[string]bool{}, open: map[string]bool{}, named: len(files) > 0}
	if !g.named {
		files = envFilesAt(envDir(dir))
	}
	asked := map[string]string{}
	ignored := []string{}
	var reqs []*envRequest
	for _, p := range files {
		abs, err := filepath.Abs(p)
		if err != nil {
			return g, err
		}
		file, err := dotenv.Load(abs)
		if err != nil {
			if g.named {
				return g, err
			}
			if !errors.Is(err, dotenv.ErrNotFile) && !errors.Is(err, os.ErrNotExist) {
				a.eprintf("ocluso: warning: %v\n", err)
			}
			continue
		}
		refs, err := file.Refs()
		if err != nil {
			return g, err
		}
		// A later file decides every variable it assigns, approved or not: the
		// key of an earlier file would be the wrong one.
		for v := range file.Sets() {
			g.sets[v] = true
			delete(asked, v)
			delete(g.from, v)
		}
		for v, t := range refs {
			asked[v], g.from[v] = t, abs
		}
		for _, e := range file.Entries {
			if e.BadAddr {
				ignored = append(ignored, fmt.Sprintf("%s:%d is left to your app: %s", printable(abs), e.Line, e.Problem))
			}
		}
		if len(refs) > 0 {
			reqs = append(reqs, &envRequest{EnvFile: project.EnvFile{Path: abs, Refs: refs}, named: g.named})
		}
	}
	if len(asked) == 0 {
		return g, nil
	}
	tr := a.loadTrust("env files")
	f, err := a.load()
	if err != nil {
		return g, err
	}
	for _, r := range reqs {
		r.state = tr.EnvState(&r.EnvFile)
		left := map[string]string{}
		for v, t := range r.Refs {
			if g.from[v] == r.Path {
				left[v] = t
			}
		}
		if r.state == project.TrustOK {
			g.ignored = ignored // without approval another tool may be in charge, such as op run
			ready, open := resolveRefs(left, tr.EnvFiles[r.Key()].Uses, r.Key(), f)
			for v, t := range ready {
				g.refs[v] = t
			}
			for v := range open {
				g.open[v] = true
			}
		} else if len(left) > 0 {
			g.blocked = append(g.blocked, r)
		}
	}
	return g, nil
}

// resolveRefs says which token each approved variable of an env file gets, and
// which variables have none that may stand for them yet.
func resolveRefs(refs, uses map[string]string, file string, f *store.File) (ready map[string]string, open map[string]bool) {
	ready, open = map[string]string{}, map[string]bool{}
	for v, t := range refs {
		// An address only ever works through the entry approved for
		// it, and a name never leads to another repository's entry.
		own := f.Get(t)
		switch {
		case uses[v] != "" && (standsFor(f.Get(uses[v]), file, t) || !project.IsAddress(t)):
			ready[v] = uses[v]
		case project.IsAddress(t), own != nil && own.Repo != "" && own.Repo != file:
			open[v] = true
		default:
			ready[v] = t
		}
	}
	return ready, open
}

// deny tells the user (or agent) that references were ignored, and records it.
func (a *App) denyEnv(g envGate, via, command string) {
	for _, r := range g.blocked {
		names, fix := displayNames(r.Names()), "Review and allow it: ocluso trust"
		if r.named {
			fix += " " + shellQuote(r.Path)
		}
		if a.Agent {
			f, _ := a.load()
			names = requestedForAgent(f, r.Names())
			fix = "Ask the user to run `ocluso trust` in " + printable(filepath.Dir(r.Path)) + " (agents cannot approve it)"
			if r.named {
				fix = "Ask the user to run `ocluso trust " + printable(r.Path) + "` (agents cannot approve it)"
			}
		}
		a.eprintf("ocluso: %s %s, so the tokens it refers to (%s) were NOT injected. %s\n", printable(r.Path), trustWhy(r.state), names, printable(fix))
		a.audit(audit.Entry{Event: "denied", Via: via, Tokens: r.Names(), Command: command, Result: "env file not trusted (" + r.state + ")"})
	}
}

// standsFor reports whether t may still be used for an approved address. Its
// name could have been given to another repository's key since.
func standsFor(t *store.Token, file, addr string) bool {
	return t != nil && (t.Repo == "" || t.Repo == file || project.BareAddress(t.From) == addr)
}

// refVars lists the approved variables, set up or not.
func refVars(g envGate) []string {
	set := map[string]bool{}
	for v := range g.refs {
		set[v] = true
	}
	for v := range g.open {
		set[v] = true
	}
	return keys(set)
}

func trustWhy(state string) string {
	switch state {
	case project.TrustChanged:
		return "has changed since you trusted it"
	case project.TrustReplaced:
		return "is in a directory that replaced the one you trusted"
	}
	return "is not trusted on this machine"
}

// refsEnv tells an ocluso further down (a shim inside `npm run`) which
// variables came from an env file, as VAR=TOKEN pairs without values. A
// folder's own .env may replace those, but nothing that somebody chose.
const refsEnv = "OCLUSO_ENV_REFS"

func outerRefs() map[string]string {
	out := map[string]string{}
	if os.Getenv(runner.ActiveEnv) == "" {
		return out
	}
	for _, p := range strings.Split(os.Getenv(refsEnv), ",") {
		if v, t, ok := strings.Cut(p, "="); ok {
			out[v] = t
		}
	}
	return out
}

// addEnvRefs puts the approved references into r, after everything else is in
// it. Only the variable in the file is set, never the token's usual one.
//
// Who wins, per variable: -t and -e (typed), then `ocluso use`, then the env
// file, then .ocluso.toml and tokens bound to the command. With shim, a
// variable already in the environment wins too, as it does for every .env
// loader: `API_KEY=test npm test` must not get the real key.
//
// strict (`ocluso run`) makes a reference that can't be filled an error, so
// the program never starts with the text ocluso://... where a key should be.
func (a *App) addEnvRefs(f *store.File, r *resolved, g envGate, typed, shim bool, cmd string) error {
	if len(g.refs) > 0 {
		if err := a.sameConfig(); err != nil {
			return err
		}
	}
	strict := !shim
	fixed := map[string]bool{}
	if typed {
		for v := range r.env {
			fixed[v] = true
		}
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	nested := os.Getenv(runner.ActiveEnv) != ""
	outer := outerRefs()
	passOn := map[string]string{}
	for v, t := range outer {
		now, set := os.LookupEnv(v)
		if _, injected := r.env[v]; injected || !set {
			continue
		}
		passOn[v] = t
		if !g.sets[v] || g.refs[v] == t {
			continue
		}
		// This folder's own file says something else. Drop the outer folder's
		// key, unless the variable was changed on the way here: that is a choice.
		if old := f.Get(t); old != nil && old.AWSProfile == "" && a.barred(old) == "" {
			read := kr.Fetch
			if a.needsApproval(old.Name) { // only compared, not handed out
				read = kr.Get
			}
			if isTouch(old) { // recognised by its fingerprint, not worth a prompt
				read = func(string) (string, error) {
					if f.Locked(now) == old {
						return now, nil
					}
					return "", nil
				}
			}
			if val, err := read(t); standin.Is(now) || err == nil && val == now {
				r.env[v] = runner.Unset
			}
		}
		delete(passOn, v)
	}
	want := map[string]string{}
	var open []string
	for v := range g.open {
		now, set := os.LookupEnv(v)
		_, injected := r.env[v]
		if !fixed[v] && !((shim || nested) && !g.named && set && !injected && !dotenv.IsRef(now)) {
			open = append(open, v)
		}
	}
	if len(open) > 0 {
		sort.Strings(open)
		msg := fmt.Sprintf("%s asks for %s, which is not set up on this machine yet. Finish with: ocluso trust", printable(g.from[open[0]]), strings.Join(open, ", "))
		if strict {
			return errors.New("not run: " + msg)
		}
		a.eprintf("ocluso: warning: %s\n", msg)
	}
	for v, t := range g.refs {
		now, set := os.LookupEnv(v)
		_, injected := r.env[v]
		keep := (shim || nested) && !g.named && set && !injected && !dotenv.IsRef(now)
		if keep && !nested {
			a.eprintf("ocluso: $%s is already set here, so %s was not used for it\n", v, filepath.Base(g.from[v]))
		}
		if !keep && !fixed[v] {
			want[v] = t
		}
	}

	// `ocluso use`: in this folder another token stands in for the usual one.
	if len(want) > 0 {
		if sel := envKeys(f, ".", cmd, want); len(sel.must) > 0 {
			u, err := a.resolveTokens(f, sel.must, sel.aliases, strict, cmd)
			if err == nil {
				a.warnUnread(u)
				err = sel.enforce(u)
			}
			if err != nil {
				return err
			}
			for v, val := range u.env {
				if !fixed[v] {
					r.env[v] = val
				}
			}
			r.add(u.names, u.secrets)
			r.held = append(r.held, u.held...)
		}
	}

	// AWS credentials are a set: never complete one with half of another.
	if set := awsSubset(want); len(set) > 0 {
		have := false
		for _, v := range awsprofile.EnvNames {
			_, ok := r.env[v]
			have = have || ok && r.env[v] != runner.Unset
		}
		pair := want["AWS_ACCESS_KEY_ID"] != "" && want["AWS_SECRET_ACCESS_KEY"] != ""
		drop := ""
		switch {
		case shim && awsprofile.Chosen() && r.env["AWS_ACCESS_KEY_ID"] != runner.Unset:
			drop = "the environment already chooses AWS credentials"
		case have && (typed || !pair):
			drop = "another token already provides AWS credentials"
		case have:
			for _, v := range awsprofile.EnvNames {
				delete(r.env, v)
			}
		}
		if drop != "" {
			for _, v := range set {
				delete(want, v)
			}
			a.eprintf("ocluso: %s from the env file not used: %s\n", strings.Join(set, ", "), drop)
		}
	}

	vars := make([]string, 0, len(want))
	for v := range want {
		vars = append(vars, v)
	}
	sort.Strings(vars)
	if err := policyBroken(); err != nil && len(vars) > 0 {
		return err
	}
	missing := map[string]bool{}
	var files []string
	for _, v := range vars {
		if f.Get(want[v]) == nil {
			missing[want[v]] = true
			if !contains(files, printable(g.from[v])) {
				files = append(files, printable(g.from[v]))
			}
		}
	}
	if len(missing) > 0 {
		var cmds []string
		for _, n := range keys(missing) {
			cmds = append(cmds, "ocluso add "+n)
		}
		msg := fmt.Sprintf("%s refers to %s not stored on this machine: %s\n  Add it: %s", strings.Join(files, " and "),
			plural(len(missing), "key"), strings.Join(keys(missing), ", "), strings.Join(cmds, "; "))
		if strict {
			return errors.New("not run: " + msg)
		}
		a.eprintf("ocluso: warning: %s\n", msg)
	}
	values := map[string]string{}
	for _, s := range r.secrets { // don't ask twice for one command
		if t := f.Get(s.Name); (isTouch(t) || t != nil && t.Store == holderStore) && !shortLived(f, t) {
			values[s.Name] = s.Value
		}
	}
	for _, v := range vars {
		t := f.Get(want[v])
		if t == nil {
			continue
		}
		val, ok := values[t.Name]
		if h := a.held(t); h != "" && t.KeyFile == nil && a.barred(t) == "" {
			r.keep(t, h, nil)
			val, ok = h, true
		}
		if !ok {
			var err error
			tried := false // to read it
			why := a.barred(t)
			switch {
			case t.Kube != nil || t.KeyFile != nil:
				err = notPlain(t)
			case t.AWSProfile != "":
				err = fmt.Errorf("%s is an AWS profile, which can't fill one variable; use `ocluso run -t %s`", t.Name, t.Name)
			case shortLived(f, t):
				err = fmt.Errorf("%s is short-lived, which takes three variables; use `ocluso run -t AWS_ACCESS_KEY_ID -t AWS_SECRET_ACCESS_KEY`", t.Name)
			case why != "":
				err = fmt.Errorf("token %s is %s; ask the user to run this command", t.Name, why)
				a.audit(audit.Entry{Event: "denied", Via: "cli", Tokens: []string{t.Name}, Command: cmdline(), Result: why})
			default:
				raw := false
				tried = true
				if t.Store == holderStore {
					if val, raw, err = a.holderRaw(t, cmd); err != nil && a.keptFromAgent(f, t, kr) {
						err = withheldErr{err}
					}
				}
				if raw || err != nil {
					break
				}
				if val, err = kr.Fetch(t.Name); err != nil {
					if t.Store == holderStore && approvalErr(err) == nil {
						a.logRawRefused(t, cmd, r)
					}
					mine := a.withheld(err) || t.Store == holderStore || t.Store == brokerStore // those two never hand out the key itself
					if err = firstErr(approvalErr(err), fmt.Errorf("cannot read %s from %s: %v", t.Name, storeLabel(kr.StoreName(t.Name)), err)); mine {
						err = withheldErr{err}
					}
				} else if val == "" || dotenv.IsRef(val) {
					err = fmt.Errorf("%s holds no key; store it again: ocluso rotate %s", t.Name, t.Name)
				}
			}
			if err != nil && strict {
				return fmt.Errorf("not run: %w", err)
			}
			if err != nil && tried && !a.withheld(err) {
				r.miss(t.Name, fmt.Sprintf("$%s not set: %v", v, err))
				continue
			}
			if err != nil {
				a.eprintf("ocluso: $%s not set: %v\n", v, err)
				continue
			}
			values[t.Name] = val
			r.add([]string{t.Name}, []redact.Secret{{Name: t.Name, Value: val}})
		}
		r.env[v] = val
		if !g.named {
			passOn[v] = t.Name
		}
	}
	if values[want["AWS_ACCESS_KEY_ID"]] != "" && values[want["AWS_SECRET_ACCESS_KEY"]] != "" && r.env["AWS_SESSION_TOKEN"] == "" {
		r.env["AWS_SESSION_TOKEN"] = runner.Unset // it would belong to other credentials
	}
	var pairs []string
	for v, t := range passOn {
		pairs = append(pairs, v+"="+t)
	}
	sort.Strings(pairs)
	if len(pairs) > 0 {
		r.env[refsEnv] = strings.Join(pairs, ",")
	} else if len(outer) > 0 {
		r.env[refsEnv] = runner.Unset
	}
	return nil
}

// envKeys decides which keys stand in, in dir, for those an env file's
// references name. What `ocluso use` decides is taken out of want; the rest of
// want is given as the file has it. `ocluso which` asks it too.
func envKeys(f *store.File, dir, cmd string, want map[string]string) selection {
	sel := applyUses(f, dir, cmd, nil, want, false, false)
	if len(sel.must) == 0 {
		return sel
	}
	for v, t := range sel.aliases {
		if !contains(sel.must, t) {
			delete(sel.aliases, v)
		}
	}
	for _, c := range usesIn(f, dir) {
		for v := range want {
			if c.vars[v] {
				delete(want, v)
			}
		}
	}
	return sel
}

func awsSubset(want map[string]string) []string {
	var out []string
	for _, v := range awsprofile.EnvNames {
		if want[v] != "" {
			out = append(out, v)
		}
	}
	return out
}

func (r *resolved) add(names []string, secrets []redact.Secret) {
	for _, n := range names {
		if !contains(r.names, n) {
			r.names = append(r.names, n)
		}
	}
	r.secrets = append(r.secrets, secrets...)
}

// otherModes says which files for one mode (.env.development) also set one of
// vars in dir. An app started without ocluso would use those.
func otherModes(dir string, vars map[string]string) string {
	files, both := []string{}, map[string]bool{}
	for _, p := range envFilesListed(dir) {
		file, err := dotenv.Load(p)
		if err != nil || contains(defaultEnvFiles, filepath.Base(p)) {
			continue
		}
		hit := false
		for v := range file.Sets() {
			if vars[v] != "" {
				both[v], hit = true, true
			}
		}
		if hit {
			files = append(files, printable(filepath.Base(p)))
		}
	}
	if len(files) == 0 {
		return ""
	}
	return fmt.Sprintf("Note: %s is also set in %s, but `ocluso run` reads only .env and .env.local.\n  To use another file as well: ocluso run --env-file .env --env-file %s -- COMMAND\n",
		strings.Join(keys(both), ", "), strings.Join(files, ", "), files[0])
}

// envBriefing tells an agent about the references in the current folder.
func (a *App) envBriefing(f *store.File) string {
	g, err := a.lookupEnv(".", nil)
	if err != nil {
		return ""
	}
	out := ""
	if len(g.refs) > 0 {
		set := map[string]bool{}
		for _, t := range g.refs {
			set[t] = true
		}
		out = "The .env here refers to stored tokens as ocluso://NAME (" + strings.Join(keys(set), ", ") + "). Start the app with `ocluso run -- <cmd>` so it gets the real values.\n"
	}
	for _, r := range g.blocked {
		out += "The env file " + filepath.Base(r.Path) + " here refers to tokens (" + requestedForAgent(f, r.Names()) + ") the user has NOT approved, so they are not injected. Ask the user to run `ocluso trust` here (you cannot).\n"
	}
	return out
}

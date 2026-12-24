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
	"github.com/DeeAjayi/ocluso/internal/runner"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// `ocluso convert FILE` for config files other than .env. A linked file keeps
// its program's own ${VAR} form; any other file keeps ocluso://NAME, for
// `ocluso run --file`. A key is only moved if the program then fails without
// ocluso, instead of quietly running without its key.

type configConvert struct {
	File    string           `json:"file"`
	Kind    string           `json:"kind"` // tfvars | npmrc | yarnrc | compose | file
	Changes []*convertChange `json:"changes"`
	InGit   bool             `json:"in_git"`
	Error   string           `json:"error,omitempty"`
	Unread  string           `json:"unread,omitempty"` // parts that could not be looked into
	Done    bool             `json:"done"`
	// Secrets are a Compose file's keys that containers get in their
	// environment, and whether they could be Compose secrets instead.
	Secrets []*composeSecret `json:"compose_secrets,omitempty"`
	doc     *configDoc
	state   string            // approval before; "" = it asked for nothing
	env     map[string]string // variable -> token, for what is linked now
	vars    map[int]string    // the variable each value comes from
}

type configPlan struct {
	Files []*configConvert `json:"files"`
	Shims []string         `json:"shims"` // commands to add, as with `ocluso shims add`
	// Replace: after --yes, the keys that came out of plain text and are
	// still the same keys, until `ocluso replace` or `rotate`.
	Replace []string `json:"replace,omitempty"`
}

// selfRead are files whose program reads them by itself and has no form for a
// variable that fails loudly when it is missing.
var selfRead = []struct {
	re  *regexp.Regexp
	why string
}{
	{regexp.MustCompile(`^gradle\.properties$`), "belongs to Gradle: a build that looks a property up with findProperty would quietly go on without it"},
	{regexp.MustCompile(`^(?:application|bootstrap)(?:-.+)?\.(?:ya?ml|properties)$`), "belongs to Spring: the file is built into the app, so the app would lose its key wherever it runs"},
	{regexp.MustCompile(`^(?:appsettings|local\.settings)(?:\..+)?\.json$`), "belongs to .NET: the setting would be empty or wrong without an error; use `dotnet user-secrets`"},
	{regexp.MustCompile(`^(?:pip\.conf|pip\.ini|uv\.toml)$`), "belongs to pip: without its index address it would quietly use the public one"},
	{regexp.MustCompile(`^(?:database|secrets|cable|storage)\.yml$`), `belongs to Rails: write <%= ENV.fetch("NAME") %> there yourself if every place that runs the app sets NAME`},
	{regexp.MustCompile(`^wrangler\.(?:toml|jsonc?)$`), "belongs to wrangler: use `wrangler secret put`"},
	{regexp.MustCompile(`^(?:package|composer|tsconfig|deno)\.jsonc?$|^(?:Cargo|pyproject)\.toml$|^(?:pom|settings)\.xml$|^(?:angular|firebase|vercel)\.json$`), "belongs to a tool that reads it by itself"},
	{regexp.MustCompile(`\.tfvars\.json$|\.(?:tf|tofu)$|\.tf\.json$`), "is loaded by tofu and terraform themselves; only terraform.tfvars, *.auto.tfvars and files for -var-file can be converted"},
}

func notConvertible(d *configDoc) string {
	base, dir := filepath.Base(d.path), filepath.Dir(d.path)
	home := physical(config.Home())
	if rel, err := filepath.Rel(home, d.path); err == nil && strings.HasPrefix(rel, ".") && !strings.HasPrefix(rel, "..") {
		if d.kind == kindNpmrc || d.kind == kindYarnrc {
			return "counts in every folder, so a project you download could ask for the same variable and get your key"
		}
		return "belongs to a program that reads it by itself"
	}
	if d.kind != kindFile {
		return ""
	}
	for _, s := range selfRead {
		if s.re.MatchString(base) {
			return s.why
		}
	}
	if b := filepath.Base(dir); strings.HasPrefix(base, ".") || b == "group_vars" || b == "host_vars" || strings.HasPrefix(b, ".") {
		return "belongs to a program that reads it by itself"
	}
	return ""
}

var camelRe = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// envStyle turns dbPassword or db-password into DB_PASSWORD.
func envStyle(s string) string {
	s = suffix(camelRe.ReplaceAllString(s, "${1}_$2"))
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		s = "KEY_" + s
	}
	return s
}

var vagueRe = regexp.MustCompile(`^(?:API_?KEY|ACCESS_?KEY|SECRET_?KEY|PRIVATE_?KEY|CLIENT_SECRET|AUTH_TOKEN|ACCESS_TOKEN|PASSWORD|PASSWD|PASS|TOKEN|SECRET|CREDENTIAL|KEY|VALUE)S?$`)

// entryName says what a value is called: for the plan, and for its token.
func entryName(d *configDoc, v conffile.Value) (label, name string) {
	switch d.kind {
	case kindNpmrc:
		return v.Path, map[string]string{"_password": "NPM_PASSWORD", "_auth": "NPM_AUTH"}[v.Key]
	case kindYarnrc:
		if v.Key == "npmAuthIdent" {
			return v.Path, "NPM_AUTH"
		}
		return v.Path, ""
	case kindCompose:
		if s, k, _, ok := composeEntry(v); ok {
			return s + ": " + k, k
		}
	}
	name = envStyle(v.Key)
	if vagueRe.MatchString(name) { // database.password, not just password
		parts := strings.FieldsFunc(v.Path, func(r rune) bool { return strings.ContainsRune(".[]@", r) })
		if len(parts) > 1 && parts[len(parts)-1] == v.Key {
			name = envStyle(parts[len(parts)-2]) + "_" + name
		}
	}
	if len(name) > 60 {
		name = name[len(name)-60:]
	}
	return v.Path, strings.Trim(name, "_")
}

func brief(s string) string {
	if len(s) > 60 {
		return project.Quote(s)
	}
	return printable(s)
}

// planConfig works out what to do with one file.
func (a *App) planConfig(f *store.File, tr *project.Trust, st *convertStore, d *configDoc, only []string, seen map[string]bool) *configConvert {
	cc := &configConvert{File: d.path, Kind: d.kind, Changes: []*convertChange{}, Unread: unread(d.conf), doc: d, env: map[string]string{}, vars: map[int]string{}}
	old := tr.Files[(&project.ConfigFile{Path: d.path}).Key()]
	req, err := d.request(f, old, false)
	if err != nil {
		cc.Error = err.Error()
		return cc
	}
	if len(req.Refs)+len(old.Env) > 0 {
		cc.state = tr.FileState(req)
	}
	why := notConvertible(d)
	if why == "" && d.kind == kindNpmrc {
		why = npmOnly(filepath.Dir(d.path))
	}
	tf := (*tfModule)(nil)
	if d.kind == kindTfvars {
		tf = readModule(d.path)
	}
	all := &dotenv.File{}
	entries := make([]dotenv.Entry, len(d.conf.Values))
	for i, v := range d.conf.Values {
		_, name := entryName(d, v)
		e := dotenv.Entry{Var: firstNonEmpty(name, "NPM_TOKEN"), Line: v.Line, Value: v.Text, Problem: strings.TrimPrefix(v.Problem, "it ")}
		if d.kind == kindCompose {
			if _, _, val, ok := composeEntry(v); ok {
				e.Value = val
			}
		}
		// In the linked kinds a $ means something to the program. Elsewhere only
		// what looks like the program's own placeholder does.
		if strings.Contains(e.Value, "$") && d.kind != kindTfvars && d.kind != kindFile || d.kind == kindFile && placeholderRe.MatchString(e.Value) {
			e.Problem = dollarProblem
		}
		if e.Problem != "" {
			e.Value = ""
		}
		entries[i] = e
		all.Entries = append(all.Entries, e)
	}
	c := newClassifier(f, all, nil)
	c.times = map[string]int{}
	for i, v := range d.conf.Values {
		e := entries[i]
		label, _ := entryName(d, v)
		asked := contains(only, label) || contains(only, v.Path) || contains(only, v.Key) || contains(only, e.Var) || contains(only, label[strings.LastIndexByte(label, ' ')+1:])
		if asked {
			for _, o := range []string{label, v.Path, v.Key, e.Var, label[strings.LastIndexByte(label, ' ')+1:]} {
				seen[o] = true
			}
		}
		if len(only) > 0 && !asked || v.Token != "" || e.Problem == dollarProblem && (d.kind == kindFile || onlyVarRe.MatchString(d.valueText(v))) {
			continue
		}
		if d.kind == kindNpmrc && !npmUseRe.MatchString(v.Path) && !contains([]string{"_authToken", "_auth", "_password"}, v.Key) ||
			d.kind == kindYarnrc && v.Key != "npmAuthToken" && v.Key != "npmAuthIdent" {
			continue
		}
		c.times[e.Var], c.only = 1, nil
		if asked {
			c.only = []string{e.Var}
		}
		kind, reason := c.look(e)
		if kind == notKey || kind == emptyKey {
			continue
		}
		ch := &convertChange{Var: brief(label), Line: v.Line, entry: i, Action: "keep", Reason: reason}
		if d.kind == kindFile || d.kind == kindTfvars { // by the name that is in the file
			ch.Reason = strings.ReplaceAll(reason, "--only "+e.Var, "--only "+brief(v.Key))
		}
		cc.Changes = append(cc.Changes, ch)
		if kind != plainKey {
			continue
		}
		ch.plain, ch.possible = e.Value, c.possible(e)
		if ch.Reason = why; ch.Reason == "" {
			ch.Reason = d.obstacle(v, tf)
		}
		if ch.Reason != "" {
			continue
		}
		token := st.names[e.Value]
		ch.Action, ch.Reason = "reuse", "the same key is already stored"
		if token == "" {
			ch.Action, ch.Reason = "store", ""
			token = freeName(f, filepath.Dir(d.path), e.Var, false, st.planned)
		}
		if token == "" {
			ch.Action, ch.Reason = "keep", "needs a name; store it yourself: ocluso add NAME"
			continue
		}
		if t := f.Get(token); t != nil && (wantsStandIn(t) || t.Repo != "") {
			ch.Action, ch.Reason = "keep", "is the same key as "+token+", which programs only get through a stand-in"
			if t.Repo != "" {
				ch.Reason = "is the same key as " + token + ", which was added for " + printable(tilde(filepath.Dir(t.Repo)))
			}
			continue
		}
		x, r := d.pickVar(v, token, old.Env, cc.env, linkedNear(tr, d.path))
		if r != "" {
			ch.Action, ch.Reason = "keep", r
			continue
		}
		if cc.vars[i] = x; x != "" {
			cc.env[x] = token
		}
		if ch.Action == "store" {
			st.planned[token], st.names[e.Value] = true, token
		}
		ch.Token, ch.value = token, e.Value
	}
	approved := map[string]string{}
	if cc.state == project.TrustOK {
		approved = old.Env
	}
	cc.Secrets = d.composeSecrets(cc.vars, approved)
	if why != "" && len(cc.Changes) == 0 && d.kind == kindFile {
		cc.Error = fmt.Sprintf("%s was left alone: it %s", shown(d.path), why)
	}
	if cc.todo() > 0 {
		cc.InGit = st.kr != nil && gitTracked(d.path) // not for a report
		if err := d.file.Writable(); err != nil {
			cc.Error = err.Error()
		} else if _, err := d.rewrite(cc.Changes, cc.vars); err != nil { // before anything is stored
			cc.Error = shown(d.path) + ": " + err.Error()
		}
	}
	return cc
}

const dollarProblem = "contains a $, which its program may replace"

var placeholderRe = regexp.MustCompile(`\$\{|\$\(|\{\{|<%|%\(|^\$[A-Za-z_]+$`)

func (d *configDoc) valueText(v conffile.Value) string {
	if d.kind == kindCompose {
		if _, _, val, ok := composeEntry(v); ok {
			return val
		}
	}
	return v.Text
}

func (c *configConvert) todo() (n int) {
	for _, ch := range c.Changes {
		if ch.Action != "keep" {
			n++
		}
	}
	return n
}

// obstacle says why this value has to stay, or "".
func (d *configDoc) obstacle(v conffile.Value, tf *tfModule) string {
	switch d.kind {
	case kindTfvars:
		return tf.obstacle(v.Path)
	case kindNpmrc:
		if !npmUseRe.MatchString(v.Path) {
			return "is not tied to a registry, so npm refuses or ignores it"
		}
	case kindCompose:
		if _, _, _, ok := composeEntry(v); !ok {
			return "is not under a service's environment:"
		}
	}
	return ""
}

// pickVar chooses the variable a linked file takes the key from ("" for other
// files), or says why there is none. It is not the token's own variable, which
// is named after this folder and would mean little to anybody else.
func (d *configDoc) pickVar(v conffile.Value, token string, linked, taken, near map[string]string) (name, why string) {
	base := ""
	switch d.kind {
	case kindFile:
		return "", ""
	case kindTfvars:
		x := "TF_VAR_" + v.Path
		return x, d.varObstacle(x, token, linked)
	case kindCompose:
		// Not the container's GITHUB_TOKEN or AWS key as it is: that would also
		// change what docker and the programs around it do.
		s, k, _, _ := composeEntry(v)
		base = envStyle(s) + "_" + k
	default:
		_, n := entryName(d, v)
		base = firstNonEmpty(d.vars[v.Line], firstNonEmpty(n, "NPM_TOKEN"))
	}
	for _, m := range []map[string]string{taken, linked} {
		var have []string
		for x, t := range m {
			if t == token && d.varObstacle(x, token, linked) == "" {
				have = append(have, x)
			}
		}
		if sort.Strings(have); len(have) > 0 {
			return have[0], ""
		}
	}
	if d.kind == kindCompose && likeAService(base) { // a service called github with a TOKEN
		base = "APP_" + base
	}
	for i := 1; i < 10; i++ {
		x := base
		if i > 1 {
			x = fmt.Sprintf("%s_%d", base, i)
		}
		if t := firstNonEmpty(taken[x], near[x]); t != "" && t != token {
			continue
		}
		if why = d.varObstacle(x, token, linked); why == "" {
			return x, ""
		}
	}
	return "", firstNonEmpty(why, "needs a variable, and every name for it is taken")
}

// linkedNear returns what other files above, below and beside path are linked
// to: `ocluso run` sets all of those at once.
func linkedNear(tr *project.Trust, path string) map[string]string {
	out := map[string]string{}
	key := (&project.ConfigFile{Path: path}).Key()
	dir := filepath.Dir(key) + "/"
	for p, g := range tr.Files {
		if o := filepath.Dir(p) + "/"; p != key && (strings.HasPrefix(o, dir) || strings.HasPrefix(dir, o)) {
			for x, t := range g.Env {
				out[x] = t
			}
		}
	}
	return out
}

// varObstacle says why name can't stand for the token in this file, or "".
func (d *configDoc) varObstacle(name, token string, linked map[string]string) string {
	if name == "" {
		return ""
	}
	if project.UnsafeVar(name) {
		return "would need $" + name + ", which controls how programs run"
	}
	if linked[name] != "" && linked[name] != token {
		return "would need $" + name + ", which is linked to another key here"
	}
	if d.kind == kindTfvars {
		return ""
	}
	if _, found := d.uses(map[string]string{name: token}); found[name] && linked[name] != token {
		return "would need $" + name + ", which this file already uses for something"
	}
	if d.kind == kindCompose { // Compose falls back to the .env beside it
		for _, n := range defaultEnvFiles {
			if e, err := dotenv.Load(filepath.Join(filepath.Dir(d.path), n)); err == nil && e.Sets()[name] {
				if r, err := e.Refs(); err != nil || r[name] != token {
					return "would need $" + name + ", which " + n + " sets to something else"
				}
			}
		}
	}
	return ""
}

// rewrite returns the file with the planned changes. Every other byte stays.
func (d *configDoc) rewrite(changes []*convertChange, vars map[int]string) (string, error) {
	tokens, swaps, lines := map[int]string{}, map[int][2]string{}, map[int]string{}
	for _, c := range changes {
		if c.Action == "keep" {
			continue
		}
		v := d.conf.Values[c.entry]
		switch d.kind {
		case kindFile:
			tokens[c.entry] = c.Token
		case kindTfvars:
			lines[v.Line] = v.Path
		case kindCompose:
			// :? makes Compose stop if the variable is missing.
			swaps[c.entry] = [2]string{c.value, "${" + vars[c.entry] + ":?start it with ocluso}"}
		default:
			swaps[c.entry] = [2]string{c.value, "${" + vars[c.entry] + "}"}
		}
	}
	switch d.kind {
	case kindFile:
		out, err := d.conf.Replace(tokens)
		if err != nil {
			return "", err
		}
		// Filled in again, it must give the program what it gets today.
		back, err := conffile.Parse(d.conf.Format, out)
		if err != nil {
			return "", err
		}
		values := map[string]string{}
		for _, c := range changes {
			if c.Action != "keep" {
				values[c.Token] = c.value
			}
		}
		for _, v := range back.Values {
			if v.Token != "" && values[v.Token] == "" {
				values[v.Token] = "x" // a reference that was there before
			}
		}
		if _, _, err = back.Fill(values); err != nil {
			return "", err
		}
		return out, nil
	case kindTfvars:
		return rewriteTfvars(d.file.Src, lines)
	}
	return d.conf.SwapText(swaps)
}

// --- tofu and terraform ---------------------------------------------------------

var tfLineRe = regexp.MustCompile(`^(\x{feff}?[ \t]*)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*=[ \t]*"(?:[^"\\]|\\.)*"([ \t]*(?:(?:#|//).*)?)$`)

// rewriteTfvars turns assignments into comments. The line has to go: a value
// in the file wins over TF_VAR_name.
func rewriteTfvars(src string, names map[int]string) (string, error) {
	l := strings.Split(src, "\n")
	for n, name := range names {
		line, cr := strings.CutSuffix(l[n-1], "\r")
		m := tfLineRe.FindStringSubmatch(line)
		if m == nil || m[2] != name {
			return "", fmt.Errorf("line %d: write it as %s = \"...\" on a line of its own first", n, name)
		}
		l[n-1] = m[1] + "# " + name + " comes from ocluso as TF_VAR_" + name + m[3]
		if cr {
			l[n-1] += "\r"
		}
	}
	out := strings.Join(l, "\n")
	before, err := conffile.Parse(conffile.HCL, src)
	if err != nil {
		return "", err
	}
	after, err := conffile.Parse(conffile.HCL, out)
	if err != nil {
		return "", err
	}
	for _, name := range names {
		delete(before.Attrs, name)
	}
	same := len(before.Attrs) == len(after.Attrs)
	for k, v := range before.Attrs {
		same = same && after.Attrs[k] == v
	}
	if !same {
		return "", errors.New("the changed file would not read the same, so nothing was written; edit it by hand")
	}
	return out, nil
}

// tfModule is what the folder of a .tfvars file says about its variables.
type tfModule struct {
	problem string
	attrs   []map[string]string // of each .tf file
	others  map[string]string   // variable -> another .tfvars file that sets it
}

func readModule(path string) *tfModule {
	m := &tfModule{others: map[string]string{}}
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		m.problem = "is in a folder that can't be read"
	}
	for _, e := range entries {
		n := e.Name()
		switch {
		case strings.HasSuffix(n, ".tf.json"), strings.HasSuffix(n, ".tofu.json"), strings.HasSuffix(n, ".tfvars.json"):
			m.problem = "is in a folder with " + printable(n) + ", which ocluso doesn't read"
		case n != filepath.Base(path) && (strings.HasSuffix(n, ".tf") || strings.HasSuffix(n, ".tofu") || strings.HasSuffix(n, ".tfvars")):
			b, ok := readSmall(filepath.Join(dir, n))
			var f *conffile.File
			if ok {
				f, err = conffile.Parse(conffile.HCL, string(b))
			}
			if !ok || err != nil {
				m.problem = "is in a folder with " + printable(n) + ", which ocluso can't read"
				continue
			}
			if !strings.HasSuffix(n, ".tfvars") {
				m.attrs = append(m.attrs, f.Attrs)
				continue
			}
			for k := range f.Attrs {
				m.others[k] = n
			}
		}
	}
	return m
}

// obstacle says why a variable can't come from TF_VAR_, or "". One with a
// default would quietly get that default whenever ocluso is not in between.
func (m *tfModule) obstacle(name string) string {
	if m.problem != "" {
		return m.problem
	}
	if !store.ValidEnvName(name) {
		return "has a name or place that can't be a variable"
	}
	if o := m.others[name]; o != "" {
		return "is also set in " + printable(o) + ", and one TF_VAR_" + name + " can't stand for both"
	}
	declared := false
	for _, at := range m.attrs {
		for k := range at {
			if k == "terraform.cloud" || k == "terraform.backend.remote" {
				return "may be used on a remote machine (HCP Terraform), which doesn't get your variables"
			}
		}
		block := "variable." + name
		if _, ok := at[block]; !ok {
			continue
		}
		declared = true
		if _, ok := at[block+".default"]; ok {
			return "has a default in the .tf files, which would be used without a word whenever ocluso is not in between; remove the default first"
		}
		if t, ok := at[block+".type"]; ok && t != "string" {
			return "is not declared as a string"
		}
	}
	if !declared {
		return "is not declared in the .tf files beside it"
	}
	return ""
}

// npmOnly says why npm's ${VAR} can't be used in dir, or "". pnpm ignores it
// in a project's .npmrc on purpose.
func npmOnly(dir string) string {
	for d := dir; ; d = filepath.Dir(d) {
		for _, n := range []string{"pnpm-lock.yaml", "pnpm-workspace.yaml", "yarn.lock", "bun.lock", "bun.lockb"} {
			if _, err := os.Lstat(filepath.Join(d, n)); err == nil {
				tool, _, _ := strings.Cut(strings.TrimSuffix(n, ".lock"), "-")
				return "is for " + strings.TrimSuffix(tool, ".lockb") + " here (" + n + "), and only npm is sure to fill in a variable in a project's .npmrc"
			}
		}
		if b, ok := readSmall(filepath.Join(d, "package.json")); ok {
			var p struct {
				PackageManager string `json:"packageManager"`
			}
			if json.Unmarshal(b, &p) == nil && p.PackageManager != "" && !strings.HasPrefix(p.PackageManager, "npm@") {
				return "is for another package manager than npm here (package.json), and only npm is sure to fill in a variable in a project's .npmrc"
			}
		}
		if d == envRoot(dir) || d == filepath.Dir(d) {
			return ""
		}
	}
}

// --- applying -------------------------------------------------------------------

func (a *App) applyConfig(pl *configPlan) error {
	if err := a.refuseAgent("converting config files"); err != nil {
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
	linked := false
	for _, cc := range pl.Files {
		if cc.Error == "" && cc.todo() > 0 {
			if err := a.applyOneConfig(cc, st); err != nil {
				cc.Error = err.Error()
			}
		}
		if cc.Error != "" {
			errs = append(errs, errors.New(cc.Error))
		}
		linked = linked || cc.Done && cc.Kind != kindFile
	}
	if linked && len(pl.Shims) > 0 {
		errs = append(errs, a.update(func(f *store.File) error {
			for _, s := range pl.Shims {
				if !contains(f.Settings.ExtraShims, s) {
					f.Settings.ExtraShims = append(f.Settings.ExtraShims, s)
				}
			}
			sort.Strings(f.Settings.ExtraShims)
			a.syncShims(f)
			return nil
		}))
	}
	return errors.Join(errs...)
}

// applyOneConfig stores the keys of one file, reads each back, approves what
// the file is going to say and only then changes it. Stopped anywhere, the
// file is as it was or finished, and running this again goes on from there.
func (a *App) applyOneConfig(cc *configConvert, st *convertStore) error {
	d := cc.doc
	dotenv.Tidy(d.path)
	if now, err := dotenv.Load(d.path); err != nil || now.Src != d.file.Src {
		return fmt.Errorf("%s changed meanwhile, so it was left alone; run this again", shown(d.path))
	}
	same := func(err error) error {
		return fmt.Errorf("%s was not changed: %w\n  Keys stored so far stay stored; running this again uses them", shown(d.path), err)
	}
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return same(fmt.Errorf("cannot read the trusted-projects list: %v (fix or delete %s)", err, config.TrustedProjects()))
	}
	key := (&project.ConfigFile{Path: d.path}).Key()
	old, had := tr.Files[key]
	linked := old.Env
	if cc.state != project.TrustOK {
		linked = nil
	}
	used := map[string]bool{}
	cc.env = map[string]string{}
	for _, c := range cc.Changes {
		if c.Action == "keep" {
			continue
		}
		v := d.conf.Values[c.entry]
		_, variable := entryName(d, v)
		name, isNew, err := st.put(filepath.Dir(d.path), firstNonEmpty(variable, "NPM_TOKEN"), c.value, false)
		if err != nil {
			return same(fmt.Errorf("%s: %w", c.Var, err))
		}
		if got, err := st.kr.Get(name); err != nil || got != c.value {
			return same(fmt.Errorf("the stored copy of %s could not be read back", c.Var))
		}
		if c.Token = name; isNew {
			c.Action, c.Reason = "store", ""
		}
		used[name] = true
		x, why := d.pickVar(v, name, linked, cc.env, linkedNear(tr, d.path))
		if why != "" {
			return same(fmt.Errorf("%s %s", c.Var, why))
		}
		if cc.vars[c.entry] = x; x != "" {
			cc.env[x] = name
		}
	}
	out, err := d.rewrite(cc.Changes, cc.vars)
	if err != nil {
		return same(err)
	}
	// Approve exactly the text that will be written, and nothing that somebody
	// else had put there before.
	after, err := a.newConfigDoc(d.path, &dotenv.File{Path: d.path, Src: out, Entries: dotenv.Parse(out)})
	if err != nil {
		return same(err)
	}
	grant := project.FileGrant{Env: map[string]string{}}
	for v, t := range linked {
		grant.Env[v] = t
	}
	for v, t := range cc.env {
		grant.Env[v] = t
	}
	f, err := a.load()
	if err != nil {
		return same(err)
	}
	req, err := after.request(f, grant, false)
	if err != nil {
		return same(err)
	}
	before, err := d.conf.Refs()
	if err != nil {
		return same(err)
	}
	approve := len(before) == 0 || cc.state == project.TrustOK
	if approve {
		if err := project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error { tr.AllowFile(req, a.Now()); return nil }); err != nil {
			return same(err)
		}
	}
	if err := d.file.Write(out); err != nil {
		if approve {
			_ = project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error {
				delete(tr.Files, key)
				if had {
					tr.Files[key] = old
				}
				return nil
			})
		}
		return same(err)
	}
	cc.Done = true
	cc.Secrets = d.composeSecrets(cc.vars, grant.Env)
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: keys(used), Cwd: filepath.Dir(d.path), Result: "moved keys out of " + d.path})
	a.countRemoved(keys(used))
	if approve {
		cc.state = project.TrustOK
		a.audit(audit.Entry{Event: "trust", Via: "cli", Tokens: req.Names(), Cwd: filepath.Dir(d.path), Result: "trusted " + filepath.Base(d.path) + " written by convert"})
	}
	return nil
}

// --- the command ----------------------------------------------------------------

// convertConfig handles `ocluso convert` when config files are named. done is
// false if the arguments are about env files.
func (a *App) convertConfig(p *args) (done bool, err error) {
	if len(p.pos) == 0 || p.has("example") || p.has("vault") {
		return false, nil
	}
	var docs []*configDoc
	for _, path := range p.pos {
		file, err := dotenv.Load(path)
		if err != nil {
			if configExtRe.MatchString(path) {
				if errors.Is(err, os.ErrNotExist) {
					err = fmt.Errorf("there is no file %s", printable(path))
				}
				return true, err
			}
			continue // for the env files' own message
		}
		if configKind(path, file) == kindEnv {
			continue
		}
		d, err := a.loadConfig(path)
		if err != nil {
			return true, err
		}
		docs = append(docs, d)
	}
	if len(docs) == 0 {
		return false, nil
	}
	if len(docs) < len(p.pos) {
		return true, usagef("convert .env files and other config files separately")
	}
	f, err := a.load()
	if err != nil {
		return true, err
	}
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return true, fmt.Errorf("cannot read the trusted-projects list: %v (fix or delete %s)", err, config.TrustedProjects())
	}
	st, err := a.newConvertStore(f, false)
	if err != nil {
		return true, err
	}
	pl := &configPlan{Files: []*configConvert{}, Shims: []string{}}
	seen, once := map[string]bool{}, map[string]bool{}
	todo := 0
	var blocked []error
	for _, d := range docs {
		if once[d.path] {
			continue
		}
		once[d.path] = true
		cc := a.planConfig(f, tr, st, d, p.multi("only"), seen)
		pl.Files = append(pl.Files, cc)
		todo += cc.todo()
		if cc.Error != "" {
			blocked = append(blocked, errors.New(cc.Error))
		}
		for _, c := range linkCommands[cc.Kind] {
			if _, err := runner.LookPath(c, config.ShimDir()); err == nil && cc.todo() > 0 && !p.has("no-shim") && !contains(f.Commands(), c) && !contains(pl.Shims, c) {
				pl.Shims = append(pl.Shims, c)
			}
		}
	}
	for _, o := range p.multi("only") {
		if !seen[o] {
			return true, fmt.Errorf("none of these files has a value called %s", printable(o))
		}
	}
	err = errors.Join(blocked...)
	if err != nil {
		err = fmt.Errorf("nothing was changed: %w", err)
	}
	if p.has("json") {
		if err == nil && todo > 0 && p.has("yes") && !p.has("dry-run") {
			err = a.applyConfig(pl)
			pl.Replace = a.movedNow
		}
		return true, errors.Join(err, json.NewEncoder(a.Stdout).Encode(pl))
	}
	a.printConfigPlan(pl, todo)
	switch {
	case err != nil:
		return true, err
	case todo == 0:
		a.printComposeSecrets(pl)
		a.printConfigStart(pl)
		return true, nil
	case p.has("dry-run"):
		a.printComposeSecrets(pl)
		a.printf("\nDry run: nothing was changed.\n")
		return true, nil
	case !p.has("yes") && !a.stdinTTY():
		return true, errors.New("nothing changed: look at it with --dry-run, then run it again with --yes")
	case !p.has("yes") && !a.confirm("\nGo ahead?"):
		return true, errors.New("aborted; nothing changed")
	}
	a.convertAsked = !p.has("yes")
	err = a.applyConfig(pl)
	a.printConfigDone(pl)
	return true, err
}

func (a *App) printConfigPlan(pl *configPlan, todo int) {
	if todo == 0 {
		a.printf("No keys to convert.\n")
	} else {
		a.printf("%s to convert:\n", plural(todo, "key"))
	}
	for _, cc := range pl.Files {
		if len(cc.Changes) == 0 && cc.Unread == "" {
			continue
		}
		a.printf("\n%s\n", shown(cc.File))
		if cc.Unread != "" {
			a.printf("  NOT LOOKED AT: %s. There may be keys in it\n", cc.Unread)
		}
		for _, c := range cc.Changes {
			what := "store it as " + c.Token
			switch c.Action {
			case "reuse":
				what = "use " + c.Token + " (" + c.Reason + ")"
			case "keep":
				what = "stays: it " + strings.TrimPrefix(c.Reason, "it ")
			}
			a.printf("  %-34s %s\n", c.Var, what)
		}
		if cc.todo() == 0 {
			continue
		}
		dir := printable(tilde(filepath.Dir(cc.File)))
		switch cc.Kind {
		case kindTfvars:
			a.printf("\n  The line becomes a comment, and tofu and terraform get the key as TF_VAR_name in %s.\n"+
				"  Started without ocluso, they ask for it or stop.\n"+
				"  They still write such values to their state file and saved plans in plain text.\n", dir)
		case kindNpmrc:
			a.printf("\n  The file keeps ${NAME}, and npm gets the key in %s and below.\n"+
				"  Started without ocluso, npm is refused by that registry.\n", dir)
		case kindYarnrc:
			a.printf("\n  The file keeps ${NAME}, and yarn gets the key in %s and below.\n"+
				"  Started without ocluso, every yarn command there stops and names the variable.\n", dir)
		case kindCompose:
			a.printf("\n  The file keeps ${NAME:?...}, and docker gets the key in %s and below.\n"+
				"  Started without ocluso, every docker compose command there stops and names the variable.\n"+
				"  A container still gets the key in its environment, and keeps it as long as the container exists,\n"+
				"  stopped or not: `docker inspect` shows it until the container is removed. The same goes for the\n"+
				"  containers started before with the key in the file. Remove the stopped ones there: docker compose rm\n", dir)
		default:
			a.printf("\n  The file keeps ocluso://NAME. From then on the program has to be started with\n    %s\n"+
				"  which hands it the real file through a pipe. Don't do this if the program finds the file by itself,\n"+
				"  changes it or reads it more than once. Started without ocluso, it gets the text ocluso://NAME.\n", fileStart(cc))
		}
		if cc.InGit && cc.Kind != kindFile {
			a.printf("  The file is in git: everybody else who uses it has to set the variable too.\n")
		}
	}
	if todo > 0 {
		a.printf("\nNothing else in the file changes, and no plain copy is kept.\n")
	}
	if len(pl.Shims) > 0 {
		a.printf("ocluso will stand in front of %s (undo: ocluso shims rm NAME). As with `ocluso shims add`,\nthey also get the references of a .env you approved.\n", strings.Join(pl.Shims, " and "))
	}
}

func fileStart(cc *configConvert) string {
	if strings.HasSuffix(cc.File, ".tfvars") {
		return "ocluso run --file " + typedPath(cc.File) + " -- tofu plan -var-file={}"
	}
	return "ocluso run --file " + typedPath(cc.File) + " -- PROGRAM --config {}"
}

func (a *App) printConfigDone(pl *configPlan) {
	done := false
	for _, cc := range pl.Files {
		if !cc.Done {
			continue
		}
		done = true
		a.printf("\n%s is converted:\n", shown(cc.File))
		for _, c := range cc.Changes {
			if c.Action != "keep" {
				what := dotenv.Scheme + c.Token
				if x := cc.vars[c.entry]; x != "" {
					what = "$" + x + " = " + c.Token
				}
				a.printf("  %-34s %s\n", c.Var, what)
			}
		}
		if cc.InGit {
			a.printf("  This file is in git: the old keys stay in its history, so they MUST be replaced at their provider.\n")
		}
	}
	if done {
		a.printf("\nTo put one back by hand: ocluso copy NAME, paste it into the file, then ocluso untrust FILE.\n")
		a.printComposeSecrets(pl)
	}
	a.printConfigStart(pl)
}

// printConfigStart ends with the command that uses the file.
func (a *App) printConfigStart(pl *configPlan) {
	for _, cc := range pl.Files {
		start := map[string]string{kindTfvars: "tofu plan", kindNpmrc: "npm install", kindYarnrc: "yarn install", kindCompose: "docker compose up"}[cc.Kind]
		f, err := a.load()
		if err != nil {
			return
		}
		if !cc.Done && cc.state == "" { // nothing there, unless its marks or ${NAME}s wait for an approval
			if req, err := cc.doc.request(f, project.FileGrant{}, true); err != nil || len(req.Env) == 0 || !anyStored(f, req) {
				continue
			}
		}
		if cc.state != project.TrustOK {
			a.printf("\nReview and approve what %s asks for: ocluso trust %s\n", shown(cc.File), typedPath(cc.File))
			continue
		}
		if cc.Kind == kindFile {
			a.printf("\nStart the program:  %s\n", fileStart(cc))
			continue
		}
		if cc.Kind == kindTfvars {
			if _, err := runner.LookPath("tofu", config.ShimDir()); err != nil {
				start = "terraform plan"
			}
		}
		cmd, _, _ := strings.Cut(start, " ")
		cd := ""
		if filepath.Dir(cc.File) != physical(".") {
			cd = "cd " + typedPath(filepath.Dir(cc.File)) + " && "
		}
		if contains(f.Commands(), cmd) && shimFirst(cmd) {
			a.printf("\nUse it as usual:  %s%s\n", cd, start)
			continue
		}
		a.printf("\nUse it:  %socluso run -- %s\n", cd, start)
		if contains(f.Commands(), cmd) {
			a.printf("`%s` alone works where ocluso's folder comes first on your PATH (ocluso doctor checks that).\n", start)
		}
	}
}

func anyStored(f *store.File, c *project.ConfigFile) bool {
	for _, n := range c.Names() {
		if f.Get(n) != nil {
			return true
		}
	}
	return false
}

// --- trust ----------------------------------------------------------------------

// trustConfig handles `ocluso trust FILE` for config files. done is false if
// target is something else.
func (a *App) trustConfig(p *args, target string) (done bool, err error) {
	if fi, err := os.Stat(target); err != nil || !fi.Mode().IsRegular() || filepath.Base(target) == project.FileName {
		return false, nil
	}
	file, err := dotenv.Load(target)
	if err != nil || configKind(target, file) == kindEnv {
		return false, nil
	}
	d, err := a.loadConfig(target)
	if err != nil {
		return true, err
	}
	f, err := a.load()
	if err != nil {
		return true, err
	}
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return true, fmt.Errorf("cannot read the trusted-projects list: %v (fix or delete %s)", err, config.TrustedProjects())
	}
	old, had := tr.Files[(&project.ConfigFile{Path: d.path}).Key()]
	req, err := d.request(f, old, true)
	if err != nil {
		return true, err
	}
	if rel, rerr := filepath.Rel(physical(config.Home()), d.path); rerr == nil && len(req.Env) > 0 && !strings.Contains(rel, "/") {
		return true, fmt.Errorf("%s is in your home folder, so every project below it would get the key; that can't be approved", printable(d.path))
	}
	if len(req.Refs)+len(req.Env) == 0 {
		return true, fmt.Errorf("nothing to approve: %s has no ocluso:// references", printable(target))
	}
	state := tr.FileState(req)
	if state == project.TrustOK {
		a.printf("%s is already trusted.\n", printable(d.path))
		return true, nil
	}
	if had && state == project.TrustChanged {
		a.printf("This file has changed since you trusted it on %s (then: %s).\n", old.TrustedAt.Local().Format("2006-01-02"), displayNames(old.Names()))
	} else if had {
		a.describeChange(state, project.Grant{TrustedAt: old.TrustedAt})
	}
	a.printf("%s asks for:\n", printable(d.path))
	missing := map[string]bool{}
	row := func(token, place string) {
		note := "not stored on this machine yet"
		if t, err := a.tokenFor(f, token, d.path); err != nil {
			note = "can't be used here: it was added for another repository"
		} else if t != nil {
			note = "stored"
			if t.Name != token {
				note += " as " + t.Name
			}
			if wantsStandIn(t) && len(req.Refs) > 0 {
				note += "; only used through a stand-in, so --file can't give it out"
			}
			if access := t.AgentAccess(); access != "" {
				note += ", " + access
			}
		} else {
			missing[token] = true
		}
		a.printf("  token %-28s %s\n        for %s\n", displayName(token), note, place)
	}
	for _, m := range []map[string]string{req.Refs, req.Env} {
		set := map[string]bool{}
		for k := range m {
			set[k] = true
		}
		for _, k := range keys(set) {
			if req.Env[k] == "" || req.Refs[k] != "" {
				row(m[k], brief(k))
				continue
			}
			row(m[k], "$"+k)
			for _, u := range req.Uses {
				// The line says where the key goes. It can hold other secrets
				// only if they are in the file anyway, so show just its place.
				if place, l, _ := strings.Cut(u, "\t"); strings.Contains(l, k) {
					a.printf("            in %s\n", brief(firstNonEmpty(place, "another line")))
				}
			}
		}
	}
	if len(req.Refs) > 0 {
		a.printf("  for      `ocluso run --file` with this file\n")
	}
	if len(req.Env) > 0 {
		where := " in this directory tree"
		if d.kind == kindTfvars {
			where = " in this directory"
		}
		a.printf("  for      %s%s, and `ocluso run -- CMD` there\n", strings.Join(req.Commands, ", "), where)
	}
	if len(req.Env) > 0 && (d.kind == kindNpmrc || d.kind == kindYarnrc) {
		a.printf("Read the whole file first: each registry, proxy and plugin in it decides where the key goes.\n")
	}
	a.printf("Those programs, and the code and addresses this file points them to, will be able to use these tokens.\n")
	if !p.has("yes") {
		if !a.stdinTTY() {
			return true, errors.New("trust asks for confirmation, so run it in a terminal (or pass --yes after reading the request above)")
		}
		if !a.confirm("Trust this file?") {
			return true, exitError{exitErr, "Not trusted; nothing changed."}
		}
	}
	if err := project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error { tr.AllowFile(req, a.Now()); return nil }); err != nil {
		return true, err
	}
	a.audit(audit.Entry{Event: "trust", Via: "cli", Tokens: req.Names(), Cwd: filepath.Dir(d.path), Result: "trusted config file " + filepath.Base(d.path)})
	a.printf("Trusted. Undo with: ocluso untrust %s\n", typedPath(d.path))
	if len(missing) > 0 {
		a.printf("Still to add: ocluso add %s\n", strings.Join(keys(missing), "; ocluso add "))
	}
	for _, c := range req.Commands {
		if _, err := runner.LookPath(c, config.ShimDir()); err == nil && !contains(f.Commands(), c) {
			a.printf("So that %s gets it without `ocluso run --`: ocluso shims add %s\n", c, c)
		}
	}
	return true, nil
}

// linkedTo returns an approved config file that needs the token, or "".
func linkedTo(name string) string {
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return ""
	}
	var out []string
	for p, g := range tr.Files {
		if _, err := os.Lstat(p); contains(g.Names(), name) && (err == nil || configKind(p, &dotenv.File{}) == kindTfvars) {
			if _, err := os.Stat(filepath.Dir(p)); err == nil {
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return ""
	}
	sort.Strings(out)
	return out[0]
}

// fileStateNow is the state of an approved config file as it is on disk.
func (a *App) fileStateNow(f *store.File, tr *project.Trust, path string) string {
	g := tr.Files[path]
	if _, err := os.Lstat(path); err != nil {
		if configKind(path, &dotenv.File{}) == kindTfvars { // its variables outlive it
			return tr.FileState(&project.ConfigFile{Path: path, Env: g.Env, Commands: g.Commands})
		}
		return "missing"
	}
	d, err := a.loadConfig(path)
	if err != nil {
		return project.TrustChanged
	}
	req, err := d.request(f, g, false)
	if err != nil {
		return project.TrustChanged
	}
	return tr.FileState(req)
}

package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/fileview"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/runner"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// `ocluso import --clean` also takes the values out of the files. A value only
// leaves a file if ocluso holds it now and the program that reads the file
// still gets it:
//
//	~/.npmrc            keeps ${NAME}, and npm and the like get the key
//	a project's .npmrc  the same, as `ocluso convert` does it
//	~/.aws/credentials  asks ocluso, as after `ocluso logins move aws`
//	.env                keeps ocluso://NAME, as `ocluso convert` does it
//
// Whatever can't be done safely stays, and its item says why.

// cleanedFile is a file that values left, or would leave.
type cleanedFile struct {
	File    string `json:"file"`
	Cleaned int    `json:"cleaned"`
	Backup  string `json:"backup,omitempty"` // a copy with the keys blanked out
}

type cleaning struct {
	a     *App
	items []importItem      // shared with cmdImport
	srcs  map[string]string // file -> its text when it was read
	only  []string
	dry   bool // --dry-run: never ask 1Password for a value
	files []cleanedFile

	real  bool // change the files, instead of only saying what would happen
	f     *store.File
	st    *convertStore
	names map[int]string // item -> the token that holds its value
	notes []string       // what the plan means for the programs that read the files
	after []string       // what came up while doing it
}

func (c *cleaning) count() (n int) {
	for _, x := range c.files {
		n += x.Cleaned
	}
	return n
}

// run works out what leaves which file, and with real does it. Done for real,
// it takes out nothing that the plan had left in.
func (c *cleaning) run(real bool) {
	c.real, c.files, c.names, c.notes, c.after = real, []cleanedFile{}, map[int]string{}, nil, nil
	planned := make([]bool, len(c.items))
	for i := range c.items {
		planned[i] = c.items[i].Cleaned
		c.items[i].Cleaned = false
	}
	err := c.look()
	byFile, order := map[string][]int{}, []string{}
	for i := range c.items {
		it := &c.items[i]
		if real && !planned[i] {
			continue
		}
		if it.Kept = ""; err != nil {
			it.Kept = err.Error()
			continue
		}
		if c.names[i], it.Kept = c.holder(it); it.Kept != "" {
			continue
		}
		if byFile[it.File] == nil {
			order = append(order, it.File)
		}
		byFile[it.File] = append(byFile[it.File], i)
	}
	for _, file := range order {
		backup, err := c.clean(file, byFile[file])
		n := 0
		for _, i := range byFile[file] {
			it := &c.items[i]
			if err != nil && it.Kept == "" {
				it.Kept = err.Error()
			}
			if it.Cleaned = it.Kept == ""; it.Cleaned {
				n++
			}
		}
		if n > 0 {
			c.files = append(c.files, cleanedFile{file, n, backup})
		}
	}
}

// look reads what ocluso holds now.
func (c *cleaning) look() (err error) {
	c.a.kr = nil // not from memory: the file is about to lose its copy
	if c.f, err = c.a.load(); err != nil {
		return err
	}
	c.st, err = c.a.newConvertStore(c.f, !c.dry)
	return err
}

// holder returns the token that has the item's value, or why it has to stay.
func (c *cleaning) holder(it *importItem) (name, why string) {
	switch old, _ := c.f.Retired(it.value); {
	case len(c.only) > 0 && !contains(c.only, it.Name):
		return "", "not chosen"
	case it.unfit || old != nil:
		return "", firstNonEmpty(it.Reason, "it was replaced by a newer key")
	case c.has(it.Name, it.value):
		return it.Name, ""
	}
	if n := c.st.known(it.value); n != "" {
		return n, ""
	}
	if !c.real {
		for _, o := range c.items {
			if o.Action == "import" && o.value == it.value {
				return o.Name, ""
			}
		}
	}
	t := c.f.Get(it.Name)
	switch {
	case strings.HasPrefix(it.Reason, "replaced by line "):
		return "", it.Reason
	case it.Action == "import" || it.Action == "imported":
		return "", "the stored copy could not be read back"
	case t != nil && c.dry && t.Store == keyring.OnePasswordName:
		return "", "a dry run doesn't open 1Password to see whether " + t.Name + " is the same key"
	case t != nil:
		return "", "ocluso's " + t.Name + " is not the same key"
	}
	return "", it.Reason
}

// has reports whether the token of that name holds value, or will after the
// import.
func (c *cleaning) has(name, value string) bool {
	t := c.f.Get(name)
	switch {
	case t == nil:
		return !c.real && slices.ContainsFunc(c.items, func(o importItem) bool { return o.Action == "import" && o.Name == name && o.value == value })
	case isTouch(t): // known by its fingerprint
		l := c.f.Locked(value)
		return l != nil && l.Name == name
	case t.AWSProfile != "" || t.Kube != nil || t.KeyFile != nil:
		return false
	}
	if where := c.st.kr.StoreName(name); where != keyring.PlatformDefault() && (c.dry || where != keyring.OnePasswordName) {
		return false
	}
	v, err := c.st.kr.Get(name)
	return err == nil && v == value
}

// clean does one file. It sets Kept on the items that stay; an error is why
// all the others do.
func (c *cleaning) clean(file string, items []int) (backup string, err error) {
	if now, err := os.ReadFile(file); err != nil || string(now) != c.srcs[file] {
		return "", errors.New("the file changed meanwhile, so it was left alone; run this again")
	}
	switch {
	case filepath.Base(file) == ".npmrc" && physical(file) == physical(npmrc()):
		return c.homeNPM(file, items)
	case filepath.Base(file) == ".npmrc":
		return c.projectNPM(file, items)
	case c.items[items[0]].profile != "":
		return c.aws(file, items)
	}
	return c.env(file, items)
}

// notForAll says why a program can't simply be given t wherever it runs, or "".
func notForAll(t *store.Token) string {
	switch {
	case t == nil: // about to be imported
		return ""
	case t.Login != "":
		tool, _, _ := strings.Cut(t.Login, ":")
		return "ocluso keeps the same key as the login of " + tool + " (" + t.Name + ")"
	case isTouch(t):
		return t.Name + " asks for Touch ID at every use, and programs read this file all the time"
	case wantsStandIn(t), copyRefused(t, "") != nil:
		return "programs only get " + t.Name + " through a stand-in"
	case t.Repo != "":
		return t.Name + " was added for " + printable(tilde(filepath.Dir(t.Repo)))
	case len(t.Only) > 0:
		return t.Name + " is given " + scopeText(t) + ", and this file counts everywhere"
	}
	return ""
}

// rewrite changes a file in one step. ready makes ocluso answer the programs
// that read it, and so comes before the file; undo is called if the file then
// stays as it was. Without a copy nothing is changed.
func (c *cleaning) rewrite(file, after string, items []int, ready, undo func() error) (backup string, err error) {
	real, err := filepath.EvalSymlinks(file)
	if err == nil {
		err = (&dotenv.File{Path: real}).Writable()
	}
	if err != nil || !c.real {
		return "", err
	}
	values, used := []string{}, map[string]bool{}
	for _, i := range items {
		values, used[c.names[i]] = append(values, c.items[i].value), true
	}
	if backup, err = c.copy(file); err != nil {
		return "", err
	}
	if err = ready(); err == nil {
		if err = rcscan.ReplaceFile(real, c.srcs[file], after); err != nil {
			err = errors.Join(err, undo())
		}
	}
	if err != nil {
		os.Remove(backup)
		return "", err
	}
	c.a.keepChange(file, "Moved "+plural(len(items), "key")+" into ocluso", c.srcs[file], after, values)
	c.a.audit(audit.Entry{Event: "edit", Via: "import", Tokens: keys(used), Result: "moved keys out of " + file})
	c.a.countRemoved(keys(used))
	return backup, nil
}

// copy keeps the file as it was, where setup keeps its copies, but with every
// key blanked out: a plain copy would be one more place to steal them from.
// ocluso has the values. An older copy of the same file goes.
func (c *cleaning) copy(file string) (string, error) {
	var known []string
	for _, it := range c.items {
		if it.File == file && it.value != "" && !dotenv.IsRef(it.value) && !strings.HasPrefix(it.value, "${") {
			known = append(known, it.value)
		}
	}
	kind := fileview.KindOf(file)
	if kind == "" {
		kind = fileview.Config
	}
	src := c.srcs[file]
	if c.isAWS(file) {
		awsSections(strings.Split(src, "\n"), func(_ int, _, key, value string) {
			if value != "" && !contains([]string{"region", "output", "source_profile", "role_arn"}, key) {
				known = append(known, value)
			}
		})
	}
	text := fileview.Blank(kind, src, append(known, knownIn(file, src)...))
	for _, v := range known {
		if strings.Contains(text, v) && len(v) >= 8 {
			return "", errors.New("no copy could be kept: a key in the file can't be blanked out with certainty")
		}
	}
	if err := rcscan.DropBackups(config.BackupDir(), config.Home(), file); err != nil {
		return "", fmt.Errorf("no copy could be kept: %w", err)
	}
	name := strings.TrimPrefix(strings.ReplaceAll(tilde(file), "/", "__"), "~__")
	p := filepath.Join(config.BackupDir(), c.a.Now().UTC().Format("20060102T150405Z"), name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte(text), 0o600)); err != nil {
		return "", fmt.Errorf("no copy could be kept: %w", err)
	}
	return p, nil
}

func (c *cleaning) isAWS(file string) bool {
	return slices.ContainsFunc(c.items, func(it importItem) bool { return it.File == file && it.profile != "" })
}

// split keeps the items that still have no reason to stay.
func (c *cleaning) split(items []int) (out []int) {
	for _, i := range items {
		if c.items[i].Kept == "" {
			out = append(out, i)
		}
	}
	return out
}

// --- .npmrc -------------------------------------------------------------------

// npmFamily are the programs that read ~/.npmrc and fill in a variable there.
var npmFamily = []string{"npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx"}

// npmReaders returns those that are installed, and npm in any case. why is set
// if one of them would not get its key from ocluso.
func (a *App) npmReaders() (cmds []string, why string) {
	path := a.userPath()
	for _, c := range npmFamily {
		found := c == "npm" || c == "npx" || slices.ContainsFunc(path, func(d string) bool {
			return !sameDir(d, config.ShimDir()) && isProgram(filepath.Join(d, c))
		})
		if !found {
			continue
		}
		if cmds = append(cmds, c); why == "" && !a.shimsWork(c) {
			why = c + " reads this file, and " + noShims
		}
	}
	return cmds, why
}

var npmPlainValue = regexp.MustCompile(`^[A-Za-z0-9_./+=~:-]+$`)

// homeNPM puts ${NAME} into the user's own .npmrc, and gives the key to the
// programs that read it.
func (c *cleaning) homeNPM(file string, items []int) (string, error) {
	cmds, why := c.a.npmReaders()
	if why != "" {
		return "", errors.New(why)
	}
	lines := strings.Split(c.srcs[file], "\n")
	vars := map[string]bool{}
	for _, i := range items {
		it := &c.items[i]
		l, t := lines[it.Line-1], c.f.Get(c.names[i])
		v := store.DefaultEnvName(c.names[i])
		if t != nil {
			v = ""
			if len(t.Env) > 0 {
				v = t.Env[0]
			}
		}
		m := npmrcRe.FindStringSubmatchIndex(l)
		switch {
		case notForAll(t) != "":
			it.Kept = notForAll(t)
		case !store.ValidEnvName(v) || project.UnsafeVar(v):
			it.Kept = c.names[i] + " has no variable that npm could read"
		case m == nil || !npmPlainValue.MatchString(it.value) || !contains([]string{it.value, `"` + it.value + `"`, `'` + it.value + `'`}, l[m[4]:m[5]]):
			it.Kept = "the line has quotes, a comment or other characters that npm may read differently"
		default:
			lines[it.Line-1] = l[:m[4]] + "${" + v + "}" + l[m[5]:]
			vars["${"+v+"}"] = true
		}
	}
	if items = c.split(items); len(items) == 0 {
		return "", nil
	}
	c.note("%s keeps %s, and %s get the key from ocluso, for installs too, as from the file until now.\n"+
		"  Started without ocluso (by a full path, from an app or a scheduled job), they are signed out.\n"+
		"  A project's own .npmrc can name the same variable, so look at it before npm install in code you don't know.",
		shown(file), strings.Join(keys(vars), " and "), strings.Join(cmds, ", "))
	before := map[string][]string{}
	link := func(undo bool) error {
		return c.a.update(func(f *store.File) error {
			for _, i := range items {
				t := f.Get(c.names[i])
				if t == nil {
					return errors.New(c.names[i] + " is gone from ocluso")
				}
				if undo {
					t.Commands = before[t.Name]
					continue
				}
				if _, again := before[t.Name]; !again {
					before[t.Name] = append([]string(nil), t.Commands...)
				}
				for _, x := range cmds {
					if !contains(t.Commands, x) {
						t.Commands = append(t.Commands, x)
					}
				}
				if err := f.Conflict(t); err != nil {
					return err
				}
			}
			c.a.syncShims(f)
			return nil
		})
	}
	return c.rewrite(file, strings.Join(lines, "\n"), items, func() error { return link(false) }, func() error { return link(true) })
}

// projectNPM lets convert change a project's .npmrc: the key is then only given
// to npm in that folder.
func (c *cleaning) projectNPM(file string, items []int) (string, error) {
	if !c.a.shimsWork("npm") {
		return "", errors.New(noShims)
	}
	d, err := c.a.loadConfig(file)
	if err != nil {
		return "", err
	}
	if d.file.Src != c.srcs[file] {
		return "", errors.New("the file changed meanwhile, so it was left alone; run this again")
	}
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return "", fmt.Errorf("cannot read the trusted-projects list: %w", err)
	}
	d.vars = map[int]string{}
	for _, i := range items {
		d.vars[c.items[i].Line] = store.DefaultEnvName(c.items[i].Name)
	}
	cc := c.a.planConfig(c.f, tr, c.st, d, nil, map[string]bool{})
	c.choose(file, items, cc.Changes)
	if cc.Error != "" {
		return "", errors.New(cc.Error)
	}
	if items = c.split(items); len(items) == 0 {
		return "", nil
	}
	c.note("%s keeps ${NAME}, and npm gets the key from ocluso in that folder and below.", shown(file))
	if cc.InGit {
		c.note("%s is in git: the old keys stay in its history, and everybody else who uses it has to set the variable too.", shown(file))
	}
	if !c.real {
		return "", nil
	}
	backup, err := c.copy(file)
	if err != nil {
		return "", err
	}
	pl := &configPlan{Files: []*configConvert{cc}}
	for _, x := range linkCommands[kindNpmrc] {
		if _, err := runner.LookPath(x, config.ShimDir()); err == nil && !contains(c.f.Commands(), x) {
			pl.Shims = append(pl.Shims, x)
		}
	}
	err = c.a.applyConfig(pl)
	if !cc.Done {
		os.Remove(backup)
		return "", errors.Join(err, errors.New("the file was not changed"))
	}
	if err != nil {
		c.a.eprintf("ocluso: warning: %v\n", err)
	}
	return backup, nil
}

// choose leaves only the items in a plan of convert, and tells the others why
// convert would not take them.
func (c *cleaning) choose(file string, items []int, changes []*convertChange) {
	for _, ch := range changes {
		mine := slices.ContainsFunc(items, func(i int) bool {
			return c.items[i].Line == ch.Line && c.items[i].value == ch.value
		})
		if !mine && ch.Action != "keep" {
			ch.Action, ch.Grant, ch.Reason = "keep", false, ""
		}
	}
	for _, i := range items {
		it := &c.items[i]
		by := "with: ocluso convert " + typedPath(file) + " --only " + it.Name
		it.Kept = "it doesn't look like a key for certain. If it is one, choose it " + by
		for _, ch := range changes {
			switch {
			case ch.Line != it.Line:
			case ch.Action != "keep":
				it.Kept = ""
			case ch.Hazard != "":
				it.Kept = "it could break something: " + ch.Hazard + ". If that is fine, choose it " + by
			case ch.Reason != "":
				it.Kept = strings.ReplaceAll("it "+strings.TrimPrefix(ch.Reason, "it "), "with --only "+it.Name, by)
			}
		}
	}
}

// --- ~/.aws/credentials ---------------------------------------------------------

// aws does what `ocluso logins move aws` does: the profile asks ocluso, which
// hands out temporary keys. `ocluso logins restore aws` undoes it.
func (c *cleaning) aws(file string, items []int) (string, error) {
	if physical(file) != physical(awsCredentials()) {
		return "", errors.New("AWS tools don't read this file here, so ocluso can't make it ask for the key")
	}
	self, err := awsSelf()
	if err != nil {
		return "", err
	}
	for _, i := range items {
		c.items[i].Kept = "ocluso can't read this profile with certainty"
	}
	lines, names := strings.Split(c.srcs[file], "\n"), []string{}
	for _, l := range awsProfiles(c.srcs[file]) {
		var both []int
		for _, i := range items {
			if c.items[i].profile == l.profile {
				both = append(both, i)
			}
		}
		if len(both) == 0 {
			continue
		}
		why := l.Why
		if why == "" && len(both) != 2 {
			why = "the two halves of an AWS key leave the file together, and the other one of profile " + printable(l.profile) + " stays"
		}
		for _, i := range both {
			if it := &c.items[i]; why == "" && !c.has(it.Name, it.value) {
				why = "ocluso has this key as " + c.names[i] + ", and AWS tools could only ask for " + it.Name
			} else if t := c.f.Get(it.Name); why == "" {
				if why = notForAll(t); why == "" && t != nil && t.Store != "" && t.Store != keyring.PlatformDefault() {
					why = it.Name + " is kept in " + storeLabel(t.Store) + ", and AWS tools need it in this computer's keychain"
				}
			}
		}
		if why == "" && c.real {
			if err := c.a.awsWorks(l); err != nil {
				why = "AWS gave no temporary key for it, and tools could only get such keys afterwards: " + err.Error()
			}
		}
		if why == "" {
			var out []string
			if out, err = l.askOcluso(self, lines); err != nil {
				why = err.Error()
			} else {
				lines = out
			}
		}
		for _, i := range both {
			c.items[i].Kept = why
			if c.names[i] = c.items[i].Name; why == "" {
				names = append(names, c.items[i].Name)
			}
		}
		if why == "" {
			c.note("%s  To put it back: ocluso logins restore %s", awsMoveNote(l.profile), shellQuoteIf(l.one()))
		}
	}
	if items = c.split(items); len(items) == 0 {
		return "", nil
	}
	mark := func(on bool) error {
		return c.a.update(func(f *store.File) error {
			for _, i := range items {
				t := f.Get(c.items[i].Name)
				if t == nil {
					return errors.New(c.items[i].Name + " is gone from ocluso")
				}
				if t.Login = ""; on {
					t.Login, t.Provider = loginAWS+":"+c.items[i].profile, "aws"
				}
			}
			return nil
		})
	}
	backup, err := c.rewrite(file, strings.Join(lines, "\n"), items, func() error { return mark(true) }, func() error { return mark(false) })
	if err == nil && c.real {
		c.a.audit(audit.Entry{Event: "edit", Via: "import", Tokens: names, Result: "took over the login of aws"})
	}
	return backup, err
}

// --- .env -----------------------------------------------------------------------

// env lets convert change the file, for the imported keys only.
func (c *cleaning) env(file string, items []int) (string, error) {
	df, err := dotenv.Load(file)
	if err != nil {
		return "", err
	}
	if configKind(file, df) != kindEnv {
		return "", errors.New("this is not a .env file. To take the keys out: ocluso convert " + typedPath(file))
	}
	pl, err := c.a.planConvert(convertOptions{files: []string{file}, careful: true})
	if err != nil {
		return "", err
	}
	cf := pl.Files[0]
	if cf.file != nil && cf.file.Src != c.srcs[file] {
		return "", errors.New("the file changed meanwhile, so it was left alone; run this again")
	}
	c.choose(file, items, cf.Changes)
	if cf.Error != "" {
		return "", errors.New(cf.Error)
	}
	if items = c.split(items); len(items) == 0 {
		return "", nil
	}
	c.note("%s keeps ocluso://NAME. An app started without ocluso then gets that text instead of the key; start it with: ocluso run -- COMMAND", shown(file))
	if cf.InGit {
		c.note("%s is in git: the old keys stay in its history, and everybody else who uses it needs ocluso too.", shown(file))
	}
	if !c.real {
		return "", nil
	}
	backup, err := c.copy(file)
	if err != nil {
		return "", err
	}
	err = c.a.applyConvert(pl)
	if !cf.Done {
		os.Remove(backup)
		return "", errors.Join(err, errors.New("the file was not changed"))
	}
	if err != nil {
		c.a.eprintf("ocluso: warning: %v\n", err)
	}
	c.choose(file, items, cf.Changes)
	c.after = append(c.after, cf.notes...)
	return backup, nil
}

// --- what people see --------------------------------------------------------------

func (c *cleaning) note(f string, args ...any) { c.notes = append(c.notes, fmt.Sprintf(f, args...)) }

// explain says what the plan means for the programs that read the files.
func (c *cleaning) explain() {
	for _, n := range c.notes {
		c.a.printf("%s\n", strings.TrimRight(n, "\n"))
	}
}

func (c *cleaning) report() {
	for _, x := range c.files {
		c.a.printf("Took %s out of %s. A copy without the keys: %s\n", plural(x.Cleaned, "value"), printable(tilde(x.File)), printable(tilde(x.Backup)))
	}
	for _, n := range c.after {
		c.a.printf("%s\n", n)
	}
	for _, it := range c.items {
		if it.Cleaned || it.value == "" || dotenv.IsRef(it.value) || strings.HasPrefix(it.value, "${") {
			continue
		}
		c.a.printf("Still in %s:%d  %s: %s\n", printable(tilde(it.File)), it.Line, it.Name, firstNonEmpty(it.Kept, it.Reason))
	}
	if len(c.files) > 0 {
		c.a.printf("Any program could read these keys until now. To be sure, replace each one once: ocluso rotate NAME\n")
	}
}

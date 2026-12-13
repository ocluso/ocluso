package cli

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/codekeys"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Keys a project needs without saying so: its code or its .env.example names
// them, and nothing on this machine has them.

// platformVar is set by the place a program runs in, or comes from a login.
var platformVar = regexp.MustCompile(`^(?:CI_|ACTIONS_|AWS_|VERCEL_|NETLIFY_|SSH_|RUNNER_)`)

// cloudCode runs somewhere else, which usually has the keys. It comes last.
var cloudCode = regexp.MustCompile(`(?i)(?:^|/)(?:lambdas?|functions|edge-functions|workers?|\.github)/`)

// genericVar looks like a key's name and usually isn't one.
var genericVar = regexp.MustCompile(`^(?:(?:CACHE|SORT|PRIMARY|PARTITION|HASH|STORAGE|FOREIGN|ROUTING|IDEMPOTENCY|REDIS|QUEUE|LOCK|OBJECT|S3)_KEY|TOKEN(?:IZER)?_.*|SECRET_MANAGER_.*|.*_KEY_(?:NAME|ID|PATH|FILE)|.*_(?:TOKEN|SECRET)_(?:NAME|COOKIE|URL|URI|PATH|FILE|ARN))$`)

// setHere finds variables that a file sets in a way of its own.
var (
	otherEnvRe = regexp.MustCompile(`(?i)^(?:\.envrc(?:\..+)?|\.dev\.vars|\.flaskenv|(?:docker-)?compose(?:\..+)?\.ya?ml|local\.settings\.json|\.mise\.toml|mise\.toml)$`)
	setHere    = regexp.MustCompile(`(?:^|[\s"'-])([A-Z][A-Z0-9_]{2,60})["']?[ \t]*[:=][ \t]*["']?([^\s"'#].*)`)
)

// varsAt adds the variables that files in dir set. One without a value in an
// env file counts: `ocluso convert` asks for it.
func varsAt(set map[string]bool) func(dir string) []string {
	return func(dir string) []string {
		for _, p := range envFilesListed(dir) {
			if file, err := dotenv.Load(p); err == nil {
				for _, e := range file.Entries {
					set[e.Var] = true
				}
			}
		}
		es, _ := os.ReadDir(dir)
		for _, e := range es {
			if otherEnvRe.MatchString(e.Name()) && e.Type().IsRegular() {
				for _, l := range strings.Split(string(readPlain(filepath.Join(dir, e.Name()), 256<<10)), "\n") {
					m := setHere.FindStringSubmatch(l)
					if l = strings.TrimSpace(l); m == nil || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") {
						continue
					}
					if v := strings.TrimLeft(m[2], "${"); v == m[2] || !strings.HasPrefix(v, m[1]) { // not just passed on
						set[m[1]] = true
					}
				}
			}
		}
		return nil
	}
}

var projectFile = []string{"package.json", "setup.py", "Pipfile", "pyproject.toml", "requirements.txt", "manage.py", "go.mod", "Cargo.toml", "Gemfile", "composer.json", "pom.xml", "build.gradle", "build.gradle.kts", "mix.exs", "Package.swift", "deno.json", ".env.example"}

// isProject keeps the search out of folders that only contain other folders,
// such as the one all projects are in.
func isProject(dir string) bool {
	if _, err := os.Lstat(filepath.Join(envRoot(dir), ".git")); err == nil || len(envFilesAt(dir)) > 0 {
		return true
	}
	return hasProjectFile(dir)
}

func hasProjectFile(dir string) bool {
	if l, _ := filepath.Glob(filepath.Join(dir, "*.csproj")); len(l) > 0 {
		return true
	}
	for _, n := range projectFile {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			return true
		}
	}
	return false
}

var templates = []string{".env.example", ".env.sample", ".env.template"}

// missingKeys looks at the project in dir. whole is false if it was too large
// to look at everything.
func (a *App) missingKeys(f *store.File, dir string) (missing []codekeys.Use, whole bool) {
	if !isProject(dir) {
		return nil, true
	}
	set := map[string]bool{}
	root := envRoot(dir)
	for d := physical(dir); ; d = filepath.Dir(d) { // a package also gets what the repository sets
		varsAt(set)(d)
		if d == root || d == filepath.Dir(d) {
			break
		}
	}
	walkBelow(dir, varsAt(set))
	if proj, err := project.Find(dir); err == nil && proj != nil {
		for _, n := range proj.TokenNames() {
			set[n] = true
		}
		for v := range proj.Env {
			set[v] = true
		}
	}
	want := func(n string) bool {
		return secretVar(n) && !set[n] && !platformVar.MatchString(n) && !genericVar.MatchString(n) && !project.UnsafeVar(n) && os.Getenv(n) == "" && findToken(f, n) == nil
	}
	missing = templateKeys(f, dir, want)
	for _, k := range missing {
		set[k.Name] = true
	}
	code, whole := codekeys.Scan(dir, want)
	for _, cloud := range []bool{false, true} {
		for _, k := range code {
			if cloudCode.MatchString(filepath.ToSlash(k.File)) == cloud {
				missing = append(missing, k)
			}
		}
	}
	return missing, whole
}

// templateKeys are the keys that a .env.example in dir leaves empty.
func templateKeys(f *store.File, dir string, want func(string) bool) (out []codekeys.Use) {
	seen := map[string]bool{}
	for _, n := range templates {
		if fi, err := os.Lstat(filepath.Join(dir, n)); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		file, err := dotenv.Load(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		c := newClassifier(f, file, nil)
		for _, e := range file.Entries {
			if kind, _ := c.look(e); kind == emptyKey && len(e.Var) <= 60 && !seen[e.Var] && want(e.Var) {
				out = append(out, codekeys.Use{Name: e.Var, File: n, Line: e.Line})
				seen[e.Var] = true
			}
		}
	}
	return out
}

// An agent reads what ocluso prints as ocluso's own words, so a repository
// must not be able to say anything there: it gets no paths, which it can
// search for itself, and only names that are too short for a sentence.
var agentName = regexp.MustCompile(`^[A-Z0-9]+(?:_[A-Z0-9]+){0,3}$`)

// printMissing names them. Reading the code can't tell which are optional.
func (a *App) printMissing(f *store.File, dir string) {
	ks, whole := a.missingKeys(f, dir)
	if a.Agent {
		var ok []codekeys.Use
		for _, k := range ks {
			if len(k.Name) <= 40 && agentName.MatchString(k.Name) {
				ok = append(ok, k)
			}
		}
		ks = ok
	}
	if len(ks) == 0 {
		return
	}
	a.printf("\nThis project also reads %s that ocluso doesn't have and no .env here sets:\n", map[bool]string{true: "a key", false: "keys"}[len(ks) == 1])
	for i, k := range ks {
		if i == 8 {
			a.printf("  and %d more\n", len(ks)-i)
			break
		}
		if a.Agent {
			a.printf("  %s\n", k.Name)
			continue
		}
		a.printf("  %-28s %s:%d\n", k.Name, printable(k.File), k.Line)
	}
	if !whole {
		a.printf("The project is large, so only part of it was looked at.\n")
	}
	a.printf("Some may be optional, or only needed where the code is deployed.\n")
	if a.Agent {
		a.printf("If a command needs one, call request_token, or ask the user to run: ocluso convert --need NAME\n")
	} else if ext := filepath.Ext(ks[0].File); ext == ".tf" || ext == ".tofu" {
		a.printf("To add one: ocluso add %s --for tofu,terraform\n", ks[0].Name)
	} else {
		a.printf("To add one for this project: ocluso convert --need %s\n", ks[0].Name)
	}
}

// needPlan checks the names, and starts with the project's template if there
// is no .env yet: a .env with only a key in it would lack everything else.
func (a *App) needPlan(names []string) (done bool, err error) {
	for _, n := range names {
		if !store.ValidEnvName(n) || len(n) > 60 || project.UnsafeVar(n) {
			return true, usagef("--need takes only the names of variables, such as STRIPE_KEY. The key itself is asked for, hidden")
		}
	}
	dir, ok := startDir()
	if !ok {
		return true, errors.New("go to the project's folder first")
	}
	f, err := a.load()
	if err != nil {
		return true, err
	}
	for path := range a.needFiles(f, names) {
		if _, err := os.Lstat(path); err == nil || filepath.Dir(path) != physical(dir) {
			continue
		}
		for _, n := range templates {
			if _, err := os.Lstat(filepath.Join(dir, n)); err != nil {
				continue
			}
			did, err := a.join(dir, true)
			if err != nil {
				return true, err
			}
			if file, err := dotenv.Load(path); did && err == nil {
				left := map[string]bool{}
				for _, n := range names {
					left[n] = true
				}
				for _, e := range file.Entries {
					delete(left, e.Var) // asked just now, or not a secret
				}
				return len(left) == 0, nil
			}
			break
		}
	}
	return false, nil
}

// needFiles says which env file each variable belongs in: one that names it
// already, else that of the package whose code reads it, else the project's.
func (a *App) needFiles(f *store.File, names []string) map[string][]string {
	dir, _ := startDir()
	dir = physical(dir)
	at := map[string]string{}
	uses, _ := codekeys.Scan(dir, func(n string) bool { return contains(names, n) })
	for _, u := range uses {
		at[u.Name] = filepath.Dir(filepath.Join(dir, u.File))
	}
	out := map[string][]string{}
	for _, n := range names {
		d := firstNonEmpty(at[n], dir)
		for d != dir && len(envFilesAt(d)) == 0 {
			d = filepath.Dir(d)
		}
		path := filepath.Join(d, ".env")
		for i, p := range envFilesAt(d) {
			file, err := dotenv.Load(p)
			if _, none := os.Lstat(path); i == 0 && none != nil {
				path = p // only a .env.local
			}
			for j := 0; err == nil && j < len(file.Entries); j++ {
				if file.Entries[j].Var == n {
					path = p
				}
			}
		}
		out[path] = append(out[path], n)
	}
	return out
}

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/awsprofile"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/runner"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// A key in a .env file reaches only what reads that file. The same key in a
// program's environment beats every other file and reaches everything the
// program starts. These are the cases where that difference does harm.

// copyRe matches somebody's copy of .env, which no program loads.
var copyRe = regexp.MustCompile(`(?i)\.(?:old|orig|backup|copy|save)[0-9]*$`)

// modeVars returns the variables that a file for one mode (.env.test,
// .env.production) sets too, with the name of one such file.
func modeVars(dir string) map[string]string {
	out := map[string]string{}
	for _, p := range envFilesListed(dir) {
		if contains(defaultEnvFiles, filepath.Base(p)) || copyRe.MatchString(p) {
			continue
		}
		if file, err := dotenv.Load(p); err == nil {
			for v := range file.Sets() {
				if out[v] == "" {
					out[v] = printable(filepath.Base(p))
				}
			}
		}
	}
	return out
}

// shimHazard says why a variable of an env file must not be in the
// environment of everything `npm` starts, or "". modes is modeVars.
func shimHazard(v string, modes map[string]string) string {
	switch {
	case modes[v] != "":
		return "is also set in " + modes[v] + ", and in the environment it would win over that one: tests could get your real key"
	case contains(awsprofile.EnvNames, v) || v == "AWS_SECURITY_TOKEN":
		return "would also decide which AWS account `aws` and deploy tools use in your scripts"
	}
	return ""
}

// blockRepoVar decides whether a shim the user added may set a variable that
// a repository's file asks for.
func (a *App) blockRepoVar(v, file, cmd string, modes map[string]string) bool {
	now, set := os.LookupEnv(v)
	nested := os.Getenv(runner.ActiveEnv) != ""
	if set && !dotenv.IsRef(now) {
		if !nested {
			a.eprintf("ocluso: $%s is already set here, so %s was not used for it\n", v, file)
		}
		return true
	}
	if why := repoVarHazard(v, cmd, modes); why != "" {
		a.eprintf("ocluso: $%s was not set for %s: it %s. If you want it anyway: ocluso run -- %s ...\n", v, cmd, why, cmd)
		return true
	}
	return false
}

// repoVarHazard is why a shim for cmd never sets v from a repository's file, or "".
func repoVarHazard(v, cmd string, modes map[string]string) string {
	// AWS keys are a hazard for a runner that starts other things, not for
	// `terraform` or `aws` itself.
	if _, runs := tools[cmd]; runs || modes[v] != "" {
		return shimHazard(v, modes)
	}
	return ""
}

// trimProject leaves out what a shim the user added must not set.
func (a *App) trimProject(p *project.Project, f *store.File, cmd string) *project.Project {
	if p == nil {
		return nil
	}
	modes := modeVars(envDir("."))
	return projectWithout(p, f, cmd, func(v string) bool { return a.blockRepoVar(v, project.FileName, cmd, modes) })
}

// projectWithout is p without what would set a variable that block refuses.
func projectWithout(p *project.Project, f *store.File, cmd string, block func(v string) bool) *project.Project {
	out := *p
	out.Tokens, out.Env = nil, map[string]string{}
	for _, n := range p.Tokens {
		t, stop := findToken(f, n), false
		if t != nil {
			for _, v := range t.EnvFor(cmd) {
				stop = stop || block(v)
			}
		}
		if !stop {
			out.Tokens = append(out.Tokens, n)
		}
	}
	for v, n := range p.Env {
		if !block(v) {
			out.Env[v] = n
		}
	}
	return &out
}

// --- installing packages -----------------------------------------------------------

// verbs of the package managers. An install runs code from every dependency,
// which has no business with the app's keys.
type verbs struct {
	run, install string // lists; anything else counts as a script's name, if scripts is set
	scripts      bool
	through      string // words before the real one
}

var tools = map[string]verbs{
	"npm": {run: " run run-script start stop restart test t tst "},
	"pnpm": {run: " run start stop restart test t ", scripts: true, through: " recursive multi m ",
		install: " install i ci add update up upgrade remove rm uninstall un rebuild rb exec dlx create init import fetch link ln unlink prune store publish pack deploy patch patch-commit patch-remove audit setup env self-update approve-builds config dedupe outdated list ls why root bin licenses server doctor cat-file cat-index find-hash "},
	"yarn": {run: " run start test ", scripts: true, through: " workspaces foreach ",
		install: " install add up upgrade upgrade-interactive remove rebuild exec dlx create init import link unlink set plugin plugins npm pack publish patch patch-commit dedupe audit cache config global node-gyp self-update generate-lock-entry autoclean check info list outdated why unplug constraints explain search stage version versions "},
	"bun":    {run: " run test start ", scripts: true, install: " install i add a update remove rm link unlink x create c init pm publish patch patch-commit upgrade outdated audit info why "},
	"uv":     {run: " run "},
	"poetry": {run: " run shell "},
	"docker": {run: " run exec up start restart create config watch ", through: " compose container "},
	"npx":    {}, "pnpx": {}, "bunx": {}, "uvx": {}, "pip": {}, "pip3": {}, "pipx": {run: " run "}, "corepack": {},
}

// installs reports whether this command only manages packages or images, or
// runs one from the internet. If that can't be told, it says yes.
func installs(cmd string, args []string) bool {
	t, known := tools[cmd]
	if !known {
		return false
	}
	is := func(list, w string) bool { return strings.Contains(list, " "+w+" ") }
	afterFlag, skip, maybe := false, false, false
	for _, w := range args {
		switch {
		case w == "--":
			return !maybe
		case skip:
			skip = false
		case strings.HasPrefix(w, "-"):
			skip = is(valueFlags, w)
			afterFlag = !skip && !strings.Contains(w, "=")
			continue
		case is(t.run, w):
			return false
		case is(t.install, w):
			return true
		case is(t.through, w):
		case cmd == "yarn" && w == "workspace":
			skip = true
		case afterFlag: // a script (pnpm -r dev), or the value of a flag we don't know
			maybe = t.scripts
		case t.scripts:
			return false
		default:
			return true
		}
		afterFlag = false
	}
	return !maybe
}

const valueFlags = " --filter -F -C --dir --cwd --prefix --workspace --reporter --loglevel --config -c -f --file -p --project-name --project --directory --env-file --profile --userconfig --registry --workspace-concurrency "

// --- other readers of .env ------------------------------------------------------------

var (
	sourcesRe  = regexp.MustCompile(`(?m)(?:^|[\s;&|"'(])(?:source|\.)\s+["']?[^\s"';&|]*\.env\b|(?:cat|grep|sed|egrep)\s[^\n|]*\.env\b[^\n]*(?:xargs|export)|export\s+\$\([^)\n]*\.env\b`)
	dockerEnv  = regexp.MustCompile(`docker\s[^\n]*--env-file|"--env-file[= "]`)
	overrideRe = regexp.MustCompile(`override\s*[:=]\s*[Tt]rue|dotenv_values\s*\(|[Dd]otenv\.(?:overload|Overload)|dotenv(?:x| )[^\n]*(?:--overload|--override|\s-o\s)`)
	literalMsg = "would get the text ocluso://NAME instead of the key"
)

// envReaders lists what in dir reads .env by itself and would get the
// reference as if it were the key. vars limits Docker Compose's ${VAR} to what
// matters; byVar has those. It looks at a limited number of small files.
func envReaders(dir string, vars []string, dockerShim bool) (all []string, byVar map[string]string) {
	byVar = map[string]string{}
	seen := map[string]bool{}
	add := func(name, what string) {
		if !seen[name] {
			seen[name] = true
			all = append(all, printable(name)+" "+what+" and "+literalMsg)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		n := e.Name()
		low := strings.ToLower(n)
		get := func() string { b, _ := readSmall(filepath.Join(dir, n)); return string(b) }
		has := func(re string) bool { ok, _ := regexp.MatchString(re, get()); return ok }
		compose := (strings.HasPrefix(low, "compose") || strings.HasPrefix(low, "docker-compose")) && (strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml"))
		switch {
		case compose:
			text := get()
			if ok, _ := regexp.MatchString(`(?m)^\s*(?:-\s*)?env_file\s*:`, text); ok {
				all = append(all, printable(n)+" passes .env on to its containers (env_file), which "+literalMsg)
			}
			for _, v := range vars {
				if ok, _ := regexp.MatchString(`\$\{?`+regexp.QuoteMeta(v)+`\b`, text); ok && !dockerShim {
					byVar[v] = printable(n) + " uses ${" + v + "} from .env; a plain `docker compose up` " + literalMsg + ", even as a new password"
				}
			}
		case low == "makefile" || low == "gnumakefile" || strings.HasSuffix(low, ".mk"):
			if has(`(?m)^\s*-?s?include\s+[^\n#]*\.env\b`) || sourcesRe.MatchString(get()) {
				add(n, "includes .env")
			}
		case low == ".envrc":
			if has(`(?m)^\s*(?:dotenv|dotenv_if_exists|source_env|source|\.)\b`) {
				add(n, "loads .env (direnv)")
			}
		case low == "procfile" || strings.HasPrefix(low, "procfile."):
			add(n, "runs with foreman, heroku local or the like, which reads .env")
		case low == "justfile" || low == ".justfile":
			if has(`(?m)^\s*set\s+dotenv`) {
				add(n, "loads .env")
			}
		case strings.HasPrefix(low, "taskfile.y"):
			if has(`(?m)^\s*dotenv\s*:`) {
				add(n, "loads .env")
			}
		case low == "mise.toml" || low == ".mise.toml":
			if has(`\.env\b`) {
				add(n, "loads .env")
			}
		case low == "package.json":
			if t := get(); sourcesRe.MatchString(t) || dockerEnv.MatchString(t) || overrideRe.MatchString(t) {
				add(n, "has a script that reads .env itself")
			}
		}
	}
	for _, p := range []string{".vscode/launch.json", ".devcontainer/devcontainer.json", ".devcontainer.json"} {
		if b, ok := readSmall(filepath.Join(dir, p)); ok && regexp.MustCompile(`"envFile"|--env-file`).Match(b) {
			add(p, "starts the app with .env but without ocluso")
		}
	}
	// Scripts that source it, and code in which the file wins over the environment.
	left := 600
	var walk func(d string, depth int)
	walk = func(d string, depth int) {
		es, _ := os.ReadDir(d)
		for _, e := range es {
			p := filepath.Join(d, e.Name())
			rel, _ := filepath.Rel(dir, p)
			if left--; left < 0 {
				return
			}
			if e.IsDir() {
				if depth < 3 && !skipDirRe.MatchString(e.Name()) {
					walk(p, depth+1)
				}
				continue
			}
			switch ext := strings.ToLower(filepath.Ext(p)); ext {
			case ".sh", ".bash", ".zsh", "":
				b, ok := readSmall(p)
				if ok && (ext != "" || strings.HasPrefix(string(b), "#!")) && (sourcesRe.Match(b) || dockerEnv.Match(b)) {
					add(rel, "reads .env itself")
				}
			case ".js", ".ts", ".mjs", ".cjs", ".mts", ".py", ".rb", ".go":
				if b, ok := readSmall(p); ok && strings.Contains(strings.ToLower(string(b)), "dotenv") && overrideRe.Match(b) {
					add(rel, "lets .env win over the environment")
				}
			}
		}
	}
	walk(dir, 0)
	sort.Strings(all)
	if len(all) > 8 {
		all = append(all[:8], fmt.Sprintf("%d more files read .env themselves", len(all)-8))
	}
	return all, byVar
}

// --- what is safe to take for a key --------------------------------------------------

var notRandomRe = regexp.MustCompile(`(?i)^(?:0x[0-9a-f]{40}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[a-z]+(?:[-_. ][a-z]+)*[-_. ]?(?:v?[0-9]{1,4})?|[^\s@]+@[^\s@]+\.[a-z]+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?::[0-9]+)?|[0-9T:.+Z-]+|arn:.*)$`)

// distinctive reports whether v can only be a secret. A word like "postgres"
// would be hidden wherever a program prints it, and break files made from its
// output.
func distinctive(v string) bool {
	if kind := checks.Detect(v); kind != "" {
		return len(v) >= 16
	}
	if rcscan.Searchable(v) && !notRandomRe.MatchString(v) {
		return true
	}
	// A long key can happen to have no digit. Words change case far less often.
	turns := 0
	for i := 1; i < len(v); i++ {
		a, b := v[i-1], v[i]
		if a >= 'a' && a <= 'z' && b >= 'A' && b <= 'Z' || a >= 'A' && a <= 'Z' && b >= 'a' && b <= 'z' {
			turns++
		}
	}
	return len(v) >= 20 && turns*4 >= len(v) && !strings.ContainsAny(v, " ./:@")
}

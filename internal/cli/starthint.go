package cli

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/shims"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// A program started without ocluso gets none of the keys of a converted
// project: its own .env loader hands it the text ocluso://NAME, and the
// provider answers "invalid API key". The hint says so before that happens,
// with the command to type instead.
//
// Two callers. The lines `ocluso setup` writes into the shell file call
// `ocluso _start-hint` (the line in OCLUSO_START_LINE) before one of the usual ways to start a program
// runs in a folder whose .env has references (internal/setup/templates.go).
// The hooks of AI agents call startAdvice after a command of theirs failed.
// Neither gives anybody a key: the answer is text, and it never holds a value,
// a line of the file or a name from it.

// noStartHint switches the hint off, in the shell file and here.
const (
	noStartHint  = "OCLUSO_NO_START_HINT"
	startLineEnv = "OCLUSO_START_LINE"
)

// What `ocluso _start-hint` exits with, for the shell function that called it.
const (
	hintSaid = 0 // said: nothing more for this folder in this terminal
	hintFine = 3 // this command gets the keys by itself here: don't ask about it again
	hintSkip = 4 // nothing for this command line (npm install): ask about the next
	hintNone = 5 // nothing in this folder: don't ask again until ocluso ran here
)

// typedLine is a command line taken apart as far as the hint needs.
type typedLine struct {
	line  string
	from  string   // where it was typed
	dir   string   // where it runs: after a leading "cd DIR &&"
	at    int      // where the program's word starts in line
	end   int      // where the part that may follow "ocluso run --" ends
	prog  string   // the program as typed, without quotes
	args  []string // its arguments, up to the first | & ; < >
	names []string // variables assigned in front of it
}

type shWord struct {
	text       string
	start, end int
	dynamic    bool // has a $: the shell would change it
}

// shWords splits the simple command at s[i:] into words, up to the first
// | & ; < > ( ) or line break, which is at stop. bad: a quote is left open, or
// a part of it is itself a command.
func shWords(s string, i int) (words []shWord, stop int, bad bool) {
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) || strings.IndexByte("|&;<>()\n", s[i]) >= 0 {
			return words, i, false
		}
		w := shWord{start: i}
		var b strings.Builder
		for i < len(s) && strings.IndexByte(" \t|&;<>()\n", s[i]) < 0 {
			switch c := s[i]; c {
			case '\'':
				j := strings.IndexByte(s[i+1:], '\'')
				if j < 0 {
					return nil, i, true
				}
				b.WriteString(s[i+1 : i+1+j])
				i += j + 2
			case '"':
				for i++; i < len(s) && s[i] != '"'; i++ {
					switch {
					case s[i] == '`' || s[i] == '$' && i+1 < len(s) && s[i+1] == '(':
						return nil, i, true
					case s[i] == '$':
						w.dynamic = true
					case s[i] == '\\' && i+1 < len(s):
						i++
					}
					b.WriteByte(s[i])
				}
				if i >= len(s) {
					return nil, i, true
				}
				i++
			case '\\':
				if i+1 < len(s) {
					b.WriteByte(s[i+1])
				}
				i += 2
			case '`':
				return nil, i, true
			case '$':
				if i+1 < len(s) && s[i+1] == '(' {
					return nil, i, true
				}
				w.dynamic = true
				b.WriteByte(c)
				i++
			default:
				b.WriteByte(c)
				i++
			}
		}
		i = min(i, len(s))
		w.text, w.end = b.String(), i
		words = append(words, w)
	}
}

// listEnd is where the pipeline that starts before s[i:] ends: at the first
// && || ; or line break outside quotes. A pipe, a redirection and a trailing &
// belong to it.
func listEnd(s string, i int) int {
	for i < len(s) {
		switch c := s[i]; {
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return len(s)
			}
			i += j + 2
		case c == '"':
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' {
					i++
				}
			}
			i++
		case c == '\\':
			i += 2
		case c == ';' || c == '\n':
			return i
		case (c == '&' || c == '|') && i+1 < len(s) && s[i+1] == c:
			return i
		default:
			i++
		}
	}
	return len(s)
}

var durationRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?[smhd]?$`)

// parseTyped finds the program a command line starts, or nil if that can't
// be told simply: it begins with a keyword, sudo, a variable or a subshell.
func parseTyped(line, dir string) *typedLine {
	t := &typedLine{line: line, from: dir, dir: dir}
	i := 0
	for round := 0; round < 2; round++ {
		words, stop, bad := shWords(line, i)
		if bad || len(words) == 0 {
			return nil
		}
		// Agents often write: cd DIR && COMMAND
		if round == 0 && words[0].text == "cd" && len(words) == 2 && !words[1].dynamic && strings.HasPrefix(line[stop:], "&&") {
			d := words[1].text
			switch {
			case d == "~" || strings.HasPrefix(d, "~/"):
				d = filepath.Join(config.Home(), d[1:])
			case strings.HasPrefix(d, "~") || d == "-":
				return nil
			case !filepath.IsAbs(d):
				d = filepath.Join(dir, d)
			}
			t.dir, i = d, stop+2
			continue
		}
		k := 0
	front:
		for ; k < len(words); k++ {
			w := words[k].text
			if name, _, ok := strings.Cut(w, "="); ok && store.ValidEnvName(name) {
				t.names = append(t.names, name)
				continue
			}
			switch w {
			case "command", "exec", "time", "nohup", "noglob", "nocorrect", "env", "timeout":
				if k+1 < len(words) && strings.HasPrefix(words[k+1].text, "-") {
					return nil // their own options: not followed here
				}
				if w == "timeout" {
					if k+1 >= len(words) || !durationRe.MatchString(words[k+1].text) {
						return nil
					}
					k++
				}
			default:
				break front
			}
		}
		if k >= len(words) || words[k].dynamic || words[k].text == "" {
			return nil
		}
		t.prog, t.at = words[k].text, words[k].start
		for _, w := range words[k+1:] {
			t.args = append(t.args, w.text)
		}
		t.end = listEnd(line, stop)
		return t
	}
	return nil
}

// suggestion is the line to type instead: the same one, with `ocluso run --`
// before the program. What was typed is repeated only if nothing in it looks
// like a key.
func (t *typedLine) suggestion() string {
	typed := strings.TrimRight(t.line[:t.end], " \t")
	out := strings.TrimLeft(typed[:t.at]+"ocluso run -- "+typed[t.at:], " \t")
	secret := len(out) > 300 || out != printable(out) || mayHoldKey.MatchString(typed)
	for _, n := range t.names {
		secret = secret || commitcheck.SecretName(n)
	}
	for _, word := range strings.Fields(typed) {
		word = strings.Trim(word, `"'`)
		if _, v, ok := strings.Cut(word, "="); ok {
			word = v
		}
		if t.isFile(word) { // a long path is no key
			continue
		}
		for _, w := range longWord.FindAllString(word, -1) {
			secret = secret || strings.ToLower(w) != w && strings.ToUpper(w) != w && strings.ContainsAny(w, "0123456789") || len(w) >= 32 && hexWord.MatchString(w)
		}
	}
	if !secret {
		_, kinds := commitcheck.NewFinder(nil).Found([]byte(typed))
		secret = len(kinds) > 0
	}
	if secret {
		return "ocluso run -- " + printable(filepath.Base(t.prog)) + " …"
	}
	// docker run --env-file reads the file itself, whatever its own environment
	// holds: it needs the file with the keys filled in, through a pipe.
	if base := filepath.Base(t.prog); base == "docker" || base == "podman" {
		file, n, args := "", 0, append([]string{}, t.args...)
		for i, a := range args {
			if v, ok := strings.CutPrefix(a, "--env-file="); ok {
				file, n, args[i] = v, n+1, "--env-file={}"
			} else if a == "--env-file" && i+1 < len(args) {
				file, n, args[i+1] = args[i+1], n+1, "{}"
			}
		}
		if n == 1 && t.end == len(strings.TrimRight(t.line, " \t")) && !strings.ContainsAny(t.line[t.at:], "|&<>") {
			for i, a := range args {
				if a != "{}" && a != "--env-file={}" {
					args[i] = shellQuoteIf(a)
				}
			}
			return strings.TrimLeft(typed[:t.at], " \t") + "ocluso run --file " + shellQuoteIf(file) + " -- " + t.prog + " " + strings.Join(args, " ")
		}
		if n > 0 {
			return "ocluso run --file .env -- " + printable(base) + " run --env-file {} …"
		}
	}
	return out
}

// isFile reports whether w names something that exists, seen from where the
// line was typed or from where its command runs.
func (t *typedLine) isFile(w string) bool {
	if w == "" {
		return false
	}
	if w == "~" || strings.HasPrefix(w, "~/") {
		w = filepath.Join(config.Home(), w[1:])
	}
	for _, dir := range []string{t.from, t.dir} {
		p := w
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, p)
		}
		if _, err := os.Lstat(p); err == nil {
			return true
		}
	}
	return false
}

var (
	// A login in an address, or an option named like a key.
	mayHoldKey = regexp.MustCompile(`://[^/\s:@]*:[^/\s@]+@|(?i)(?:^|\s)--?[a-z-]*(?:key|token|secret|passw|pwd|credential|auth)[a-z-]*(?:[=\s]|$)`)
	longWord   = regexp.MustCompile(`[A-Za-z0-9_\-]{20,}`)
	hexWord    = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

// Words after the program that plainly don't run the project's code.
var notAStart = map[string]bool{}

// Commands that start something when typed alone.
var startsBare = map[string]bool{}

// linkable are the commands the hint offers to link: those `ocluso convert`
// links by itself, and node. For any other, the answer is `ocluso run --`.
var linkable = map[string]bool{"npm": true, "pnpm": true, "yarn": true, "bun": true, "uv": true, "poetry": true, "docker": true, "node": true}

func init() {
	for _, w := range strings.Fields(`install add remove uninstall update upgrade build compile fmt format lint check clippy clean init new create
		generate version help login logout publish doc docs completion completions info list ls config cache vendor tidy get mod vet env link unlink
		pull push ps logs down stop rm images status search outdated audit`) {
		notAStart[w] = true
	}
	for _, w := range strings.Fields(`make just task next vite nuxt astro nodemon air foreman hivemind pytest tox nox rspec rake`) {
		startsBare[w] = true
	}
}

// startsProgram reports whether this command runs the project's own code,
// which is what reads keys. An install, a build, a version flag and an
// interpreter without a file don't. Where it can't tell, it says yes.
func startsProgram(prog string, args []string) bool {
	base, first := filepath.Base(prog), ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			first = a
			break
		}
	}
	if len(args) == 0 {
		return strings.Contains(prog, "/") && !setup.Starter(base) || startsBare[base]
	}
	if len(args) == 1 {
		switch args[0] {
		case "--version", "-version", "-V", "-v", "--help", "-h":
			return false
		}
	}
	switch base {
	case "npx", "pnpx", "bunx", "uvx": // they run a package, and `installs` says so
		return true
	case "podman":
		return !installs("docker", args)
	case "docker-compose", "podman-compose":
		return !installs("docker", append([]string{"compose"}, args...))
	case "go":
		return first == "run" || first == "test" || first == "generate"
	case "cargo":
		return first == "run" || first == "r" || first == "test" || first == "t" || first == "bench" || first == "watch"
	case "dotnet":
		return first == "run" || first == "test" || first == "watch"
	case "bundle":
		return first == "exec"
	case "heroku":
		return first == "local"
	case "vercel", "netlify", "wrangler":
		return first == "dev"
	}
	if _, known := tools[base]; known {
		return !installs(base, args)
	}
	if strings.HasPrefix(base, "python") || base == "pypy3" {
		for i, a := range args {
			if a == "-m" && i+1 < len(args) {
				switch args[i+1] {
				case "pip", "venv", "ensurepip", "virtualenv", "build", "compileall", "pydoc":
					return false
				}
			}
		}
	}
	return !notAStart[first]
}

// viaOcluso reports whether what the command runs already goes through
// ocluso: a Makefile, a package's scripts or the project's own script that say
// `ocluso run` themselves. It reads a few small files beside the command.
func viaOcluso(dir, prog string) bool {
	var files []string
	switch base := filepath.Base(prog); {
	case strings.Contains(prog, "/") && !setup.Starter(base):
		files = []string{prog}
	case base == "make":
		files = []string{"GNUmakefile", "makefile", "Makefile"}
	case base == "just":
		files = []string{"justfile", "Justfile", ".justfile"}
	case base == "task":
		files = []string{"Taskfile.yml", "Taskfile.yaml", "taskfile.yml"}
	case base == "npm" || base == "pnpm" || base == "yarn" || base == "bun":
		files = []string{"package.json"}
	case base == "foreman" || base == "overmind" || base == "hivemind" || base == "honcho" || base == "heroku":
		files = []string{"Procfile", "Procfile.dev"}
	}
	for _, f := range files {
		if !filepath.IsAbs(f) {
			f = filepath.Join(dir, f)
		}
		fi, err := os.Stat(f)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
			continue
		}
		if b, err := os.ReadFile(f); err == nil && usesOcluso.Match(b) {
			return true
		}
	}
	return false
}

var usesOcluso = regexp.MustCompile(`\bocluso\s+run\b`)

// startAdvice is what to tell whoever starts line in dir.
type startAdvice struct {
	code int
	text string // "" if there is nothing to say
	root string // the folder whose files it is about
}

// shortPath is p with ~ for the home folder, whichever way that is written.
func shortPath(p string) string {
	if r, err := filepath.Rel(physical(config.Home()), p); err == nil && r != "." && !strings.HasPrefix(r, "..") {
		return "~/" + r
	}
	return tilde(p)
}

// envFileName names the files the references are in, short if they are in dir.
func envFileName(dir string, paths map[string]bool) string {
	name := ""
	for _, p := range keys(paths) {
		n := filepath.Base(p)
		if physical(filepath.Dir(p)) != physical(dir) {
			n = shortPath(p)
		}
		if name == "" || filepath.Base(p) == defaultEnvFiles[0] {
			name = n
		}
	}
	return printable(name)
}

// startAdvice decides whether line, started in dir, gets the keys this folder
// names, and what to type if not. after: the command has run and failed (an
// agent's hook); else it is about to start. onPath: the caller's PATH is the
// one that will find the command.
func (a *App) startAdvice(dir, line string, after, onPath bool) startAdvice {
	t := parseTyped(line, dir)
	if t == nil {
		return startAdvice{code: hintSkip}
	}
	base := filepath.Base(t.prog)
	isPath := strings.Contains(t.prog, "/")
	if base == "ocluso" {
		return startAdvice{code: hintSkip}
	}
	if isPath && !setup.Starter(base) {
		p := t.prog
		if !filepath.IsAbs(p) {
			p = filepath.Join(t.dir, p)
		}
		if fi, err := os.Stat(p); err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
			return startAdvice{code: hintSkip}
		}
		// Only a program of this project: /usr/bin/curl reads no .env.
		if rel, err := filepath.Rel(envRoot(t.dir), physical(p)); err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			return startAdvice{code: hintSkip}
		}
	} else if !setup.Starter(base) {
		return startAdvice{code: hintSkip}
	}
	if !startsProgram(t.prog, t.args) {
		return startAdvice{code: hintSkip}
	}
	if viaOcluso(t.dir, t.prog) { // it says `ocluso run` itself
		return startAdvice{code: hintFine}
	}

	// Warnings about these files belong to `ocluso run`, not to a hint.
	stderr := a.Stderr
	a.Stderr = io.Discard
	defer func() { a.Stderr = stderr }()
	f, err := a.load()
	if err != nil {
		return startAdvice{code: hintNone}
	}
	gate, gerr := a.lookupEnv(t.dir, nil)
	approved, waiting := map[string]bool{}, map[string]bool{}
	state := ""
	for _, v := range refVars(gate) {
		approved[gate.from[v]] = true
	}
	for _, r := range gate.blocked {
		for _, ref := range r.Refs {
			if !project.IsAddress(ref) { // an address alone may be for another tool, such as op run
				waiting[r.Path], state = true, firstNonEmpty(state, r.state)
			}
		}
	}
	shimmed := func() bool {
		if isPath || shims.Target(config.ShimDir(), base) == "" {
			return false
		}
		if !onPath {
			return true
		}
		p, err := exec.LookPath(base)
		return err == nil && physical(filepath.Dir(p)) == physical(config.ShimDir())
	}
	say := t.suggestion()
	name := printable(base)
	if isPath {
		name = printable(t.prog)
	}
	root := envDir(t.dir)
	switch {
	case gerr != nil || len(approved) > 0 || len(waiting) > 0:
		// A linked command gets them, or says itself why not. But docker hands
		// its --env-file to the container as it is, linked or not.
		ownFile := (base == "docker" || base == "podman") && slices.ContainsFunc(t.args, func(a string) bool { return a == "--env-file" || strings.HasPrefix(a, "--env-file=") })
		if contains(f.Settings.ExtraShims, base) && shimmed() {
			if ownFile && len(approved) > 0 && (a.Agent || after) {
				return startAdvice{root: root, text: "ocluso: the container got the text ocluso://NAME where " + envFileName(t.dir, approved) + " has a key: " + name + " reads that file itself. Run it as: " + say}
			}
			if ownFile && len(approved) > 0 {
				return startAdvice{root: root, text: "ocluso: started this way, the container gets the text ocluso://… where " + envFileName(t.dir, approved) + " has a key: " + name + " reads that file itself. Type instead:\n  " + say}
			}
			return startAdvice{code: hintFine}
		}
		file := envFileName(t.dir, approved)
		if len(approved) == 0 {
			file = envFileName(t.dir, waiting)
		}
		if file == "" {
			file = defaultEnvFiles[0]
		}
		if gerr == nil && len(approved) == 0 {
			if a.Agent || after {
				return startAdvice{root: root, text: "ocluso: this command got no keys: " + file + " has references (ocluso://NAME), not keys, and it " + trustWhy(state) +
					". Ask the user to run `ocluso trust` in " + printable(shortPath(root)) + " (you cannot approve it), then run it as: " + say}
			}
			return startAdvice{root: root, text: "ocluso: started this way, " + name + " gets no keys: " + file + " has references (ocluso://…), not keys, and it " + trustWhy(state) +
				".\n  Review and allow it: ocluso trust      Then: " + say}
		}
		if a.Agent || after {
			return startAdvice{root: root, text: "ocluso: this command was started without ocluso, so it got no keys: " + file +
				" has references (ocluso://NAME) that only ocluso fills in. Run it as: " + say}
		}
		link := ""
		if !isPath && linkable[base] && !contains(f.Settings.ExtraShims, base) && !ownFile {
			link = "      To have plain `" + name + "` get them: ocluso shims add " + name
		}
		return startAdvice{root: root, text: "ocluso: started this way, " + name + " gets no keys: " + file + " has references (ocluso://…) that only ocluso fills in. Type instead:\n  " + say + link}
	}

	// No references: a declaration the user approved may still ask for keys.
	pg, err := a.lookupProject(t.dir)
	proj := pg.trusted()
	if err != nil || proj == nil || len(proj.TokenNames()) == 0 {
		return startAdvice{code: hintNone}
	}
	root = filepath.Dir(proj.Path)
	if isPath || !proj.AppliesTo(base) {
		if len(proj.Commands) > 0 { // the file says whom its keys are for
			return startAdvice{code: hintFine}
		}
	} else if shimmed() {
		return startAdvice{code: hintFine}
	}
	if a.Agent || after {
		return startAdvice{root: root, text: "ocluso: this command was started without ocluso, so it got none of the keys this project asks for in " + project.FileName + ". Run it as: " + say}
	}
	return startAdvice{root: root, text: "ocluso: started this way, " + name + " gets none of the keys this project asks for in " + project.FileName + ". Type instead:\n  " + say}
}

// cmdStartHint is called by the shell file before a command runs. It prints
// the hint, if any, and tells the shell with its exit code what to remember.
//
// The typed line comes in OCLUSO_START_LINE, not as an argument: every user of
// the computer can read a program's arguments, and a typed line may hold a key
// (`API_KEY=… node server.js`). An argument is still taken, for a person trying it.
func (a *App) cmdStartHint(in []string) int {
	line := os.Getenv(startLineEnv)
	os.Unsetenv(startLineEnv)
	if len(in) == 1 {
		line = in[0]
	}
	if len(in) > 1 || line == "" || os.Getenv(noStartHint) != "" {
		return hintNone
	}
	adv := a.startAdvice(a.workDir(), line, false, true)
	if adv.text != "" {
		a.eprintf("%s\n", adv.text)
	}
	return adv.code
}

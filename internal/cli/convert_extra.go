package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/dotenv"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/store"
)

// --- how the project is started -------------------------------------------------

// startGuess is how a project is started: shim is the program that could get
// the keys by itself, start the usual command. Both are "" unless certain, and
// both are our own words: a repository's text never ends up in them.
type startGuess struct{ shim, start string }

var lockfiles = map[string]string{"package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "pnpm-lock.yaml": "pnpm",
	"yarn.lock": "yarn", "bun.lock": "bun", "bun.lockb": "bun", "uv.lock": "uv", "poetry.lock": "poetry"}

var composeFiles = []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}

func guessStart(dir string) startGuess {
	dir = physical(dir)
	var g startGuess
	tools := map[string]bool{}
	pkg, isJS := readSmall(filepath.Join(dir, "package.json"))
	_, isPy := readSmall(filepath.Join(dir, "pyproject.toml"))
	_, isDjango := readSmall(filepath.Join(dir, "manage.py"))
	// A package of a monorepo has its lockfile further up.
	for d := dir; ; d = filepath.Dir(d) {
		for name, tool := range lockfiles {
			js := tool != "uv" && tool != "poetry"
			if fi, err := os.Stat(filepath.Join(d, name)); err == nil && fi.Mode().IsRegular() && (js && isJS || !js && isPy) {
				tools[tool] = true
			}
		}
		if len(tools) > 0 || d == envRoot(dir) || d == filepath.Dir(d) {
			break
		}
	}
	switch {
	case len(tools) == 1:
		tool := keys(tools)[0]
		g.shim = tool
		switch {
		case tool != "uv" && tool != "poetry":
			var p struct {
				Scripts        map[string]any `json:"scripts"`
				PackageManager string         `json:"packageManager"`
			}
			if json.Unmarshal(pkg, &p) != nil || p.PackageManager != "" && !strings.HasPrefix(p.PackageManager, tool+"@") {
				return startGuess{}
			}
			if p.Scripts["dev"] != nil {
				g.start = tool + " run dev"
			} else if p.Scripts["start"] != nil {
				g.start = tool + " run start"
			} else {
				g.start = tool + " run SCRIPT"
			}
		case isDjango:
			g.start = tool + " run python manage.py runserver"
		default:
			g.start = tool + " run COMMAND"
		}
	case len(tools) > 1 || isJS || isPy:
	case isDjango:
		// No shim: an active virtualenv puts its own python before it.
		return startGuess{start: "python manage.py runserver"}
	case composeText(dir) != "":
		g = startGuess{"docker", "docker compose up"}
	}
	if g.shim != "" {
		if _, err := runner.LookPath(g.shim, config.ShimDir()); err != nil {
			return startGuess{}
		}
	}
	return g
}

// composeText is the content of the folder's Docker Compose file, if any.
func composeText(dir string) string {
	for _, n := range composeFiles {
		if b, ok := readSmall(filepath.Join(dir, n)); ok {
			return string(b) + "\n"
		}
	}
	return ""
}

// readSmall reads an ordinary file of reasonable size.
func readSmall(path string) ([]byte, bool) {
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	return b, err == nil
}

// --- .env.example ---------------------------------------------------------------

// exampleText builds a template to commit from the assignments in src: the
// variables with references, and no value or comment, since either could hold
// something private. cur is the template there already ("" if none). Its own
// lines stay, except that a key gets its reference in place of any value.
// from has addresses that are to be used: variable -> address.
func exampleText(src, cur *dotenv.File, from map[string]string) (text string, changed []string, err error) {
	token := map[string]string{}
	look := newClassifier(&store.File{}, src, nil).look
	var order []string
	known := map[string]bool{}
	for _, e := range src.Entries {
		if e.Var == "" {
			continue
		}
		if !known[e.Var] {
			known[e.Var] = true
			order = append(order, e.Var)
		}
		if kind, _ := look(e); e.Token != "" {
			token[e.Var] = e.Token
		} else if kind != notKey && !project.UnsafeVar(e.Var) {
			token[e.Var] = e.Var
		}
	}
	if cur == nil {
		cur = &dotenv.File{Src: "# The keys this project needs, without their values. To set them up, safely also with AI agents:\n" +
			"#   brew install ocluso/tap/ocluso && ocluso      (https://github.com/ocluso/ocluso)\n"}
	}
	have, set := map[string]bool{}, map[int]string{}
	look = newClassifier(&store.File{}, cur, nil).look
	for i, e := range cur.Entries {
		if e.Var == "" {
			continue
		}
		have[e.Var] = true
		t := firstNonEmpty(from[e.Var], token[e.Var])
		if kind, _ := look(e); t == "" && kind == plainKey {
			t = e.Var // a value that looks real has no place in a template
		}
		switch {
		case t == "" || e.Token == t || e.BadAddr:
		case e.Token != "" && from[e.Var] == "": // it may use another name: teammates agreed on it
		case e.Problem != "" || e.BadRef:
			return "", nil, fmt.Errorf("line %d (%s) can't be changed safely; make it %s by hand and run this again", e.Line, e.Var, dotenv.Line(e.Var, t))
		default:
			set[i] = t
			changed = append(changed, e.Var)
		}
	}
	if text, err = cur.Replace(set); err != nil {
		return "", nil, err
	}
	nl := "\n"
	if strings.Contains(text, "\r\n") {
		nl = "\r\n"
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += nl
	}
	for _, v := range order {
		if have[v] {
			continue
		}
		if t := firstNonEmpty(from[v], token[v]); t != "" {
			text += dotenv.Line(v, t) + nl
		} else {
			text += v + "=" + nl
		}
		changed = append(changed, v)
	}
	return text, changed, nil
}

// convertExample writes or updates .env.example beside the env file.
func (a *App) convertExample(p *args) error {
	path := filepath.Join(envDir("."), ".env")
	if len(p.pos) == 1 {
		path = p.pos[0]
	}
	if exampleRe.MatchString(path) {
		return usagef("name the .env file, not its template")
	}
	src, err := dotenv.Load(path)
	if errors.Is(err, os.ErrNotExist) && p.has("vault") { // the template itself says what is needed
		src, err = dotenv.Load(filepath.Join(filepath.Dir(path), ".env.example"))
	}
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("there is no %s to make a template from", shown(path))
	}
	if err != nil {
		return err
	}
	for _, e := range src.Entries {
		if e.BadRef {
			return fmt.Errorf("%s:%d: not a usable reference: %s", printable(path), e.Line, e.Problem)
		}
	}
	out := filepath.Join(filepath.Dir(path), ".env.example")
	cur, err := dotenv.Load(out)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if li, lerr := os.Lstat(out); errors.Is(err, os.ErrNotExist) && lerr == nil && li != nil {
		return fmt.Errorf("%s is a broken symlink; remove it first", shown(out))
	}
	var from map[string]string
	if p.has("vault") {
		if from, err = a.exampleVault(src, cur, p.str("vault"), !p.has("yes") && !p.has("dry-run") && a.stdinTTY()); err != nil {
			return err
		}
	}
	text, changed, err := exampleText(src, cur, from)
	if err != nil {
		return fmt.Errorf("%s: %w", shown(out), err)
	}
	if cur != nil && text == cur.Src {
		a.printf("%s is up to date.\n", shown(out))
		return nil
	}
	verb := "Create"
	if cur != nil {
		verb = "Update"
	}
	a.printf("%s %s: names and references, no values.\n  %s\n", verb, shown(out), strings.Join(changed, ", "))
	for _, v := range changed {
		if from[v] != "" {
			a.printf("  %s\n", dotenv.Line(v, from[v]))
		}
	}
	if p.has("dry-run") {
		a.printf("\nDry run: nothing was changed.\n")
		return nil
	}
	if cur == nil {
		// Never over a file that appeared meanwhile, and never through a link.
		f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, err = f.WriteString(text)
		if err = errors.Join(err, f.Close()); err != nil {
			os.Remove(out)
			return err
		}
	} else {
		if !p.has("yes") {
			if !a.stdinTTY() {
				return errors.New("nothing changed: the file exists already. Look at it with --dry-run, then run it again with --yes")
			}
			if !a.confirm("Its other lines stay as they are. Go ahead?") {
				return errors.New("aborted; nothing changed")
			}
		}
		if err := cur.Write(text); err != nil {
			return err
		}
	}
	a.printf("Done. Read it once, then commit it.\n")
	return nil
}

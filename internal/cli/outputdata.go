package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ocluso/ocluso/internal/conffile"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/runner"
	"golang.org/x/term"
)

// composeLoads returns every file Compose reads for a project: the named ones,
// or those it finds in dir by itself, and whatever they include. why is set if
// that can't be followed.
func (a *App) composeLoads(dir string, args []string) (files []string, why string) {
	todo := composeArgs(args, ".", dir)
	if len(todo) == 0 {
		for _, n := range []string{"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml",
			"compose.override.yml", "compose.override.yaml", "docker-compose.override.yml", "docker-compose.override.yaml"} {
			if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
				todo = append(todo, filepath.Join(dir, n))
			}
		}
	}
	seen := map[string]bool{}
	for len(todo) > 0 {
		p := todo[0]
		todo = todo[1:]
		if p == "-" || strings.Contains(p, "$") || strings.Contains(p, "://") || len(seen) > 30 {
			return nil, "Compose also reads " + printable(p) + ", which ocluso can't check"
		}
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			return nil, "Compose also reads " + printable(p) + ", which ocluso can't check"
		}
		d, err := a.loadConfig(p)
		if err != nil {
			return nil, err.Error()
		}
		if seen[d.path] {
			continue
		}
		seen[d.path] = true
		files = append(files, d.path)
		more := 0
		for _, v := range d.conf.Values {
			inc := strings.HasPrefix(v.Path, "include") && (v.Path == "include" || v.Path == "include[]" || strings.HasSuffix(v.Path, ".path") || strings.HasSuffix(v.Path, ".path[]"))
			ext := strings.HasSuffix(v.Path, ".extends.file")
			if !inc && !ext {
				continue
			}
			if v.Problem != "" || v.Text == "" {
				return nil, fmt.Sprintf("ocluso can't follow line %d of %s", v.Line, printable(p))
			}
			more++
			if t := v.Text; filepath.IsAbs(t) || strings.Contains(t, "://") {
				todo = append(todo, t)
			} else {
				todo = append(todo, filepath.Join(filepath.Dir(d.path), t))
			}
		}
		if more == 0 && includesRe.MatchString(d.file.Src) || d.conf.Lost() != "" {
			return nil, "ocluso can't follow what " + printable(p) + " includes; write it one per line"
		}
	}
	return files, ""
}

// composeOK says why the variables of the approved file at path must not be
// set for this command: another file that Compose reads along with it names
// one of them, and that use was not approved.
func (a *App) composeOK(tr *project.Trust, path string, fg project.FileGrant, args []string) string {
	files, why := a.composeLoads(filepath.Dir(path), args)
	if why != "" {
		return why
	}
	if !contains(files, path) {
		return "this command does not use " + printable(filepath.Base(path))
	}
	f, err := a.load()
	if err != nil {
		return err.Error()
	}
	for _, p := range files {
		if p == path {
			continue
		}
		d, err := a.loadConfig(p)
		if err != nil {
			return err.Error()
		}
		lines, _ := d.uses(fg.Env)
		if len(lines) == 0 {
			continue
		}
		g := tr.Files[(&project.ConfigFile{Path: p}).Key()]
		req, err := d.request(f, g, false)
		if err != nil || tr.FileState(req) != project.TrustOK {
			return printable(tilde(p)) + " uses it too, and you have not approved that. Look at it, then: ocluso trust " + typedPath(p)
		}
		for v, t := range fg.Env {
			if l, _ := d.uses(map[string]string{v: t}); len(l) > 0 && req.Env[v] != t {
				return printable(tilde(p)) + " uses $" + v + " too, and you have not approved that. Look at it, then: ocluso trust " + typedPath(p)
			}
		}
	}
	return ""
}

// --- output that is data --------------------------------------------------------------

// dataCommand reports a command whose output is saved or passed on as data.
// With a key replaced by [REDACTED:NAME] in it, that would do damage: a state
// file pushed back, a manifest applied.
func dataCommand(cmd string, args []string) bool {
	var words []string // the subcommands, without options before them
	flags := map[string]bool{}
	for i, w := range args {
		if w == "--" {
			break
		}
		if strings.HasPrefix(w, "-") {
			n, _, _ := strings.Cut(strings.TrimLeft(w, "-"), "=")
			flags[n] = true
			continue
		}
		if i > 0 && strings.HasPrefix(args[i-1], "-") && !strings.Contains(args[i-1], "=") && strings.Contains(valueFlags+" -n --namespace --kube-context --kubeconfig --context -H --host ", " "+args[i-1]+" ") {
			continue
		}
		words = append(words, w)
	}
	at := func(i int) string {
		if i < len(words) {
			return words[i]
		}
		return ""
	}
	if cmd == "docker" && at(0) == "compose" {
		cmd, words = "docker-compose", words[1:]
	}
	switch cmd {
	case "tofu", "terraform":
		return at(0) == "state" && (at(1) == "pull" || at(1) == "show") || at(0) == "output" && (flags["raw"] || flags["json"]) || at(0) == "show" && flags["json"]
	case "docker-compose":
		return (at(0) == "config" || at(0) == "convert") && !flags["q"] && !flags["quiet"] && !flags["services"] && !flags["images"] && !flags["volumes"] && !flags["profiles"] && !flags["hash"]
	case "helm":
		return at(0) == "template" || at(0) == "get" && at(1) != "notes" && at(1) != "metadata"
	case "kubectl":
		return (flags["dry-run"] || flags["local"] || at(0) == "kustomize") && (flags["o"] || flags["output"] || flags["ojson"] || flags["oyaml"] || at(0) == "kustomize")
	}
	return false
}

// dataGate refuses such a command when it would get a key that came from a
// file and its output is not for the screen. Agents are told to ask.
func (a *App) dataGate(argv []string, names []string) error {
	out, ok := a.Stdout.(*os.File)
	if len(names) == 0 || ok && term.IsTerminal(int(out.Fd())) || !dataCommand(filepath.Base(argv[0]), argv[1:]) {
		return nil
	}
	what := filepath.Base(argv[0])
	msg := fmt.Sprintf("not run: ocluso hides %s in the output of %s, so a file or program that gets this output would hold [REDACTED:...] instead of the real value, and could do damage with it.", displayNames(names), what)
	if a.Agent {
		return fmt.Errorf("%s Ask the user to run it", msg)
	}
	real := what
	if p, err := runner.LookPath(argv[0], config.ShimDir()); err == nil {
		real = p
	}
	return fmt.Errorf("%s\n  To save the real output, in plain text, let the command write the file itself:\n    ocluso run [--file ...] -- sh -c '%s ... > FILE'", msg, printable(real))
}

// includesRe matches a Compose file that pulls in others in a way the reader
// did not follow.
var includesRe = regexp.MustCompile(`(?m)^["']?include["']?\s*:|\bextends\b[^\n]*\bfile\b`)

// unread describes the parts of a file that could not be looked into.
func unread(c *conffile.File) string {
	switch l := c.Unread; {
	case c.Lost() != "":
		return c.Lost()
	case len(l) == 1:
		return fmt.Sprintf("the {...} or [...] on line %d", l[0])
	case len(l) > 1:
		s := fmt.Sprint(l[0])
		for i, n := range l[1:] {
			if i == 9 {
				s += ", ..."
				break
			}
			s += fmt.Sprintf(", %d", n)
		}
		return "the {...} and [...] on lines " + s
	}
	return ""
}

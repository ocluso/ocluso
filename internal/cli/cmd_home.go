package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/health"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/store"
	"golang.org/x/term"
)

// atTerminal reports a person typing in a terminal: both ends are one.
func (a *App) atTerminal() bool {
	out, ok := a.Stdout.(*os.File)
	return !a.Agent && a.stdinTTY() && ok && term.IsTerminal(int(out.Fd()))
}

// cmdHome is plain `ocluso`: the whole setup the first time, after that a
// short "what needs me?".
func (a *App) cmdHome() error {
	o, err := a.setupOptions(&args{})
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	dir, inProject := startDir()
	pdir, _ := projectDir()
	// A terminal left out on purpose is as settled as a connected one.
	if st := setup.Status(o)["shell"]; st != "set up" && st != "left out" || len(f.Tokens) == 0 && !(inProject && a.repoNeeds(pdir)) {
		a.offers = inProject && a.atTerminal() && a.canOffer(f, pdir)
		a.more = a.offers || inProject && a.atTerminal() && a.repoNeeds(pdir)
		defer func() {
			if a.end != "" && !a.ready {
				a.printf("\n%s", a.end)
			}
		}()
		if err := a.cmdStart(nil); err != nil || !inProject {
			if err == nil {
				a.offerDecoys(f)
			}
			return err
		}
		if !a.repoNeeds(pdir) {
			if a.offers {
				return a.offerProject(pdir)
			}
			return nil
		}
		a.printf("\n")
	}
	// A repository a teammate set up: its keys come before anything else.
	if inProject && a.repoNeeds(pdir) {
		only := a.onlyPasteLeft(pdir)
		_, err := a.joinRepo(pdir)
		f2, lerr := a.load()
		if err != nil || lerr != nil || !only {
			if err == nil && lerr == nil {
				a.printMissing(f2, pdir)
			}
			return err
		}
		f = f2 // it was approved before, so the rest is as always
		a.printf("\n")
	}
	a.printNeeds(a.views(f))
	if n := openAlerts(); n > 0 {
		a.printf("%s used a key for the first time. Was that you? ocluso alerts\n", plural(n, "program"))
	}
	offer := false
	if inProject {
		a.relink(pdir)
		offer = a.canOffer(f, pdir)
		pl, err := a.planConvert(convertOptions{dir: dir, careful: true})
		if err == nil {
			ready, add := pl.todo()
			switch {
			case ready > 0:
				a.printf("\nThis folder: %s in plain text in its .env. Move: ocluso convert\n", plural(ready, "key"))
			case add > 0:
				a.printf("\nThis folder: its .env has no value yet for %s. Add: ocluso convert\n", plural(add, "key"))
			default:
				a.printStart(pl)
			}
		}
		for _, line := range a.configKeys(f, dir) {
			a.printf("\nThis folder: %s\n", line)
		}
		if offer && a.atTerminal() && !declinedProject(pdir) {
			return a.offerProject(pdir)
		}
		a.printMissing(f, pdir)
		if offer {
			a.printf("\nThis project isn't set up yet. Set it up for you and your team: ocluso project init\n")
		}
	}
	a.offerDecoys(f)
	a.printf("\nAll keys: ocluso list   Add one: ocluso add NAME   Something not working: ocluso doctor   Everything else: ocluso help\n")
	return nil
}

// printNeeds says which keys need the user, and what to type.
func (a *App) printNeeds(views []tokenView) {
	n, unchecked := 0, 0
	for _, v := range views {
		if v.Health.Status == "unchecked" {
			unchecked++
		}
		if v.Health.Level == health.OK || v.Health.Status == "unchecked" {
			continue
		}
		if n++; n == 1 {
			a.printf("Needs you:\n")
		}
		fix := fixFor(v)
		a.printf("  %-24s %s\n  %-24s %s\n", v.Name, strings.Join(v.Health.Reasons, "; "), "", fix)
	}
	if ok := len(views) - n - unchecked; n > 0 && ok > 0 {
		a.printf("No problem known with the other %d.\n", ok)
	} else if n == 0 && ok > 0 {
		a.printf("%s, no problem known.\n", plural(ok, "key"))
	}
	if unchecked > 0 {
		a.printf("%s never checked. Ask the providers whether they work: ocluso check\n", plural(unchecked, "key"))
	}
}

// configFilesAt lists the config files in dir of the kinds whose program needs
// no other command after `ocluso convert`.
func configFilesAt(dir string) (out []string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if linkCommands[configKind(e.Name(), &dotenv.File{})] != nil && e.Type().IsRegular() {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

// configKeys mentions config files here, and in the repository's folders below,
// that hold keys `ocluso convert` can move for sure.
func (a *App) configKeys(f *store.File, dir string) (out []string) {
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return nil
	}
	var st *convertStore
	for _, path := range append(configFilesAt(dir), below(dir, configFilesAt)...) {
		d, err := a.loadConfig(path)
		if err != nil {
			continue
		}
		name, _ := filepath.Rel(dir, path)
		if st == nil {
			if st, err = a.newConvertStore(f, false); err != nil {
				return nil
			}
		}
		if cc := a.planConfig(f, tr, st, d, nil, map[string]bool{}); cc.Error == "" && cc.todo() > 0 {
			out = append(out, fmt.Sprintf("%s in plain text in %s. Move: ocluso convert %s", plural(cc.todo(), "key"), printable(name), typedPath(name)))
		}
	}
	return out
}

// startDir is the folder whose .env files belong to the setup: the one the
// user is in, unless that is no project at all.
func startDir() (string, bool) {
	wd, err := os.Getwd()
	if err != nil {
		return "", false
	}
	dir := envDir(wd)
	return dir, physical(dir) != physical(config.Home()) && filepath.Dir(dir) != dir
}

// projectDir is the project the user is in: the nearest folder, up to the top
// of the working tree, that has a .ocluso.toml, a .env or a file that makes it
// a project. If none has, it is the current folder: a repository often holds
// many projects that don't share keys.
func projectDir() (string, bool) {
	_, ok := startDir()
	wd, err := os.Getwd()
	if err != nil {
		return "", false
	}
	wd = physical(wd)
	for d, root := wd, envRoot(wd); ; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, project.FileName)); err == nil || len(envFilesAt(d)) > 0 || hasProjectFile(d) {
			return d, ok
		}
		if d == root || d == filepath.Dir(d) {
			return wd, ok
		}
	}
}

// planStartEnv is `convert` for the current folder. `start` shows one line
// per key, so it never hands a stored key to a folder that did not hold it.
func (a *App) planStartEnv(skip []string) (pl *convertPlan, left []string) {
	dir, ok := startDir()
	if !ok {
		return nil, nil
	}
	pl, err := a.planConvert(convertOptions{dir: dir, careful: true})
	if err != nil {
		return nil, []string{".env: " + err.Error()}
	}
	var files []*convertFile
	for _, cf := range pl.Files {
		if cf.Error != "" {
			left = append(left, cf.Error)
			continue
		}
		if len(cf.Hazards) > 0 {
			left = append(left, fmt.Sprintf("%s holds keys, but %s. Look at it with: ocluso convert", shown(cf.File), cf.Hazards[0]))
			continue
		}
		if n, _ := (&convertPlan{Files: []*convertFile{cf}}).todo(); n == 0 {
			continue
		}
		why := ""
		if cf.InGit {
			why = "git tracks it, so it may be somebody else's"
		}
		for _, p := range rcscan.Files(config.Home()) {
			if physical(p) == physical(cf.File) {
				why = "your shell reads it at startup"
			}
		}
		if why != "" {
			left = append(left, fmt.Sprintf("%s holds keys, but %s. Look at it with: ocluso convert", shown(cf.File), why))
			continue
		}
		n := 0
		for _, c := range cf.Changes {
			if contains(skip, c.Var) && (c.Action == "store" || c.Action == "reuse") {
				c.Action, c.Reason = "keep", "you chose to leave it"
				continue
			}
			if c.Grant {
				c.Action, c.Reason = "keep", "needs a key this folder doesn't have yet; see: ocluso convert"
				left = append(left, fmt.Sprintf("%s in %s: look at it with `ocluso convert`", c.Var, shown(cf.File)))
			}
			if c.Action == "store" || c.Action == "reuse" {
				n++
			}
		}
		if n > 0 {
			files = append(files, cf)
		}
	}
	pl.Files = files
	if len(files) == 0 {
		return nil, left
	}
	return pl, left
}

// startMCP is a server `start` offers to move.
type startMCP struct {
	file string
	srv  setup.MCPServer
}

// planStartMCP finds the keys in the user's own MCP settings that can be moved.
func (a *App) planStartMCP(f *store.File, skip []string) (move []startMCP, left []string) {
	st := (*mcpStore)(nil)
	for _, file := range setup.MCPFiles(config.Home()) {
		servers, err := setup.ScanMCP(file)
		if err != nil {
			left = append(left, "MCP settings: "+printable(err.Error()))
			continue
		}
		git := len(servers) > 0 && rcscan.InGitRepo(file)
		for _, s := range servers {
			if st == nil {
				if st, err = a.newMCPStore(); err != nil {
					return nil, append(left, "MCP settings: "+err.Error())
				}
			}
			if slices.ContainsFunc(s.Keys, func(k setup.MCPKey) bool { return contains(skip, k.Name) }) {
				continue // the user's choice
			}
			why := s.Reason
			if why == "" {
				why = st.refuse(f, s)
			}
			if git && why == "" {
				why = "the file is in a git repository, and others may use it"
			}
			if why != "" {
				left = append(left, fmt.Sprintf("MCP server %s in %s: %s", printable(s.Name), printable(tilde(file)), why))
				continue
			}
			move = append(move, startMCP{file, s})
		}
	}
	return move, left
}

// moveStartMCP moves them. Setup has changed some of these files since the
// plan, so each is read again; only the very servers the user was shown are
// touched, and only if they still hold the same keys.
func (a *App) moveStartMCP(move []startMCP) (n int, err error) {
	bin, err := selfPath()
	if err != nil {
		return 0, err
	}
	st, err := a.newMCPStore()
	if err != nil {
		return 0, err
	}
	var errs []error
	for _, file := range setup.MCPFiles(config.Home()) {
		planned := map[string]string{}
		for _, m := range move {
			if m.file == file {
				planned[m.srv.ID()] = fmt.Sprint(m.srv.Keys)
			}
		}
		if len(planned) == 0 {
			continue
		}
		all, err := setup.ScanMCP(file)
		var servers []setup.MCPServer
		for _, s := range all {
			if s.Reason == "" && planned[s.ID()] == fmt.Sprint(s.Keys) {
				servers = append(servers, s)
			}
		}
		if err == nil && len(servers) == 0 {
			continue
		}
		used := map[string]string{}
		if err == nil {
			used, _, err = a.moveMCPFile(file, bin, servers, st)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s was not changed: %w", tilde(file), err))
			continue
		}
		errs = append(errs, rcscan.DropBackups(config.BackupDir(), config.Home(), file)) // setup's copies hold the keys
		for _, s := range servers {
			var toks []string
			for _, k := range s.Keys {
				toks = append(toks, used[k.Value])
			}
			a.audit(audit.Entry{Event: "edit", Via: "start", Tokens: toks, Result: "moved keys of MCP server " + s.Name + " out of " + file})
			n++
		}
	}
	return n, errors.Join(errs...)
}

// planStartSetup plans the tools one by one: a settings file ocluso can't
// edit safely must not keep a new user from everything else.
func (a *App) planStartSetup(o *setup.Options) (changes []setup.Change, left []string, err error) {
	if changes, err = setup.PlanSetup(*o); err == nil {
		return changes, nil, nil
	}
	found := setup.Wanted(*o)
	var good []string
	for _, c := range setup.Components {
		one := *o
		one.Only = []string{c}
		if !found[c] {
			continue
		}
		if _, err := setup.PlanSetup(one); err != nil {
			if c == "shell" {
				return nil, nil, err
			}
			why, _, _ := strings.Cut(err.Error(), "\n")
			left = append(left, fmt.Sprintf("%s was not connected: %s. Then: ocluso setup", setup.ToolNames[c], strings.TrimRight(why, ".")))
			continue
		}
		good = append(good, c)
	}
	o.Only = good
	changes, err = setup.PlanSetup(*o)
	return changes, left, err
}

// neededBy names a settings file that takes the variable from the
// environment, so that taking its export away would break that program. For
// npm's own file it returns the commands to link instead.
func neededBy(name string) (file string, link []string) {
	q := regexp.QuoteMeta(name)
	uses := regexp.MustCompile(`\$\{?(?:env:)?` + q + `\b|env_(?:var|vars|http_headers)\w*"?\s*[=:][^\n]*["']` + q + `["']`)
	home := config.Home()
	has := func(p string) bool {
		b, ok := readSmall(p)
		return ok && uses.Match(b)
	}
	for _, p := range []string{".npmrc", ".yarnrc.yml", ".yarnrc"} {
		if has(filepath.Join(home, p)) {
			for _, c := range []string{"npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx"} {
				if _, err := exec.LookPath(c); err == nil {
					link = append(link, c)
				}
			}
			break
		}
	}
	files := append(setup.MCPFiles(home), filepath.Join(home, ".codex", "config.toml"), filepath.Join(home, ".m2", "settings.xml"),
		filepath.Join(home, ".config", "pip", "pip.conf"), filepath.Join(home, ".cargo", "config.toml"), filepath.Join(home, ".docker", "config.json"))
	for _, p := range files {
		if has(p) {
			return p, link
		}
	}
	return "", link
}

// refreshLine makes the terminal `start` ran in behave like a new one. Its
// old exported copies would otherwise stay until it is closed.
func refreshLine(moved []string) string {
	switch filepath.Base(os.Getenv("SHELL")) {
	case "zsh", "bash":
	default:
		return ""
	}
	line := ". " + sourcePath(config.ShellInit())
	var held []string
	for _, n := range moved {
		if os.Getenv(n) != "" && !contains(held, n) {
			held = append(held, n)
		}
	}
	if len(held) > 0 {
		line = "unset " + strings.Join(held, " ") + "; " + line
	}
	return line
}

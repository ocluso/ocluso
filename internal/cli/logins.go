package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ocluso/ocluso/internal/agent"
	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/awsprofile"
	"github.com/ocluso/ocluso/internal/checks"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/store"
)

// Other programs keep a sign-in of their own: gh in the keychain or
// hosts.yml, npm in ~/.npmrc, aws in ~/.aws/credentials. The npm worms of
// 2025 and 2026 took it by reading those files, with `gh auth token`, or with
// `git credential fill`. `ocluso logins move` takes it over:
//
//	gh    gets $GH_TOKEN from its shim, so `gh auth token` prints [REDACTED].
//	      git asks git-login (below) instead of gh.
//	npm   gets the token for registry commands such as publish, never for an
//	      install, whose scripts would see it.
//	aws   and every AWS library ask aws-login, which only hands out temporary
//	      keys.
//	docker and terraform ask docker-login and terraform-login, as their
//	      credential helper.
//
// A program running as the user can still use gh, git and aws, and one that
// knows ocluso can ask the keychain. See THREAT_MODEL.md.

const (
	loginGH, loginNPM, loginAWS = "gh", "npm", "aws"
	loginDocker, loginTerraform = "docker", "terraform" // logins_docker.go, logins_terraform.go
	npmRegistry                 = "registry.npmjs.org"
	npmAuthVar                  = "npm_config_//" + npmRegistry + "/:_authToken"
	npmMoved                    = "; npm's token for " + npmRegistry + " is kept by ocluso. To put it back: ocluso logins restore npm"
)

// Those after terraform are only shown; see logins_left.go, logins_azure.go and logins_ai.go.
var loginTools = []string{loginGH, loginNPM, loginAWS, loginDocker, loginTerraform, "hf", "pypi", "vercel", "wrangler", "gcloud", loginAzure, loginClaude, loginCodex, loginGemini, loginOpencode, loginOpenClaw, loginHermes}

var loginMoves, leftTools = loginTools[:5], loginTools[5:]

// loginMany are the tools that can have several logins, each with a name.
var loginMany = []string{loginAWS, loginDocker, loginTerraform}

// login is one sign-in found on this machine.
type login struct {
	Tool  string `json:"tool"`
	What  string `json:"what"`            // the account, registry or profile
	State string `json:"state"`           // open | moved | left
	Why   string `json:"why,omitempty"`   // why it is left alone
	Token string `json:"token,omitempty"` // its name in ocluso

	value, id string // id: AWS access key ID
	unread    bool   // gh did not give it
	profile   string // or the host
	safe      bool   // no key that lasts is in plain text
}

// one names a single login of a tool that can have several.
func (l *login) one() string {
	if contains(loginMany, l.Tool) {
		return l.Tool + ":" + l.profile
	}
	return l.Tool
}

// toolsOf returns the tools that names such as aws:dev and docker are about,
// each once.
func toolsOf(names []string) (out []string) {
	for _, n := range names {
		if t, _, _ := strings.Cut(n, ":"); !contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

func (a *App) cmdLogins(in []string) error {
	if err := a.refuseAgent("other programs' logins"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}, {"delete", "", kBool}}, false)
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	verb, tools := "", []string(nil)
	if len(p.pos) > 0 {
		verb, tools = p.pos[0], p.pos[1:]
	}
	for _, t := range tools {
		if tool, profile, ok := strings.Cut(t, ":"); ok && contains(loginMany, tool) && profile != "" && verb != "" {
			continue // one profile or host
		}
		if !contains(loginTools, t) {
			return usagef("ocluso knows the logins of %s, not%s", strings.Join(loginTools, ", "), typed(t))
		}
	}
	switch verb {
	case "":
		all := a.findLogins(f, loginTools, false)
		if p.has("json") {
			if all == nil {
				all = []*login{}
			}
			return json.NewEncoder(a.Stdout).Encode(map[string]any{"logins": all})
		}
		a.printLogins(all)
		return nil
	case "move":
		if len(tools) == 0 {
			tools = loginTools
		}
		return a.moveLogins(f, tools, p)
	case "check":
		return a.cmdLoginsCheck(tools, p)
	case "restore", "drop":
		if len(tools) == 0 {
			return usagef("say which: ocluso logins %s %s", verb, strings.Join(loginMoves, "|"))
		}
		return a.returnLogins(f, tools, verb == "drop", p)
	}
	return usagef("usage: ocluso logins [move | restore | drop] [%s], or: ocluso logins check aws", strings.Join(loginMoves, "|"))
}

func (a *App) printLogins(all []*login) {
	if len(all) == 0 {
		a.printf("No login of %s on this machine.\n", strings.Join(loginTools, ", "))
		return
	}
	open, aws := false, false
	for _, l := range all {
		aws = aws || l.Tool == loginAWS && l.State != "moved"
		what := "any program can take it"
		switch l.State {
		case "moved":
			what = "kept by ocluso as " + l.Token
		case "left":
			what = "left alone: " + l.Why
		default:
			open = true
		}
		a.printf("  %-9s %-28s %s\n", l.Tool, printable(l.What), what)
	}
	if open {
		a.printf("Take them over (it shows what changes, then asks): ocluso logins move\n")
	}
	if aws {
		a.printf("Which AWS keys still work (it asks AWS): ocluso logins check aws\n")
	}
}

// findLogins lists the logins of tools. Only with read is gh asked for its
// token; the files of npm and aws are read either way.
func (a *App) findLogins(f *store.File, tools []string, read bool) (out []*login) {
	for _, t := range f.Tokens {
		tool, profile, _ := strings.Cut(t.Login, ":")
		if strings.HasPrefix(t.Name, "AWS_ACCESS_KEY_ID") && f.Get(awsName("AWS_SECRET_ACCESS_KEY", profile)) != nil {
			continue // listed by its other half, unless a move was cut short before that was stored
		}
		if t.Login != "" && contains(tools, tool) {
			what := map[string]string{loginGH: "github.com", loginNPM: npmRegistry, loginAWS: "profile " + profile, loginDocker: profile, loginTerraform: profile}[tool]
			out = append(out, &login{Tool: tool, What: what, State: "moved", Token: t.Name, profile: profile})
		}
	}
	for _, tool := range tools {
		switch tool {
		case loginGH:
			out = append(out, a.ghLogins(f, read)...)
		case loginNPM:
			out = append(out, a.npmLogins(f)...)
		case loginAWS:
			out = append(out, a.awsLogins(f)...)
		case loginDocker:
			out = append(out, a.dockerLogins(f)...)
		case loginTerraform:
			out = append(out, a.terraformLogins(f)...)
		case loginClaude, loginCodex, loginGemini, loginOpencode, loginOpenClaw, loginHermes:
			out = append(out, leftAILogins(tool)...)
		default:
			out = append(out, leftLogins(tool)...)
		}
	}
	return out
}

// shimsWork reports whether a shim stands before the program itself on PATH.
// The desktop app has no terminal around it (every shell sets SHLVL), so there
// it counts that new terminals will have them.
func (a *App) shimsWork(program string) bool {
	path := os.Getenv("PATH")
	if os.Getenv("SHLVL") == "" && !a.Agent && !strings.Contains(path, config.ShimDir()) {
		path = terminalPath()
	}
	for _, d := range filepath.SplitList(path) {
		if sameDir(d, config.ShimDir()) {
			return true
		}
		if isProgram(filepath.Join(d, program)) { // nvm, mise and others put their folder first
			return false
		}
	}
	return false
}

// terminalPath asks the login shell for the PATH of a new terminal.
var terminalPath = sync.OnceValue(func() string {
	shell := os.Getenv("SHELL")
	if !contains([]string{"zsh", "bash", "fish"}, filepath.Base(shell)) || !filepath.IsAbs(shell) {
		return ""
	}
	const mark = "OCLUSO-PATH"
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	path := `"$PATH"`
	if filepath.Base(shell) == "fish" {
		path = "(string join : $PATH)"
	}
	how := []string{"-i"}
	if runtime.GOOS == "darwin" { // a terminal there opens a login shell, elsewhere it doesn't
		how = append(how, "-l")
	}
	cmd := exec.CommandContext(ctx, shell, append(how, "-c", "printf '%s%s%s' "+mark+" "+path+" "+mark)...)
	cmd.Dir, cmd.WaitDelay = config.Home(), time.Second
	out, _ := cmd.Output()
	if p := strings.Split(string(out), mark); len(p) == 3 {
		return p[1]
	}
	return ""
})

const noShims = "ocluso's shims are not on PATH here, or come after the program itself, so it would be signed out. First: ocluso setup, then open a new terminal. With nvm, mise or the like, ocluso's line must come after theirs in your shell file"

func (a *App) moveLogins(f *store.File, tools []string, p *args) error {
	var todo []*login
	failed := 0
	found := a.findLogins(f, toolsOf(tools), true)
	for _, t := range tools {
		if strings.Contains(t, ":") && !slices.ContainsFunc(found, func(l *login) bool { return l.one() == t }) {
			return fmt.Errorf("there is no login called %s here. To see them all: ocluso logins", printable(t))
		}
	}
	for _, l := range found {
		if !contains(tools, l.Tool) && !contains(tools, l.one()) {
			continue
		}
		if l.State == "moved" && contains(tools, l.one()) && contains(loginMany, l.Tool) {
			a.printf("  %-9s %-28s kept by ocluso already, as %s\n", l.Tool, printable(l.What), l.Token)
		} else if l.State == "open" {
			todo = append(todo, l)
		} else if l.unread { // it looked as if it could be moved
			failed++
			a.eprintf("ocluso: %s, %s: %s. Sign in there again: gh auth login\n", l.Tool, printable(l.What), l.Why)
		} else if l.State == "left" {
			a.printf("  %-9s %-28s left alone: %s\n", l.Tool, printable(l.What), l.Why)
		}
	}
	if len(todo) == 0 {
		a.printf("Nothing to move.\n")
		if failed > 0 {
			return exitError{exitErr, ""}
		}
		return nil
	}
	said := map[string]bool{}
	for _, l := range todo {
		a.printf("  %-9s %-28s moves to ocluso\n", l.Tool, printable(l.What))
	}
	for _, l := range todo {
		if said[l.Tool] {
			continue
		}
		said[l.Tool] = true
		switch l.Tool {
		case loginGH:
			a.printf("gh:  works as before from a terminal, and so do git push and pull. `gh auth token` shows [REDACTED].\n" +
				"     A program that starts gh by its full path, or asks `git credential fill`, is signed out.\n" +
				"     To sign in again or get more rights: gh auth login, then: " + ghAgain + "\n")
		case loginNPM:
			a.printf("%s", npmMoveNote("NPM_LOGIN"))
		case loginAWS:
			a.printf("%s", awsMoveNote(l.profile))
		case loginDocker:
			a.printf("docker: pull, push and build work as before from a terminal; docker, podman, skopeo and the like ask ocluso. Programs in Python, Node or\n" +
				"     Java that read docker's file themselves, and apps that don't know your PATH, are signed out of these registries.\n" +
				"     docker logout doesn't delete them any more: ocluso logins drop docker:REGISTRY\n")
		case loginTerraform:
			a.printf("terraform: terraform and tofu ask ocluso, and `terraform login` stores new logins there. The tfe provider doesn't ask:\n"+
				"     ocluso run -e TFE_TOKEN=%s -- terraform apply\n", hostKey(loginTerraform, l.profile))
		}
	}
	undo := map[string]bool{}
	for _, l := range todo {
		if contains(tools, l.Tool) {
			undo[l.Tool] = true
		} else {
			undo[shellQuoteIf(l.one())] = true
		}
	}
	a.printf("Undo: ocluso logins restore %s\n", strings.Join(keys(undo), " "))
	if p.has("dry-run") {
		if said[loginAWS] { // a dry run sends nothing anywhere
			a.printf("A key AWS refuses stays where it is. To ask AWS about each one now: ocluso logins check aws\n")
		}
		return nil
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("nothing changed: look at it with --dry-run, then run it again with --yes")
		}
		if !a.confirm("Move " + plural(len(todo), "login") + "?") {
			return errors.New("nothing changed")
		}
	}
	moved := 0
	for _, l := range todo {
		var err error
		switch l.Tool {
		case loginGH:
			err = a.moveGH(f, l)
		case loginNPM:
			err = a.moveNPM(f, l)
		case loginAWS:
			err = a.moveAWS(f, l)
		case loginDocker:
			err = a.moveDocker(l)
		case loginTerraform:
			err = a.moveTerraform(l)
		}
		if err != nil {
			failed++
			a.eprintf("ocluso: %s, %s: %v\n", l.Tool, printable(l.What), err)
			continue
		}
		a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{l.Token}, Result: "took over the login of " + l.Tool})
		moved++
		a.printf("Moved the login of %s to %s.\n", l.Tool, l.Token)
		if l.Tool == loginGH {
			a.protectLogin(l.Token, l.value)
		}
	}
	if moved > 0 {
		a.printf("They could be read until now. To be sure, replace them once: ocluso replace NAME\n")
	}
	if !p.has("json") {
		a.hintShort()
	}
	if failed > 0 {
		return exitError{exitErr, ""}
	}
	return nil
}

// keepLogin stores a login and reads it back. The original is deleted only
// after that.
func (a *App) keepLogin(t *store.Token, value string) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	if f.Get(t.Name) != nil {
		return fmt.Errorf("ocluso already has a key called %s", t.Name)
	}
	if f.Locked(value) != nil {
		return fmt.Errorf("ocluso has the same key behind Touch ID as %s, and a second copy would get round that", f.Locked(value).Name)
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	// Always this machine's keychain. In a 1Password vault that another computer
	// uses too, the two would overwrite each other's login.
	here := keyring.PlatformDefault()
	kr.Assign(t.Name, here)
	if orphan(kr, t.Name, value) {
		return fmt.Errorf("the keychain already has another value called %s", t.Name)
	}
	t.CreatedAt = a.Now().UTC()
	if _, _, err := a.storeNewToken(t, value, here, false, "logins"); err != nil {
		_ = a.forgetLogin(t.Name) // nothing had that name before
		return err
	}
	a.kr = nil
	if kr, err = a.keyring(); err != nil {
		return err
	}
	if v, err := kr.Fetch(t.Name); err != nil || v != value {
		_ = a.forgetLogin(t.Name)
		return errors.New("the stored copy could not be read back, so nothing was changed")
	}
	return nil
}

// forgetLogin deletes logins from ocluso. It stops at the first that stays in
// the keychain, and keeps its record, so that it can be found and tried again.
func (a *App) forgetLogin(names ...string) error {
	defer func() { a.kr = nil }()
	f, err := a.load()
	if err != nil {
		return err
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	for _, n := range names {
		if f.Get(n) == nil {
			kr.Assign(n, keyring.PlatformDefault())
		}
		if err := kr.Delete(n); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return fmt.Errorf("%s is still in the keychain: %w", n, err)
		}
		if err := a.update(func(f *store.File) error { f.Remove(n); a.syncShims(f); return nil }); err != nil {
			return err
		}
	}
	return nil
}

// forgetReturned is forgetLogin after restore or drop changed the files.
func (a *App) forgetReturned(tool string, names ...string) error {
	if err := a.forgetLogin(names...); err != nil {
		return fmt.Errorf("ocluso's own copy could not be deleted. Try again: ocluso logins drop %s (%w)", tool, err)
	}
	return nil
}

func (a *App) returnLogins(f *store.File, tools []string, drop bool, p *args) error {
	var todo []*login
	for _, l := range a.findLogins(f, toolsOf(tools), false) {
		if l.State == "moved" && (contains(tools, l.Tool) || contains(tools, l.one())) {
			todo = append(todo, l)
		}
	}
	if len(todo) == 0 {
		a.printf("Ocluso doesn't keep a login of %s.\n", strings.Join(tools, " or "))
		return nil
	}
	q := "Put the login of %s back where any program can read it?"
	if drop {
		q = "Delete the login of %s from ocluso? You will have to sign in there again. The key itself still works until you cancel it."
	}
	if p.has("dry-run") {
		for _, l := range todo {
			a.printf("  %-9s %-28s %s\n", l.Tool, printable(l.What), l.Token)
		}
		return nil
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("nothing changed: run it again with --yes")
		}
		if !a.confirm(fmt.Sprintf(q, strings.Join(tools, " and "))) {
			return errors.New("nothing changed")
		}
	}
	var errs []error // one that fails doesn't hold up the others
	for len(todo) > 0 {
		next := 0
		if now, err := a.load(); err == nil { // of several from one file, the last one out goes back first
			for i := len(todo) - 1; i >= 0; i-- {
				if untouched(now, todo[i]) {
					next = i
				}
			}
		}
		l := todo[next]
		todo = append(todo[:next:next], todo[next+1:]...)
		var err error
		switch l.Tool {
		case loginGH:
			err = a.returnGH(l, drop)
		case loginNPM:
			err = a.returnNPM(l, drop)
		case loginAWS:
			err = a.returnAWS(l, drop)
		case loginDocker:
			err = a.returnDocker(l, drop)
		case loginTerraform:
			err = a.returnTerraform(l, drop)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", l.Tool, err))
			continue
		}
		a.audit(audit.Entry{Event: "remove", Via: "cli", Tokens: []string{l.Token}, Result: map[bool]string{true: "login deleted", false: "login put back"}[drop]})
		a.printf("%s %s.\n", l.Token, map[bool]string{true: "is deleted", false: "is back where " + l.Tool + " keeps it"}[drop])
	}
	return errors.Join(errs...)
}

func (a *App) loginValue(name string) (string, error) {
	kr, err := a.keyring()
	if err != nil {
		return "", err
	}
	v, err := kr.Fetch(name)
	if err != nil {
		return "", firstErr(approvalErr(err), fmt.Errorf("cannot read %s: %w", name, err))
	}
	return v, nil
}

// removeLogin stops `ocluso rm` from leaving a program with a dead login.
func removeLogin(t *store.Token) error {
	if t.Login == "" {
		return nil
	}
	tool, _, _ := strings.Cut(t.Login, ":")
	return fmt.Errorf("%s is the login of %s. Put it back with `ocluso logins restore %s`, or delete it with `ocluso logins drop %s`", t.Name, tool, t.Login, t.Login)
}

// noteLogins is for teardown.
func (a *App) noteLogins() {
	f, err := a.load()
	if err != nil {
		return
	}
	tools := map[string]bool{}
	for _, t := range f.Tokens {
		if tool, _, _ := strings.Cut(t.Login, ":"); tool != "" {
			tools[tool] = true
		}
	}
	if len(tools) > 0 {
		a.printf("These programs sign in through ocluso. Before you remove it: ocluso logins restore %s\n", strings.Join(keys(tools), " "))
	}
}

// --- gh ------------------------------------------------------------------------

// tool runs a program without ocluso's shims and without keys that would
// stand in for its own login.
func tool(stdin string, name string, args ...string) (string, error) {
	bin, err := runner.LookPath(name, config.ShimDir())
	if err != nil {
		return "", fmt.Errorf("%s is not installed", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = config.Home() // not a repository that could have settings of its own
	for _, kv := range os.Environ() {
		switch k, _, _ := strings.Cut(kv, "="); k {
		case "GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_HOST", "GH_DEBUG", "DEBUG", "GIT_DIR", "GIT_TRACE":
		default:
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, awsprofile.NoInjectEnv+"=1", "GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1", "NO_COLOR=1")
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s failed: %s", name, args[0], shortenText(printable(strings.Join(strings.Fields(errb.String()), " ")), 200))
	}
	return strings.TrimSpace(out.String()), nil
}

// ghAccounts reads the names signed in to github.com from gh's own file. It
// has them even when the tokens are in the keychain.
func ghHostsFile() string {
	dir := os.Getenv("GH_CONFIG_DIR")
	if dir == "" {
		base := os.Getenv("XDG_CONFIG_HOME")
		if base == "" {
			base = filepath.Join(config.Home(), ".config")
		}
		dir = filepath.Join(base, "gh")
	}
	return filepath.Join(dir, "hosts.yml")
}

func ghAccounts() (names []string) {
	depth := func(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }
	host, users, at := false, -1, -1
	one := ""
	for _, l := range strings.Split(string(readPlain(ghHostsFile(), 1<<20)), "\n") {
		k := strings.TrimSpace(l)
		switch d := depth(l); {
		case k == "" || strings.HasPrefix(k, "#"):
		case d == 0:
			host, users, at = k == "github.com:", -1, -1
		case !host:
		case users >= 0 && d > users:
			if at < 0 {
				at = d
			}
			if d == at {
				names = append(names, strings.TrimSuffix(strings.SplitN(k, ":", 2)[0], ":"))
			}
		case k == "users:":
			users = d
		default:
			users = -1
			if v, ok := strings.CutPrefix(k, "user:"); ok {
				one = strings.TrimSpace(v)
			}
		}
	}
	if len(names) == 0 && one != "" { // a gh from before it knew several accounts
		names = []string{one}
	}
	return names
}

// ghCloud names a *.ghe.com host gh is signed in to. gh takes $GH_TOKEN for those too.
func ghCloud() string {
	for _, l := range strings.Split(string(readPlain(ghHostsFile(), 1<<20)), "\n") {
		if h := strings.TrimSuffix(strings.TrimSpace(l), ":"); strings.HasSuffix(h, ".ghe.com") && !strings.HasPrefix(l, " ") {
			return h
		}
	}
	return ""
}

// ghHasOther reports whether gh would use another login than the one ocluso
// took over, had that stayed where it was: one in the environment, one of the
// project, or one for another host.
func ghHasOther(f *store.File, names []string, aliases map[string]string) bool {
	if os.Getenv("GH_TOKEN") != "" || os.Getenv("GITHUB_TOKEN") != "" || os.Getenv("GH_HOST") != "" && os.Getenv("GH_HOST") != "github.com" {
		return true
	}
	if aliases["GH_TOKEN"] != "" || aliases["GITHUB_TOKEN"] != "" {
		return true
	}
	for _, n := range names {
		if t := f.Get(n); t != nil && t.Login != loginGH && (contains(t.EnvFor("gh"), "GH_TOKEN") || contains(t.EnvFor("gh"), "GITHUB_TOKEN")) {
			return true
		}
	}
	return false
}

var ghHelperRe = regexp.MustCompile(`^!.*\bgh(?:["'])? auth git-credential$`)

// ghHosts are the addresses `gh auth setup-git` writes for github.com.
var ghHosts = []string{"https://github.com", "https://gist.github.com"}

func gitHelpers(scope, host string) (out []string) {
	args := []string{"config", "--get-all", "credential." + host + ".helper"}
	if scope != "" {
		args = []string{"config", scope, "--get-all", "credential." + host + ".helper"}
	}
	s, _ := tool("", "git", args...)
	for _, l := range strings.Split(s, "\n") {
		if ghHelperRe.MatchString(l) {
			out = append(out, l)
		}
	}
	return out
}

// ghAgain keeps a login that came after the one ocluso has.
const ghAgain = "ocluso logins drop gh, then ocluso logins move gh"

// ghSignsIn reports whether a gh command changes gh's own login. gh refuses
// those while $GH_TOKEN is set.
func ghSignsIn(args []string) bool { return ghAuth(args, "login", "refresh", "logout", "switch") }

// ghAuth reports whether args are one of these `gh auth` commands.
func ghAuth(args []string, subs ...string) bool {
	var words []string
	for _, w := range args {
		if !strings.HasPrefix(w, "-") {
			words = append(words, w)
		}
	}
	return len(words) > 1 && words[0] == "auth" && contains(subs, words[1])
}

// ghOwnLogin leaves out the GitHub keys linked to gh where a `gh auth` command
// is about the login gh keeps itself. gh refuses to sign in while it is given a
// key, and programs that ask it for its login (the Claude app does, each minute)
// would get the key's masked value and take themselves for signed out.
//
// `gh auth token` still gets the key, so prints it masked, for an AI agent, for
// a login that moved into ocluso, where the folder has a key of its own, and
// when gh has no login. The Claude app's own question is no agent's: it marks
// that gh as its program's, not as a command its model runs (agent.harness).
func (a *App) ghOwnLogin(f *store.File, cmd string, args []string, sel selection) selection {
	if filepath.Base(cmd) != "gh" {
		return sel
	}
	moved := func(n string) bool { t := f.Get(n); return t != nil && t.Login == loginGH }
	signsIn := ghSignsIn(args)
	if !signsIn && (!ghAuth(args, "token", "git-credential") || a.Agent || len(sel.must) > 0 || slices.ContainsFunc(sel.names, moved) ||
		os.Getenv("GH_TOKEN") != "" || os.Getenv("GITHUB_TOKEN") != "" || len(ghAccounts()) == 0) {
		return sel
	}
	out := selection{aliases: map[string]string{}, clear: sel.clear}
	aliased := map[string]bool{}
	for k, v := range sel.aliases {
		if k == "GH_TOKEN" || k == "GITHUB_TOKEN" {
			aliased[v] = true
			continue
		}
		out.aliases[k] = v
	}
	var left, cmds []string
	for _, n := range sel.names {
		t := findToken(f, n)
		if aliased[n] || t != nil && (contains(t.EnvFor("gh"), "GH_TOKEN") || contains(t.EnvFor("gh"), "GITHUB_TOKEN")) {
			if t != nil && !contains(left, t.Name) {
				left = append(left, t.Name)
				for _, c := range t.Commands {
					if !contains(cmds, c) {
						cmds = append(cmds, c)
					}
				}
			}
			continue
		}
		out.names = append(out.names, n)
	}
	if signsIn && len(left) > 0 && !ghAuth(args, "logout") {
		a.eprintf("ocluso: this is gh's own login. Other gh commands keep using %s, which is linked to gh.\n", strings.Join(left, ", "))
	}
	// A person who asks gh for its login gets it as it is: ocluso does not keep
	// it, so can't hide it. `export GITHUB_TOKEN=$(gh auth token)` then leaves it
	// in the terminal for every program started there, and for an echo. Say so
	// where a person reads it, not to a program that asks (git does, all day).
	if e, ok := a.Stderr.(*os.File); ok && ghAuth(args, "token") && len(left) > 0 && isTerminal(e) && os.Getenv("OCLUSO_NO_ENV_NOTE") == "" {
		if slices.Sort(cmds); len(cmds) == 0 { // the folder's file asked for it
			cmds = []string{"gh"}
		}
		gets := " already get "
		if len(cmds) == 1 {
			gets = " already gets "
		}
		a.eprintf("ocluso: this is gh's own login, which ocluso does not keep, so it is not hidden. No need to put it in a variable: %s.\n", andList(cmds)+gets+andList(left))
	}
	return out
}

// ghSignedIn reports a login that gh has itself, after ocluso took over the one
// before. gh is only asked if its file names an account.
func ghSignedIn() bool {
	if len(ghAccounts()) == 0 {
		return false
	}
	v, err := tool("", "gh", "auth", "token", "--hostname", "github.com")
	return err == nil && validateValue(v) == nil
}

// noteGHSignIn says how a new login gets into ocluso.
func (a *App) noteGHSignIn(f *store.File, args []string) {
	for _, t := range f.Tokens {
		if t.Login != loginGH || !contains(t.Commands, "gh") || !ghSignsIn(args) {
			continue
		}
		if contains(args, "login") {
			a.eprintf("ocluso: gh's login was kept in ocluso. To keep the new one there too, afterwards: %s\n", ghAgain)
		} else if !ghSignedIn() {
			a.eprintf("ocluso: gh's login is kept in ocluso, so gh can't change it. For more rights: gh auth login --scopes ..., then %s\n", ghAgain)
		}
	}
}

func (a *App) ghLogins(f *store.File, read bool) []*login {
	for _, t := range f.Tokens {
		if t.Login == loginGH && read && ghSignedIn() {
			return []*login{{Tool: loginGH, What: "github.com", State: "left", Why: "ocluso already has " + t.Name + ". You signed in again, so: " + ghAgain}}
		}
		if t.Login == loginGH {
			return nil
		}
	}
	names := ghAccounts()
	if len(names) == 0 {
		return nil
	}
	l := &login{Tool: loginGH, What: names[0] + " on github.com", State: "left"}
	if len(names) > 1 {
		l.What = "github.com"
		l.Why = fmt.Sprintf("gh is signed in with %d accounts, and ocluso can only take over one", len(names))
		return []*login{l}
	}
	v, err := "", error(nil)
	if read {
		v, err = tool("", "gh", "auth", "token", "--hostname", "github.com")
	} else if _, lerr := runner.LookPath("gh", config.ShimDir()); lerr != nil {
		err = errors.New("gh is not installed")
	}
	switch {
	case err != nil:
		l.Why, l.unread = err.Error(), read
	case read && validateValue(v) != nil:
		l.Why, l.unread = "gh gave no token", true
	case ghCloud() != "":
		l.Why = "gh is also signed in to " + printable(ghCloud()) + ", and would use the github.com login there"
	case !a.shimsWork("gh"):
		l.Why = noShims
	case len(gitHelpers("", ghHosts[0])) != len(gitHelpers("--global", ghHosts[0])):
		l.Why = "git asks gh for the login in a settings file other than ~/.gitconfig"
	default:
		l.State, l.value, l.profile = "open", v, names[0]
	}
	return []*login{l}
}

func (a *App) moveGH(f *store.File, l *login) error {
	l.Token = "GH_LOGIN"
	t := &store.Token{Name: l.Token, Env: []string{"GH_LOGIN"}, Provider: "github", Login: loginGH, CommandEnv: map[string][]string{"gh": {"GH_TOKEN"}}, Commands: []string{"gh"}}
	for _, o := range f.Tokens { // GH_TOKEN would win over the one the user chose
		if contains(o.Commands, "gh") && o.Provider == "github" {
			t.Commands, t.CommandEnv = nil, nil
			a.printf("gh itself goes on using %s; the login is kept for git.\n", o.Name)
			break
		}
	}
	if err := a.keepLogin(t, l.value); err != nil {
		return err
	}
	undo := func() { _ = a.forgetLogin(l.Token) }
	self, err := selfPath()
	if err != nil {
		undo()
		return err
	}
	type change struct{ host, old string }
	var changed []change
	helper := "!" + shellQuote(self) + " git-login"
	back := func() {
		for _, c := range changed {
			_, _ = tool("", "git", "config", "--global", "--replace-all", "credential."+c.host+".helper", c.old, ` git-login$`)
		}
		undo()
	}
	for _, h := range ghHosts {
		for _, old := range gitHelpers("--global", h) {
			if _, err := tool("", "git", "config", "--global", "--replace-all", "credential."+h+".helper", helper, `gh.* auth git-credential$`); err != nil {
				back()
				return err
			}
			changed = append(changed, change{h, old})
			break
		}
	}
	protocol, _ := tool("", "gh", "config", "get", "git_protocol", "--host", "github.com")
	out := []string{"auth", "logout", "--hostname", "github.com"}
	// A newer gh cancels the token when it signs out, unless told not to. An
	// older one knows neither of the options.
	help, err := tool("", "gh", "auth", "logout", "--help")
	if err != nil {
		back()
		return err
	}
	if strings.Contains(help, "--no-revoke") {
		out = append(out, "--no-revoke")
	} else if strings.Contains(help, "revokes the selected account") {
		back()
		return errors.New("this gh cancels its token when it signs out, so the login was left where it is. Update gh")
	}
	if strings.Contains(help, "--user") {
		out = append(out, "--user", l.profile)
	}
	if _, err := tool("", "gh", out...); err != nil {
		// It may have deleted the token before something else went wrong.
		if v, _ := tool("", "gh", "auth", "token", "--hostname", "github.com"); v == l.value {
			back()
			return err
		}
		a.eprintf("ocluso: warning: gh did not sign out cleanly (%v), but it no longer has the token. Ocluso does.\n", err)
	}
	if protocol == "ssh" { // went with the host's entry
		_, _ = tool("", "gh", "config", "set", "git_protocol", "ssh")
	}
	return nil
}

func (a *App) returnGH(l *login, drop bool) error {
	if !drop {
		v, err := a.loginValue(l.Token)
		if err != nil {
			return err
		}
		if _, err := tool(v+"\n", "gh", "auth", "login", "--hostname", "github.com", "--with-token"); err != nil {
			return err
		}
	}
	gh, err := runner.LookPath("gh", config.ShimDir())
	if err != nil {
		gh = "gh"
	}
	for _, h := range ghHosts {
		s, _ := tool("", "git", "config", "--global", "--get-all", "credential."+h+".helper")
		for _, x := range strings.Split(s, "\n") {
			if strings.HasSuffix(x, " git-login") {
				if _, err := tool("", "git", "config", "--global", "--replace-all", "credential."+h+".helper", "!"+shellQuote(gh)+" auth git-credential", ` git-login$`); err != nil {
					return err
				}
				break
			}
		}
	}
	return a.forgetReturned(loginGH, l.Token)
}

// gitAsks checks that git wants the login to talk to a server. `git
// credential fill` hands it to whoever typed that, so only git-lfs, which
// works that way, may use it.
func gitAsks() error {
	no := errors.New("only git itself gets this login, when it talks to GitHub")
	base := func(pid int) string {
		exe := parentExe(pid)
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		if !filepath.IsAbs(exe) || badPlace(exe) != "" {
			return ""
		}
		return filepath.Base(exe)
	}
	pid := os.Getppid()
	parent, argv, ok := agent.Above(pid)
	if b := base(pid); ok && (b == "sh" || b == "dash" || b == "bash" || b == "zsh" || b == "busybox") { // git starts helpers through a shell
		pid = parent
		parent, argv, ok = agent.Above(pid)
	}
	b := base(pid)
	if !ok || len(argv) == 0 {
		return no
	}
	switch {
	case b == "git-remote-https" || b == "git-remote-http": // one file under two names
		return nil
	case b == "git" && len(argv) > 1 && argv[1] == "remote-https":
		return nil
	case b == "git" && contains(argv, "credential") && base(parent) == "git-lfs":
		return nil
	}
	return no
}

// gitLeaks refuses a git that was told to print the login, or not to check who
// it sends it to. A helper has git's own environment.
func gitLeaks(getenv func(string) string) error {
	// git takes an empty one, and 00, for "off" as well.
	if v := strings.ToLower(getenv("GIT_TRACE_REDACT")); v != "" && !contains([]string{"1", "true", "yes", "on"}, v) {
		return errors.New("GIT_TRACE_REDACT is off, so git would print it")
	}
	if getenv("GIT_SSL_NO_VERIFY") != "" || strings.Contains(strings.ToLower(getenv("GIT_CONFIG_PARAMETERS")), "sslverify") {
		return errNoVerify
	}
	for _, k := range []string{"GIT_SSL_CAINFO", "GIT_SSL_CAPATH"} {
		if p := getenv(k); p != "" && !systemFile(p) {
			return fmt.Errorf("$%s names certificates that any program could have put there. If they are yours: git config --global http.sslCAInfo FILE", k)
		}
	}
	return nil
}

var errNoVerify = errors.New("git was told not to check certificates")

// systemFile reports whether only an administrator can change a file.
func systemFile(path string) bool {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	fi, err := os.Stat(real)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}

// gitSettings refuses the same when a setting says it: one for this command
// ($GIT_CONFIG_COUNT, git -c) or of the repository. The user's own settings
// count as their choice, unless another file was put in their place.
func gitSettings(getenv func(string) string) error {
	out, err := exec.Command("git", "config", "--show-scope", "--null", "--list").Output()
	if err != nil {
		return nil // a git from before 2.26, or settings that git itself refuses
	}
	return badSettings(string(out), getenv("GIT_CONFIG_GLOBAL") != "" || getenv("GIT_CONFIG_SYSTEM") != "")
}

func badSettings(list string, all bool) error {
	fields := strings.Split(list, "\x00") // scope, "key\nvalue", scope, ...
	for i := 0; i+1 < len(fields); i += 2 {
		if scope := fields[i]; !all && (scope == "global" || scope == "system") {
			continue
		}
		key, value, hasValue := strings.Cut(fields[i+1], "\n")
		rest, ok := strings.CutPrefix(strings.ToLower(key), "http.")
		if !ok {
			continue
		}
		name := rest[strings.LastIndex(rest, ".")+1:]
		if at := strings.TrimSuffix(strings.TrimSuffix(rest, name), "."); at != "" { // http.URL.name
			if u, err := url.Parse(at); err == nil && u.Host != "" && !strings.Contains(u.Host, "*") && u.Hostname() != "github.com" && u.Hostname() != "gist.github.com" {
				continue
			}
		}
		switch name {
		case "sslverify":
			if v := strings.ToLower(value); hasValue && (v == "" || v == "false" || v == "no" || v == "off" || strings.Trim(v, "0") == "") {
				return errNoVerify
			}
		case "sslcainfo", "sslcapath":
			if value != "" && !systemFile(untilde(value)) {
				return errors.New("this repository or command brings its own certificates for GitHub. If they are yours: git config --global http.sslCAInfo FILE")
			}
		}
	}
	return nil
}

// cmdGitLogin answers git as a credential helper.
// https://git-scm.com/docs/gitcredentials#_custom_helpers
func (a *App) cmdGitLogin(in []string) error {
	if len(in) != 1 || in[0] != "get" { // store and erase: nothing to do
		return nil
	}
	ask := map[string]string{}
	b := make([]byte, 64<<10)
	n := 0
	for n < len(b) {
		m, err := a.Stdin.Read(b[n:])
		n += m
		if err != nil || bytes.HasSuffix(b[:n], []byte("\n\n")) {
			break
		}
	}
	for _, l := range strings.Split(string(b[:n]), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			ask[k] = v
		}
	}
	if ask["protocol"] != "https" || ask["host"] != "github.com" && ask["host"] != "gist.github.com" {
		return nil
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	for _, t := range f.Tokens {
		if t.Login != loginGH {
			continue
		}
		deny := func(why string) error {
			a.audit(audit.Entry{Event: "denied", Via: "git", Tokens: []string{t.Name}, Result: why})
			return errors.New(t.Name + " not given: " + why)
		}
		if why := a.barred(t); why != "" {
			return deny(why + ". Ask the user to run this command")
		}
		if err := errors.Join(policyBroken(), a.sameConfig()); err != nil {
			return deny(err.Error())
		}
		if err := errors.Join(gitAsks(), gitLeaks(os.Getenv), gitSettings(os.Getenv)); err != nil {
			return deny(err.Error())
		}
		if ghSignedIn() {
			a.eprintf("ocluso: you signed in to gh again, but git still gets the login from before. To change that: %s\n", ghAgain)
		}
		a.askFor = "git to " + ask["host"]
		a.use.program, a.use.via = "git", "git"
		v, err := a.held(t), error(nil)
		if v == "" {
			v, err = a.loginValue(t.Name)
		}
		if err != nil {
			return err
		}
		if err := copyRefused(t, v); err != nil {
			return deny(err.Error())
		}
		a.audit(audit.Entry{Event: "access", Via: "git", Tokens: []string{t.Name}, Command: "git -> " + ask["host"]})
		a.printf("username=x-access-token\npassword=%s\n", v)
		return nil
	}
	return nil
}

// --- npm -----------------------------------------------------------------------

func npmrc() string {
	if p := os.Getenv("NPM_CONFIG_USERCONFIG"); p != "" {
		return p
	}
	return filepath.Join(config.Home(), ".npmrc")
}

func (a *App) npmLogins(f *store.File) []*login {
	all := a.npmFound(string(readPlain(npmrc(), 1<<20)))
	for _, l := range all {
		if have := npmKept(f); l.State == "open" && have != "" {
			l.State, l.Why = "left", "ocluso already has "+have+". If you signed in again: ocluso logins drop npm, then move"
		} else if l.State == "open" && f.Get("NPM_LOGIN") != nil {
			l.State, l.Why = "left", "ocluso already has another key called NPM_LOGIN"
		}
	}
	return all
}

// npmKept names the token that is npm's login, or "".
func npmKept(f *store.File) string {
	for _, t := range f.Tokens {
		if t.Login == loginNPM {
			return t.Name
		}
	}
	return ""
}

func npmMoveNote(token string) string {
	return "npm: publish, whoami and the like work as before. An install doesn't get the token, because its scripts could read it.\n" +
		"     If you install private packages: ocluso run -t " + token + " -- npm install. pnpm, yarn and bun are signed out.\n"
}

const npmCompany = "installs need a company registry's token, and their scripts can read it wherever it is kept"

// npmPlainValue is a value that npm and ocluso read the same way.
var npmPlainValue = regexp.MustCompile(`^[A-Za-z0-9_./+=~:-]+$`)

// npmFound lists the logins in npm's own settings, and says which of them
// ocluso can't take over.
func (a *App) npmFound(text string) (out []*login) {
	items := parseCredentials(".npmrc", text)
	npmHost := func(line int) string {
		if ls := strings.Split(text, "\n"); line <= len(ls) {
			if m := npmrcRe.FindStringSubmatch(ls[line-1]); m != nil {
				return m[1]
			}
		}
		return "another registry"
	}
	seen := map[string]bool{}
	for _, it := range items {
		if it.Name == "NPM_TOKEN" && it.Action != "skip" {
			seen[it.value] = true
		}
	}
	done := false
	for _, it := range items {
		if it.Name == "NPM_TOKEN" && it.Action != "skip" {
			if done {
				continue
			}
			done = true
		}
		l := &login{Tool: loginNPM, What: npmRegistry, State: "open", value: it.value}
		switch {
		case it.Reason == "already read from the environment":
			continue
		case it.Name != "NPM_TOKEN":
			l.What, l.State, l.Why = npmHost(it.Line), "left", npmCompany
		case it.Action == "skip":
			l.State, l.Why = "left", it.Reason
		case len(seen) > 1:
			l.State, l.Why = "left", "~/.npmrc has several tokens for it. Delete the ones you don't need first"
		case !npmPlainValue.MatchString(it.value):
			l.State, l.Why = "left", "its line has a comment or characters that npm may read differently"
		case !a.shimsWork("npm"):
			l.State, l.Why = "left", noShims
		}
		out = append(out, l)
	}
	return out
}

// npmPublic are the commands that talk to the registry about your account or
// packages. `npm publish` runs the project's own scripts, as it always did.
const npmPublic = " publish unpublish stage whoami access owner author dist-tag dist-tags deprecate undeprecate token profile org ogr team hook trust star stars unstar ping logout "

// Options of npm that stand before its command. With one that isn't listed, it
// can't be told whether the next word is its value or the command.
const (
	npmValued = " -w --workspace --prefix -C --loglevel --tag --otp --access --registry --userconfig --globalconfig --cache --scope --location --auth-type "
	npmPlain  = " -s --silent -q --quiet -d -dd -ddd --verbose --json --dry-run -n --force -f --yes -y --provenance --workspaces -ws --include-workspace-root --ignore-scripts -g --global --offline --long -l "
)

// npmGets reports whether an npm command may have the login.
func npmGets(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch w := args[i]; {
		case !strings.HasPrefix(w, "-"):
			return strings.Contains(npmPublic, " "+w+" ")
		case strings.Contains(w, "="), strings.HasPrefix(w, "--no-"), strings.Contains(npmPlain, " "+w+" "):
		case strings.Contains(npmValued, " "+w+" "):
			i++
		default:
			return false
		}
	}
	return false
}

// npmSignedIn reports a newer login in ~/.npmrc. npm would prefer ours to it.
func npmSignedIn() bool {
	for _, it := range parseCredentials(".npmrc", string(readPlain(npmrc(), 1<<20))) {
		if it.Name == "NPM_TOKEN" && it.Action != "skip" {
			return true
		}
	}
	return false
}

// npmProjectToken reports whether the project that npm works in, with these
// arguments, brings its own token for npm's registry. npm would prefer ours to
// it. The same text also names the variable ours comes in, npmAuthVar, which
// npm would fill in for any registry the project likes; a backslash could hide
// that name.
func npmProjectToken(args []string) bool {
	dir, why := workDir("npm", args)
	if why != "" {
		return true
	}
	home := physical(config.Home())
	for ; ; dir = filepath.Dir(dir) {
		p := filepath.Join(dir, ".npmrc")
		if physical(p) != physical(npmrc()) {
			text := string(readPlain(p, 1<<20))
			if strings.Contains(text, "//"+npmRegistry+"/:_authToken") || strings.Contains(text, `\`) {
				return true
			}
			if fi, err := os.Stat(p); err == nil && text == "" && (fi.Size() > 0 || !fi.Mode().IsRegular()) { // npm may be able to read it
				return true
			}
		}
		if dir == home || filepath.Dir(dir) == dir {
			return false
		}
	}
}

// npmTakeOut puts a comment where the token was. A second line with the same
// one goes.
func npmTakeOut(lines []string, value string) ([]string, error) {
	hit := false
	var out []string
	for _, x := range lines {
		if m := npmrcRe.FindStringSubmatch(x); m != nil && m[1] == npmRegistry && strings.Trim(m[2], `"'`) == value {
			if hit {
				continue
			}
			hit, x = true, npmMoved
		}
		out = append(out, x)
	}
	if !hit {
		return nil, errors.New("its line in " + tilde(npmrc()) + " is gone")
	}
	return out, nil
}

// rewriteLines is rewriteText for lines.
func rewriteLines(path string, fn func(lines []string) ([]string, error)) error {
	return rewriteText(path, func(text string) (string, error) {
		lines, err := fn(strings.Split(text, "\n"))
		return strings.Join(lines, "\n"), err
	})
}

// rewriteText replaces a private file in one step. The file must not have
// changed since fn saw it. A link stays a link.
func rewriteText(path string, fn func(text string) (string, error)) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New(tilde(path) + " is not a file")
	}
	old, err := os.ReadFile(real)
	if err != nil {
		return err
	}
	text, err := fn(string(old))
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(real), ".ocluso-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(text)
	if err = errors.Join(err, tmp.Chmod(fi.Mode().Perm()), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if now, err := os.ReadFile(real); err != nil || !bytes.Equal(now, old) {
		return errors.New(tilde(path) + " was changed by another program just now; try again")
	}
	return os.Rename(tmp.Name(), real)
}

func (a *App) moveNPM(f *store.File, l *login) error {
	l.Token = "NPM_LOGIN"
	t := &store.Token{Name: l.Token, Env: []string{"NPM_LOGIN"}, Provider: "npm", Login: loginNPM, Commands: []string{"npm"}}
	if err := a.keepLogin(t, l.value); err != nil {
		return err
	}
	err := rewriteLines(npmrc(), func(lines []string) ([]string, error) { return npmTakeOut(lines, l.value) })
	if err != nil {
		_ = a.forgetLogin(l.Token)
	}
	return err
}

func (a *App) returnNPM(l *login, drop bool) error {
	line := ""
	if !drop {
		v, err := a.loginValue(l.Token)
		if err != nil {
			return err
		}
		line = "//" + npmRegistry + "/:_authToken=" + v
	}
	if _, err := os.Stat(npmrc()); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(npmrc(), nil, 0o600); err != nil {
			return err
		}
	}
	err := rewriteLines(npmrc(), func(lines []string) ([]string, error) {
		var out []string
		for _, x := range lines {
			if x != npmMoved {
				out = append(out, x)
			} else if line != "" {
				out, line = append(out, line), ""
			}
		}
		if line != "" { // npm drops comments when it saves
			out = append([]string{line}, out...)
		}
		return out, nil
	})
	if err == nil {
		err = a.forgetReturned(loginNPM, l.Token)
	}
	return err
}

// --- aws -----------------------------------------------------------------------

func awsCredentials() string {
	if p := os.Getenv("AWS_SHARED_CREDENTIALS_FILE"); p != "" {
		return p
	}
	return filepath.Join(config.Home(), ".aws", "credentials")
}

func awsName(base, profile string) string {
	if profile == "default" {
		return base
	}
	return base + "_" + suffix(profile)
}

var awsProfileRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@+-]*$`)

// awsSections walks the credentials file. fn gets each line with its profile
// and, for a setting, its name and value.
func awsSections(lines []string, fn func(i int, profile, key, value string)) {
	profile := ""
	for i, l := range lines {
		if m := iniHead.FindStringSubmatch(l); m != nil {
			profile = m[1]
			fn(i, profile, "", "")
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if t := strings.TrimSpace(l); ok && profile != "" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") {
			fn(i, profile, strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v))
		}
	}
}

func (a *App) awsLogins(f *store.File) []*login {
	all := awsProfiles(string(readPlain(awsCredentials(), 1<<20)))
	for _, l := range all {
		id, secret := awsName("AWS_ACCESS_KEY_ID", l.profile), awsName("AWS_SECRET_ACCESS_KEY", l.profile)
		if l.State == "open" && (f.Get(id) != nil || f.Get(secret) != nil) {
			l.State, l.Why = "left", "ocluso already has "+secret+". If it is the same key: ocluso rm both halves, then move"
		}
	}
	return all
}

// awsProfiles lists the profiles in a credentials file that hold a key, and
// says which of them ocluso can't take over.
func awsProfiles(text string) (out []*login) {
	by := map[string]*login{}
	count, lines := map[string]int{}, map[string]int{}
	awsSections(strings.Split(text, "\n"), func(_ int, profile, key, value string) {
		l := by[profile]
		if l == nil {
			l = &login{Tool: loginAWS, What: "profile " + profile, State: "open", profile: profile}
			by[profile] = l
			out = append(out, l)
		}
		switch key {
		case "":
			count[profile]++
		case "aws_access_key_id":
			l.id = value
			lines[profile]++
		case "aws_secret_access_key":
			l.value = value
			lines[profile]++
		case "aws_session_token", "aws_security_token":
			l.State, l.Why, l.safe = "left", "a temporary key, which ends by itself", true
		case "credential_process": // a command of its own, perhaps ours
			l.State, l.Why = "left", "a plain key stands next to its credential_process, and wins"
			if strings.HasSuffix(value, " aws-login "+profile) {
				l.Why += ". Keep the new key: ocluso logins drop aws, then ocluso logins move aws"
			}
		}
	})
	var keep []*login
	names := map[string]bool{}
	for _, l := range out {
		id := awsName("AWS_ACCESS_KEY_ID", l.profile)
		switch {
		case l.id == "" && l.value == "":
			continue
		case l.State == "left":
		case l.id == "" || l.value == "" || count[l.profile] > 1 || lines[l.profile] != 2 || !strings.HasPrefix(l.id, "AKIA"):
			l.State, l.Why = "left", "ocluso can't read this profile with certainty"
		case !awsProfileRe.MatchString(l.profile) || names[id]:
			l.State, l.Why = "left", "its name has characters ocluso can't use"
		}
		names[id] = true
		keep = append(keep, l)
	}
	return keep
}

func awsHelper(self, profile string) string {
	if strings.ContainsAny(self, " \t") {
		self = `"` + self + `"`
	}
	return "credential_process = " + self + " aws-login " + profile
}

func awsMoveNote(profile string) string {
	return fmt.Sprintf("aws: everything that reads the profile gets a temporary key for an hour. AWS doesn't let those use IAM,\n"+
		"     and regions you have to switch on first (Cape Town, Hong Kong, Bahrain...) may refuse them.\n"+
		"     For IAM work: ocluso run -e AWS_ACCESS_KEY_ID=%s -e AWS_SECRET_ACCESS_KEY=%s -- COMMAND\n", awsName("AWS_ACCESS_KEY_ID", profile), awsName("AWS_SECRET_ACCESS_KEY", profile))
}

// awsSelf is the program that a profile will ask for its keys.
func awsSelf() (string, error) {
	self, err := selfPath()
	if err == nil && strings.ContainsAny(self, `"'\$`) {
		err = errors.New("ocluso is installed in a folder whose name AWS tools can't handle")
	}
	return self, err
}

// awsWorks tries the key of a profile. Only one that can make temporary keys
// is of any use afterwards.
func (a *App) awsWorks(l *login) error {
	_, _, err := a.awsTemporary(&store.Token{Provider: "aws"}, checks.AWSCreds{ID: l.id, Secret: l.value}, 15*time.Minute)
	return err
}

// askOcluso replaces the two lines of the profile's key with a
// credential_process that asks ocluso.
func (l *login) askOcluso(self string, lines []string) ([]string, error) {
	gone, put := map[int]bool{}, -1
	awsSections(lines, func(i int, profile, key, value string) {
		if profile == l.profile && (key == "aws_access_key_id" && value == l.id || key == "aws_secret_access_key" && value == l.value) {
			if gone[i] = true; put < 0 {
				put = i
			}
		}
	})
	if len(gone) != 2 {
		return nil, errors.New("the profile was changed just now")
	}
	var out []string
	for i, x := range lines {
		if i == put {
			out = append(out, awsHelper(self, l.profile))
		} else if !gone[i] {
			out = append(out, x)
		}
	}
	return out, nil
}

func (a *App) moveAWS(f *store.File, l *login) error {
	self, err := awsSelf()
	if err != nil {
		return err
	}
	if err := a.awsWorks(l); err != nil {
		return fmt.Errorf("profile %s was left alone: %w", printable(l.profile), err)
	}
	idName, name := awsName("AWS_ACCESS_KEY_ID", l.profile), awsName("AWS_SECRET_ACCESS_KEY", l.profile)
	l.Token = name
	mark := loginAWS + ":" + l.profile
	if err := a.keepLogin(&store.Token{Name: idName, Env: []string{idName}, Provider: "aws", Login: mark}, l.id); err != nil {
		return err
	}
	if err := a.keepLogin(&store.Token{Name: name, Env: []string{name}, Provider: "aws", Login: mark}, l.value); err != nil {
		_ = a.forgetLogin(idName)
		return err
	}
	err = rewriteLines(awsCredentials(), func(lines []string) ([]string, error) { return l.askOcluso(self, lines) })
	if err != nil {
		_ = a.forgetLogin(idName, name)
	}
	return err
}

func (a *App) returnAWS(l *login, drop bool) error {
	idName, name := awsName("AWS_ACCESS_KEY_ID", l.profile), awsName("AWS_SECRET_ACCESS_KEY", l.profile)
	var pair []string
	if !drop {
		id, err := a.loginValue(idName)
		if err != nil {
			return err
		}
		v, err := a.loginValue(name)
		if err != nil {
			return err
		}
		pair = []string{"aws_access_key_id = " + id, "aws_secret_access_key = " + v}
	}
	if _, err := os.Stat(awsCredentials()); errors.Is(err, os.ErrNotExist) {
		if err := errors.Join(os.MkdirAll(filepath.Dir(awsCredentials()), 0o700), os.WriteFile(awsCredentials(), nil, 0o600)); err != nil {
			return err
		}
	}
	err := rewriteLines(awsCredentials(), func(lines []string) ([]string, error) {
		at, head, plain := -1, -1, false
		awsSections(lines, func(i int, profile, key, value string) {
			if profile != l.profile {
				return
			}
			switch key {
			case "":
				head = i
			case "aws_access_key_id", "aws_secret_access_key":
				plain = true
			case "credential_process":
				if strings.HasSuffix(value, " aws-login "+l.profile) {
					at = i
				}
			}
		})
		if plain && !drop { // twice the same setting, and no AWS tool reads the file at all
			return nil, fmt.Errorf("profile %s has another key in %s now. Take that out first, or give up the old one: ocluso logins drop aws", printable(l.profile), tilde(awsCredentials()))
		}
		if at < 0 {
			if drop {
				return lines, nil
			}
			if head >= 0 {
				return append(append(append([]string{}, lines[:head+1]...), pair...), lines[head+1:]...), nil
			}
			return append(lines, append([]string{"[" + l.profile + "]"}, append(pair, "")...)...), nil
		}
		return append(append(append([]string{}, lines[:at]...), pair...), lines[at+1:]...), nil
	})
	if err == nil { // the ID first: a login is listed by its other half
		err = a.forgetReturned(loginAWS, idName, name)
	}
	return err
}

// cmdAWSLogin answers the AWS CLI and libraries as a credential_process. It
// hands out temporary keys only.
func (a *App) cmdAWSLogin(in []string) error {
	if len(in) != 1 {
		return usagef("ocluso aws-login is for AWS tools; see: ocluso logins")
	}
	out, ok := a.Stdout.(*os.File)
	if ok {
		fi, err := out.Stat()
		ok = err == nil && fi.Mode()&(os.ModeNamedPipe|os.ModeSocket) != 0
	}
	if !ok { // node uses a socket
		return errors.New("ocluso aws-login is for AWS tools, not for people; see: ocluso logins")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(awsName("AWS_SECRET_ACCESS_KEY", in[0]))
	if t == nil || t.Login != loginAWS+":"+in[0] {
		return fmt.Errorf("ocluso has no login for the AWS profile %s; see: ocluso logins", printable(in[0]))
	}
	deny := func(why string) error {
		a.audit(audit.Entry{Event: "denied", Via: "aws", Tokens: []string{t.Name}, Result: why})
		return errors.New(t.Name + " not given: " + why)
	}
	if why := a.barred(t); why != "" {
		return deny(why + ". Ask the user to run this command")
	}
	if err := errors.Join(policyBroken(), a.sameConfig()); err != nil {
		return deny(err.Error())
	}
	a.askFor = "an AWS tool, profile " + in[0]
	a.use.program, a.use.via, a.use.by = parentExe(os.Getppid()), "aws", time.Now().Add(approveAWS)
	v, err := a.loginValue(t.Name)
	if err != nil {
		return err
	}
	if err := copyRefused(t, v); err != nil {
		return deny(err.Error())
	}
	id, err := a.loginValue(awsName("AWS_ACCESS_KEY_ID", in[0]))
	if err != nil {
		return err
	}
	tmp, until, err := a.awsTemporary(t, checks.AWSCreds{ID: id, Secret: v}, awsSession)
	if err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "access", Via: "aws", Tokens: []string{t.Name}, Command: "temporary key for AWS profile " + in[0]})
	return json.NewEncoder(a.Stdout).Encode(map[string]any{"Version": 1, "AccessKeyId": tmp.ID, "SecretAccessKey": tmp.Secret, "SessionToken": tmp.Session, "Expiration": until.Format(time.RFC3339)})
}

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/dotenv"
	"github.com/ocluso/ocluso/internal/fileview"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/policy"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/rcscan"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/setup"
	"github.com/ocluso/ocluso/internal/store"
)

type mcpKeyView struct {
	File   string   `json:"file"`
	Server string   `json:"server"`
	Keys   []string `json:"keys"`   // variable names or flags, never values
	Action string   `json:"action"` // move | keep
	Reason string   `json:"reason,omitempty"`
	Tokens []string `json:"tokens,omitempty"` // where they are stored, once moved
	InGit  bool     `json:"in_git,omitempty"`
}

// mcpFileChange is what moving the keys does to a settings file, or did.
type mcpFileChange struct {
	File   string           `json:"file"`
	Change *fileview.Change `json:"change"`
}

// cmdMCPKeys finds keys written in MCP server configs and moves them into the store.
func (a *App) cmdMCPKeys(in []string) error {
	p, err := parse(in, []spec{{"file", "", kMulti}, {"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	move := len(p.pos) > 0 && p.pos[0] == "move"
	if len(p.pos) == 1 && p.pos[0] == "approve" {
		return a.approveMCP(p)
	}
	if len(p.pos) > 0 && p.pos[0] == "pin" {
		return a.pinMCP(p)
	}
	if len(p.pos) > 0 && !move {
		return usagef("usage: ocluso mcp-keys [--file FILE] [--json] | mcp-keys approve | mcp-keys move [SERVER...] [--file FILE] [--dry-run] [--yes] | mcp-keys pin SERVER [--file FILE] [--dry-run] [--yes]")
	}
	if move && !p.has("dry-run") {
		if err := a.refuseAgent("moving keys out of MCP configs"); err != nil {
			return err
		}
	}
	files, err := mcpFiles(p)
	if err != nil {
		return err
	}
	want := map[string]bool{}
	if move {
		for _, n := range p.pos[1:] {
			want[n] = true
		}
	}
	limited := len(want) > 0
	f0, err := a.load()
	if err != nil {
		return err
	}
	st := &mcpStore{}
	if move && !a.Agent { // reads the stored values, to compare
		if st, err = a.newMCPStore(); err != nil {
			return err
		}
	}
	byFile := map[string][]setup.MCPServer{}
	views := []*mcpKeyView{}
	viewOf := map[string][]*mcpKeyView{}
	var unread []string
	n := 0
	for _, f := range files {
		servers, err := setup.ScanMCP(f)
		if err != nil {
			unread = append(unread, err.Error())
			continue
		}
		for _, s := range servers {
			if limited && !want[s.Name] {
				continue
			}
			want[s.Name] = false
			v := &mcpKeyView{File: f, Server: s.Name, Action: "move", Reason: s.Reason, InGit: rcscan.InGitRepo(f)}
			for _, k := range s.Keys {
				v.Keys = append(v.Keys, k.Name)
			}
			if s.Reason == "" {
				s.Reason = st.refuse(f0, s)
			}
			v.Reason = s.Reason
			if s.Reason != "" {
				v.Action = "keep"
			} else {
				byFile[f] = append(byFile[f], s)
				viewOf[f] = append(viewOf[f], v)
				n++
			}
			views = append(views, v)
		}
	}
	for name, missing := range want {
		if missing {
			return fmt.Errorf("no server called %q holds a key in these files (see `ocluso mcp-keys`)", name)
		}
	}
	if !p.has("json") {
		a.printMCPKeys(views, unread)
	}
	if !move || p.has("dry-run") || n == 0 {
		if p.has("json") {
			out := map[string]any{"servers": views, "unread": append([]string{}, unread...)}
			if move && !a.Agent {
				out["files"] = a.planMCPChanges(files, byFile, st)
			}
			return json.NewEncoder(a.Stdout).Encode(out)
		}
		if n > 0 && !move {
			a.printf("\nMove them into ocluso: ocluso mcp-keys move [SERVER...]\n")
		}
		return nil
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("nothing changed: review with `ocluso mcp-keys`, then re-run with --yes")
		}
		if !a.confirm(fmt.Sprintf("\nQuit the apps above first: an open one can write its old settings back.\nStore these keys and start %s through ocluso?", plural(n, "server"))) {
			return errors.New("aborted; nothing changed")
		}
	}
	bin, err := selfPath()
	if err != nil {
		return err
	}
	var errs []error
	moved := map[string]string{} // token -> value, to blank setup's backups
	changes := []mcpFileChange{}
	for _, f := range files {
		if len(byFile[f]) == 0 {
			continue
		}
		used, change, err := a.moveMCPFile(f, bin, byFile[f], st)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", tilde(f), err))
			continue
		}
		if change != nil {
			changes = append(changes, mcpFileChange{f, change})
		}
		errs = append(errs, rcscan.DropBackups(config.BackupDir(), config.Home(), f)) // setup's copies hold the keys
		for i, s := range byFile[f] {
			for _, k := range s.Keys {
				moved[used[k.Value]] = k.Value
				viewOf[f][i].Tokens = append(viewOf[f][i].Tokens, used[k.Value])
			}
			a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: viewOf[f][i].Tokens, Result: "moved keys of MCP server " + s.Name + " out of " + f})
			if !p.has("json") {
				a.printf("Moved %s in %s (stored as %s)\n", printable(s.Name), tilde(f), strings.Join(viewOf[f][i].Tokens, ", "))
			}
		}
	}
	if p.has("json") {
		return errors.Join(append(errs, json.NewEncoder(a.Stdout).Encode(map[string]any{"servers": views, "unread": append([]string{}, unread...), "files": changes}))...)
	}
	if len(moved) > 0 {
		a.printf("\nOpen the app and check each server still connects. It may ask you to approve the changed ones.\nApps can keep their own older copies, such as ~/.claude.json.backup and ~/.claude/backups.\nThese keys were in plain text: replace each one at its provider: ocluso replace\n")
	}
	return errors.Join(errs...)
}

// mcpFiles are the settings files named with --file, or else the usual ones.
func mcpFiles(p *args) ([]string, error) {
	if !p.has("file") {
		return setup.MCPFiles(config.Home()), nil
	}
	var files []string
	for _, f := range p.multi("file") {
		abs, err := filepath.Abs(f)
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(abs); err != nil {
			return nil, err
		}
		files = append(files, abs)
	}
	return files, nil
}

func (a *App) printMCPKeys(views []*mcpKeyView, unread []string) {
	if len(views) == 0 {
		a.printf("No keys found in MCP server configs.\n")
	} else {
		a.printf("Keys written in MCP server configs:\n")
	}
	file := ""
	for _, v := range views {
		if v.File != file {
			file = v.File
			a.printf("\n%s\n", printable(tilde(file)))
			if v.InGit {
				a.printf("  (in a git repository: the keys may stay in its history, and teammates would need ocluso too)\n")
			}
		}
		a.printf("  %-5s %-22s %s\n", v.Action, printable(v.Server), strings.Join(v.Keys, ", "))
		if v.Reason != "" {
			a.printf("        %s\n", v.Reason)
		}
	}
	for _, u := range unread {
		a.printf("\nNot checked: %s\n", printable(u))
	}
}

// mcpStore finds or creates a stored token for each value.
type mcpStore struct {
	a      *App
	kr     *keyring.Router
	names  map[string]string // value -> token name
	denied map[string]string // value -> name of a token agents may not use
}

// refuse says why a server's keys should stay where they are.
func (s *mcpStore) refuse(f *store.File, srv setup.MCPServer) string {
	for _, k := range srv.Keys {
		if t, at := f.Retired(k.Value); t != nil {
			return fmt.Sprintf("holds an old value of %s, replaced on %s. Put the right key in the file, then move it", t.Name, at.Local().Format("2 Jan 2006"))
		}
		// A second copy would get round the choice the user made.
		s.learn(f, k.Value)
		if n := s.denied[k.Value]; n != "" && s.names[k.Value] == "" {
			return fmt.Sprintf("holds the same key as %s, which you made off-limits to AI agents. Give this server a key of its own", n)
		}
	}
	return ""
}

// learn notes which key kept in another secret manager holds value, if one
// does. Such a key is not read here: its fingerprint, noted when it was
// written or last used, tells.
func (s *mcpStore) learn(f *store.File, value string) {
	if s.names[value] != "" || s.denied[value] != "" || len(value) < 20 {
		return
	}
	for _, t := range f.Tokens {
		if t.From == "" || !f.Seen(t, value) {
			continue
		}
		if t.AgentDenied {
			s.denied[value] = t.Name
		} else {
			s.names[value] = t.Name
		}
		return
	}
}

func (a *App) newMCPStore() (*mcpStore, error) {
	f, err := a.load()
	if err != nil {
		return nil, err
	}
	kr, err := a.keyring()
	if err != nil {
		return nil, err
	}
	s := &mcpStore{a: a, kr: kr, names: map[string]string{}, denied: map[string]string{}}
	for _, t := range f.Tokens {
		if t.AWSProfile != "" {
			continue
		}
		// An off-limits token would not be given to an app's server.
		if v, err := kr.Get(t.Name); err == nil && v != "" && t.AgentDenied {
			s.denied[v] = t.Name
		} else if err == nil && v != "" {
			s.names[v] = t.Name
		}
	}
	return s, nil
}

var notNameRe = regexp.MustCompile(`[^A-Za-z0-9]+`)

// put returns the name the value is stored under, storing it if needed. An
// existing token is never overwritten.
func (s *mcpStore) put(server string, k setup.MCPKey) (string, error) {
	name, t, err := s.name(server, k, nil)
	if err != nil || t == nil {
		return name, err
	}
	if _, _, err := s.a.storeKey(t, k.Value, true, "cli"); err != nil {
		return "", err
	}
	s.names[k.Value] = name
	return name, nil
}

// name picks the name for a key: that of the stored key with this value, or a
// free one, then with the token to store. taken are names already promised.
func (s *mcpStore) name(server string, k setup.MCPKey, taken map[string]bool) (string, *store.Token, error) {
	if n := s.names[k.Value]; n != "" {
		return n, nil, nil
	}
	f, err := s.a.load()
	if err != nil {
		return "", nil, err
	}
	if s.learn(f, k.Value); s.names[k.Value] != "" {
		return s.names[k.Value], nil, nil
	}
	if l := f.Locked(k.Value); l != nil {
		return l.Name, nil, nil // a second copy would get round Touch ID
	}
	clean := func(x string) string {
		return strings.Trim(strings.ToUpper(notNameRe.ReplaceAllString(x, "_")), "_")
	}
	short, long := clean(k.Name), clean(server+"_"+k.Name)
	cands := []string{short, long}
	if len(short) < 8 || !strings.Contains(short, "_") { // "TOKEN" alone says nothing
		cands = []string{long}
	}
	for i := 2; i < 50; i++ {
		cands = append(cands, fmt.Sprintf("%s_%d", long, i))
	}
	for _, name := range cands {
		t := &store.Token{Name: name, Env: []string{store.DefaultEnvName(name)}, CreatedAt: s.a.Now().UTC()}
		if taken[name] || len(name) > 100 || f.Get(name) != nil || f.ByEnv(name) != nil || f.Conflict(t) != nil || orphan(s.kr, name, k.Value) {
			continue
		}
		return name, t, nil
	}
	return "", nil, fmt.Errorf("no free name for %s", k.Name)
}

// mcpLaunch is how a moved server is started. The app may start servers with
// another HOME or without this shell's settings.
func mcpLaunch() []string { return []string{"mcp-run", "--home=" + config.Dir(), "--"} }

// planMCPChanges says what moving the keys would do to each file. It changes
// nothing; a file it can't work out is left out, and the move will say why.
func (a *App) planMCPChanges(files []string, byFile map[string][]setup.MCPServer, st *mcpStore) []mcpFileChange {
	out := []mcpFileChange{}
	bin, err := selfPath()
	if err != nil || st.kr == nil {
		return out
	}
	taken, names := map[string]bool{}, map[string]string{}
	for _, f := range files {
		if len(byFile[f]) == 0 {
			continue
		}
		src, err := readShown(f)
		if err != nil {
			continue
		}
		var known []string
		for _, s := range byFile[f] {
			for _, k := range s.Keys {
				if known = append(known, k.Value); names[k.Value] == "" {
					if names[k.Value], _, err = st.name(s.Name, k, taken); err != nil {
						return out
					}
					taken[names[k.Value]] = true
				}
			}
		}
		after, err := setup.MoveMCP(src, bin, mcpLaunch(), byFile[f], names)
		if err != nil {
			continue
		}
		kind := fileview.KindOf(f)
		if kind == "" {
			kind = fileview.Config
		}
		out = append(out, mcpFileChange{f, fileview.Diff(kind, src, after, append(known, knownIn(f, src)...))})
	}
	return out
}

// moveMCPFile stores the keys, then rewrites the file in one step, so a
// failure can leave a spare stored copy but never a server without its key.
func (a *App) moveMCPFile(file, bin string, servers []setup.MCPServer, st *mcpStore) (map[string]string, *fileview.Change, error) {
	real, err := filepath.EvalSymlinks(file)
	if err != nil {
		return nil, nil, err
	}
	b, err := os.ReadFile(real)
	if err != nil {
		return nil, nil, err
	}
	launch := mcpLaunch()
	used := map[string]string{}
	f, err := a.load()
	if err != nil {
		return nil, nil, err
	}
	for _, s := range servers {
		// Moving approves the server, so it must not bring requests of its own.
		if l, refers := s.Refers(string(b)); refers && (len(l.Argv) == 0 || !allowedMCP(f, l.Argv, l.Env)) {
			return nil, nil, fmt.Errorf("%s already asks for tokens you have stored, and you haven't approved that. Read its entry; if it is yours, take the {{ocluso:…}} parts out and try again", displayName(s.Name))
		}
		for _, k := range s.Keys {
			used[k.Value] = "x"
		}
	}
	if _, err := setup.MoveMCP(string(b), bin, launch, servers, used); err != nil { // before storing anything
		return nil, nil, err
	}
	for _, s := range servers {
		for _, k := range s.Keys {
			if used[k.Value], err = st.put(s.Name, k); err != nil {
				return nil, nil, fmt.Errorf("%s, %s: %w", s.Name, k.Name, err)
			}
		}
	}
	out, err := setup.MoveMCP(string(b), bin, launch, servers, used)
	if err != nil {
		return nil, nil, err
	}
	if err := a.recordMCP(setup.Launches(out, servers...)); err != nil {
		return nil, nil, err
	}
	if err := rcscan.ReplaceFile(real, string(b), out); err != nil {
		return used, nil, err
	}
	var names []string
	for _, n := range used {
		names = append(names, n)
	}
	a.countRemoved(names)
	var known, which []string
	for _, s := range servers {
		which = append(which, s.Name)
		for _, k := range s.Keys {
			known = append(known, k.Value)
		}
	}
	what := "Moved the keys of " + strings.Join(which, ", ") + " into ocluso"
	return used, a.keepChange(file, what, string(b), out, append(known, knownIn(file, out)...)), nil
}

// recordMCP remembers which servers mcp-run may start. Without this, anything
// could ask it to put a key into any command.
func (a *App) recordMCP(ls []store.MCPLaunch) error {
	return a.update(func(f *store.File) error {
		for i := range f.Settings.MCP { // older versions kept the arguments as they were
			f.Settings.MCP[i] = sealLaunch(f, f.Settings.MCP[i])
		}
		for _, l := range ls {
			l = sealLaunch(f, l)
			known := false
			for _, o := range f.Settings.MCP {
				known = known || fmt.Sprint(o) == fmt.Sprint(l)
			}
			if !known {
				f.Settings.MCP = append(f.Settings.MCP, l)
			}
		}
		return nil
	})
}

// sealLaunch hides the arguments that are only compared. Those with a
// placeholder, or a ${variable} the app fills in, must stay readable.
func sealLaunch(f *store.File, l store.MCPLaunch) store.MCPLaunch {
	out := store.MCPLaunch{Env: l.Env}
	for i, s := range l.Argv {
		if i > 0 && !store.Sealed(s) && !strings.Contains(s, "${") && !setup.PlaceholderRe.MatchString(s) {
			s = f.Seal(s)
		}
		out.Argv = append(out.Argv, s)
	}
	return out
}

// mcpLogged is how a server start appears in the log: the program, and a mark
// that tells its servers apart without showing the arguments.
func mcpLogged(f *store.File, argv []string) string {
	if len(argv) == 0 || f.Settings.PrintKey == "" {
		return strings.Join(argv[:min(1, len(argv))], "")
	}
	return argv[0] + " #" + f.Seal(strings.Join(argv, "\x00"))[len("sealed:"):][:8]
}

// approveMCP accepts servers whose settings the user changed by hand.
func (a *App) approveMCP(p *args) error {
	if err := a.loosen("approving MCP servers"); err != nil {
		return err
	}
	var ls []store.MCPLaunch
	for _, file := range append(setup.MCPFiles(config.Home()), p.multi("file")...) {
		if b, err := os.ReadFile(file); err == nil {
			ls = append(ls, setup.Launches(string(b))...)
		}
	}
	for _, l := range ls {
		a.printf("  %s  (%s)\n", printable(strings.Join(l.Argv, " ")), strings.Join(placeholders(l), ", "))
	}
	if len(ls) == 0 {
		a.printf("No MCP server starts through ocluso.\n")
		return nil
	}
	if !p.has("yes") && !a.confirm("\nLet these servers start with those tokens?") {
		return errors.New("aborted; nothing changed")
	}
	return a.recordMCP(ls)
}

func placeholders(l store.MCPLaunch) []string {
	set := map[string]bool{}
	for _, s := range l.Argv {
		for _, m := range setup.PlaceholderRe.FindAllStringSubmatch(s, -1) {
			set[m[1]] = true
		}
	}
	for _, s := range l.Env {
		for _, m := range setup.PlaceholderRe.FindAllStringSubmatch(s, -1) {
			set[m[1]] = true
		}
	}
	return keys(set)
}

// allowedMCP reports whether this start matches a recorded server.
func allowedMCP(f *store.File, argv []string, env map[string]string) bool {
	same := func(tmpl, got string) bool {
		if store.Sealed(tmpl) {
			return tmpl == f.Seal(got)
		}
		if !strings.Contains(tmpl, "${") {
			return tmpl == got
		}
		// The app fills in ${workspaceFolder} and the like before starting it.
		re := regexp.MustCompile(`\\\$\\\{[^}]*\\\}`).ReplaceAllString(regexp.QuoteMeta(tmpl), ".*")
		ok, _ := regexp.MatchString("^(?s:"+re+")$", got)
		return ok && len(setup.PlaceholderRe.FindAllString(tmpl, -1)) == len(setup.PlaceholderRe.FindAllString(got, -1))
	}
next:
	for _, l := range f.Settings.MCP {
		if len(l.Argv) != len(argv) {
			continue
		}
		for i := range argv {
			if !same(l.Argv[i], argv[i]) {
				continue next
			}
		}
		for k, v := range env {
			if t, ok := l.Env[k]; !ok || !same(t, v) {
				continue next
			}
		}
		return true
	}
	return false
}

// cmdMCPRun starts an MCP server from an app's settings: it fills the
// {{ocluso:NAME}} placeholders in its environment and arguments and then
// becomes the server.
func (a *App) cmdMCPRun(in []string) (int, error) {
	p, err := parse(in, []spec{{"home", "", kString}}, true)
	if err != nil || len(p.after) == 0 {
		return exitUsage, usagef("usage: ocluso mcp-run -- COMMAND [ARGS...] (written by `ocluso mcp-keys move`)")
	}
	// The user approved this server by name, and the app that starts it may be
	// an agent: as before, only an explicit marker makes it count as one.
	a.parent = nil
	if a.byParent {
		a.Agent, a.AgentName = false, ""
	}
	environ := os.Environ() // what the server gets, before the changes below
	if h := p.str("home"); h != "" {
		os.Setenv("OCLUSO_HOME", h)
		if u, err := user.Current(); err == nil && u.HomeDir != "" {
			os.Setenv("HOME", u.HomeDir) // the keychain is found through it
		}
		audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	}
	// Apps may start servers with a PATH that lacks the secret managers' tools.
	a.toolDirs = []string{filepath.Join(config.Home(), ".local", "bin"), "/opt/homebrew/bin", "/usr/local/bin", "/snap/bin"}
	// Apps may start servers with almost no environment; secret-tool needs the bus.
	if run := fmt.Sprintf("/run/user/%d", os.Getuid()); runtime.GOOS == "linux" && os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		if _, err := os.Stat(run + "/bus"); err == nil {
			os.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+run+"/bus")
			os.Setenv("XDG_RUNTIME_DIR", firstNonEmpty(os.Getenv("XDG_RUNTIME_DIR"), run))
		}
	}
	argv, env := append([]string{}, p.after...), environ
	set, keyed := map[string]bool{}, map[string]string{}
	for _, s := range argv {
		for _, m := range setup.PlaceholderRe.FindAllStringSubmatch(s, -1) {
			set[m[1]] = true
		}
	}
	for _, s := range env {
		k, v, _ := strings.Cut(s, "=")
		for _, m := range setup.PlaceholderRe.FindAllStringSubmatch(v, -1) {
			set[m[1]] = true
			keyed[k] = v
		}
	}
	names := keys(set)
	values := map[string]string{}
	logged := argv[0]
	if len(names) > 0 {
		f, err := a.load()
		if err != nil {
			return exitErr, err
		}
		logged = mcpLogged(f, argv)
		a.askFor = strings.Join(argv, " ") // still with placeholders
		if !allowedMCP(f, argv, keyed) {
			a.audit(audit.Entry{Event: "denied", Via: "mcp-server", Tokens: names, Command: logged, Result: "not an approved MCP server"})
			return exitErr, errors.New("this is not an MCP server you approved, or its settings changed. Review it yourself with: ocluso mcp-keys approve")
		}
		// Whoever started it, an agent uses it, for days: no single yes covers that.
		for _, n := range names {
			if pol, _ := policy.Current(); pol.NeedsApproval(n) {
				why := "an AI agent may use " + n + " only after a person approved it, and an MCP server would keep it" + pol.Ask()
				a.audit(audit.Entry{Event: "denied", Via: "mcp-server", Tokens: []string{n}, Command: logged, Result: "approval impossible: " + why})
				return exitErr, errors.New(why + ". Give the server a key of its own")
			}
		}
		a.want(names...)
		for _, n := range names {
			if t := f.Get(n); t == nil || t.AWSProfile != "" {
				return exitErr, fmt.Errorf("this MCP server needs the token %s, which is not stored; add it: ocluso add %s", n, n)
			} else if err := copyRefused(t, ""); err != nil {
				return exitErr, fmt.Errorf("%w, and MCP servers need the real key. Give the server a key of its own", err)
			} else if shortLived(f, t) {
				return exitErr, fmt.Errorf("this MCP server needs the real %s, but commands only get temporary keys made from it. Give the server its own key, or allow it: ocluso edit %s --no-short-lived", n, n)
			} else if wantsStandIn(t) {
				return exitErr, fmt.Errorf("this MCP server needs the real %s, but that key is only used through a stand-in here. Give the server its own key, or allow it: ocluso edit %s --no-stand-in", n, n)
			}
		}
		r, err := a.resolveTokens(f, names, nil, true, "")
		if err != nil {
			return exitErr, err
		}
		for _, s := range r.secrets {
			if t := f.Get(s.Name); t != nil {
				if err := copyRefused(t, s.Value); err != nil {
					return exitErr, fmt.Errorf("%w, and MCP servers need the real key. Give the server a key of its own", err)
				}
			}
		}
		for _, s := range r.secrets {
			values[s.Name] = s.Value
		}
	}
	fill := func(s string) string {
		return setup.PlaceholderRe.ReplaceAllStringFunc(s, func(m string) string {
			return values[setup.PlaceholderRe.FindStringSubmatch(m)[1]]
		})
	}
	bin, err := exec.LookPath(argv[0])
	if err != nil {
		return 127, err
	}
	a.audit(audit.Entry{Event: "access", Via: "mcp-server", Tokens: names, Command: logged})
	for i := range argv {
		argv[i] = fill(argv[i])
	}
	for i := range env {
		env[i] = fill(env[i])
	}
	env = append(env, runner.ActiveEnv+"=1")
	err = syscall.Exec(bin, argv, env)
	if errors.Is(err, syscall.ENOEXEC) { // a script without a #! line
		err = syscall.Exec("/bin/sh", append([]string{"sh", bin}, argv[1:]...), env)
	}
	return exitErr, err
}

// noteConverted lists the .env files that only work with ocluso, while the
// keys can still be put back.
func (a *App) noteConverted() {
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return
	}
	var files []string
	for p := range tr.EnvFiles {
		if refs, err := dotenv.Refs(p); err == nil && len(refs) > 0 {
			files = append(files, printable(tilde(p)))
		}
	}
	sort.Strings(files)
	if len(files) > 0 {
		a.printf("These files hold ocluso://NAME instead of keys, and their apps need ocluso:\n  %s\n", strings.Join(files, "\n  "))
	}
	f, err := a.load()
	if err != nil {
		return
	}
	for _, t := range f.Tokens {
		if t.KeyFile != nil {
			a.printf("%s is a file that ocluso keeps. Put it back: ocluso keep --back %s\n", t.Name, t.Name)
		}
	}
	if sshOn() {
		a.printf("ssh still asks ocluso for its keys. After putting them back: ocluso ssh off\n")
	}
	for _, t := range f.Tokens {
		if t.Kube == nil {
			continue
		}
		for _, p := range kubeFilesUsing(t) {
			a.printf("kubectl still gets a login in %s from ocluso. Put it back: ocluso kube restore %s\n", printable(tilde(p)), t.Name)
		}
	}
	var linked, filled []string
	for p, g := range tr.Files {
		names := strings.Join(g.Names(), ", ")
		if _, err := os.Lstat(p); err != nil && configKind(p, &dotenv.File{}) != kindTfvars {
			continue
		}
		if len(g.Env) > 0 {
			linked = append(linked, fmt.Sprintf("%s  (%s)", printable(tilde(p)), names))
		} else {
			filled = append(filled, fmt.Sprintf("%s  (%s)", printable(tilde(p)), names))
		}
	}
	sort.Strings(linked)
	sort.Strings(filled)
	if len(linked) > 0 {
		a.printf("These files take keys from variables that only ocluso sets. Their programs stop without it:\n  %s\n", strings.Join(linked, "\n  "))
	}
	if len(filled) > 0 {
		a.printf("These files hold ocluso://NAME and are used with `ocluso run --file`:\n  %s\n", strings.Join(filled, "\n  "))
	}
	if len(linked)+len(filled) > 0 {
		a.printf("To put a key back into such a file: ocluso copy NAME, paste it, then ocluso untrust FILE\n")
	}
	if len(f.Tokens) > 0 {
		a.printf("Deleting ocluso? Run this first: ocluso uninstall. It puts your keys back where they were, and stores the others so that they can be read without ocluso.\nKeep %s, or the list of key names is gone and ocluso can't find their values again.\n", tilde(config.Dir()))
	}
}

// noteWrappedMCP warns that some servers still start through ocluso.
func (a *App) noteWrappedMCP() {
	set := map[string]bool{}
	for _, f := range setup.MCPFiles(config.Home()) {
		for _, n := range setup.WrappedMCP(f) {
			set[printable(n)] = true
		}
	}
	if len(set) == 0 {
		return
	}
	names := keys(set)
	sort.Strings(names)
	a.printf("These MCP servers still start through ocluso and stop working if you delete it: %s\n", strings.Join(names, ", "))
}

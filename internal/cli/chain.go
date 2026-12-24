package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/redact"
)

// What started a request for a key. The process right above ocluso is nearly
// always a shell, which says nothing, so the programs above that are looked at
// too: "sh, node, npm install, zsh, Terminal".

// step is one program in that chain.
type step struct {
	name   string // what alerts know it by
	tool   string // the installed program an interpreter runs, for people to read: newagent, not node
	runs   bool   // runs other people's code from a package: npm install, npx…
	odd    string // why its place is suspicious, or ""
	shell  bool   // shells and the like, which only pass things on
	script bool   // node, python…: the name alone could be anything
	window bool   // the app or session a person sits in
}

var (
	shellRe  = regexp.MustCompile(`^-?(?:(?:ba|z|da|k|mk|a|tc|c|fi|nu|pw)?sh|env|sudo|doas|su|login|xargs|time|timeout|nohup|script|arch|caffeinate|command|exec|ocluso|git|git-[a-z-]+|ssh|direnv|busybox|disclaimer)$`)
	scriptRe = regexp.MustCompile(`(?i)^(?:node|nodejs|bun|deno|python|ruby|perl|php|java|osascript|lua|tclsh|expect|swift|go)(?:[0-9.]*)$`)
	sessions = map[string]bool{"tmux": true, "screen": true, "zellij": true, "sshd": true, "sshd-session": true, "launchd": true, "systemd": true, "cron": true, "gnome-terminal-server": true,
		"konsole": true, "xterm": true, "kitty": true, "alacritty": true, "wezterm-gui": true, "ghostty": true, "foot": true, "code": true, "cursor": true}
	jsRe  = regexp.MustCompile(`(?:-cli)?\.[cm]?js$`)
	appRe = regexp.MustCompile(`/([^/]+)\.app/Contents/`)
)

// stepOf describes a process from its program and the words it was started with.
func stepOf(exe string, argv []string) step {
	base := strings.TrimSuffix(filepath.Base(exe), ":")
	s := step{name: base}
	// npm calls itself "npm install x" once it runs, in place of its arguments.
	words := argv
	if len(argv) > 0 && strings.Contains(argv[0], " ") && !strings.Contains(argv[0], "/") {
		words = strings.Fields(argv[0])
	} else if scriptRe.MatchString(base) { // node /opt/homebrew/bin/npm install
		for i, w := range argv {
			if i > 0 && !strings.HasPrefix(w, "-") {
				words = argv[i:]
				break
			}
		}
	}
	if len(words) > 0 {
		name := jsRe.ReplaceAllString(filepath.Base(words[0]), "") // npm-cli.js, pnpm.cjs
		if _, known := tools[name]; known && name != "docker" {
			s.name = name
			for _, w := range words[1:] {
				if !strings.HasPrefix(w, "-") && len(w) < 24 && audit.MaskCommand(w, nil) == w {
					s.name += " " + printable(w) // "npm install", not what is installed
					break
				}
			}
			s.runs = installs(name, words[1:])
			return s
		}
	}
	switch {
	case strings.Contains(exe, "/go-build"): // go run and go test start what they built in a temporary folder
		s.name, s.script = "go", true
		return s
	case shellRe.MatchString(base):
		s.shell = true
	case sessions[base]:
		s.window = true
	case scriptRe.MatchString(base): // before apps: Python lives inside one
		s.name, s.script = strings.ToLower(strings.TrimRight(base, "0123456789.")), true
	default:
		if m := appRe.FindStringSubmatch(exe); m != nil {
			s.name, s.window = m[1], true
		}
	}
	if !s.window && !s.shell && filepath.IsAbs(exe) {
		if real, err := filepath.EvalSymlinks(filepath.Dir(exe)); badPlace(exe) == "in a temporary folder" || err == nil && badPlace(filepath.Join(real, base)) == "in a temporary folder" {
			s.odd = "it runs from a temporary folder"
		}
	}
	if s.name == base {
		s.name = versionRe.ReplaceAllString(base, "") // terragrunt-0.99.1
	}
	if s.name = printable(s.name); s.shell || s.script {
		s.tool = installedTool(argv)
	}
	return s
}

// installedTool is the program that a shell or an interpreter was started for, if
// it is one that was installed (node /opt/homebrew/bin/newagent), or "".
func installedTool(argv []string) string {
	for i, w := range argv {
		if i == 0 {
			continue
		}
		if strings.HasPrefix(w, "-") {
			if w == "-c" || w == "-e" || w == "-m" {
				return ""
			}
			continue
		}
		if d := filepath.Base(filepath.Dir(w)); !filepath.IsAbs(w) || d != "bin" && d != ".bin" && !strings.Contains(w, "/node_modules/") {
			return ""
		}
		if n := strings.TrimSuffix(jsRe.ReplaceAllString(filepath.Base(w), ""), ".py"); toolName.MatchString(n) {
			return n
		}
		return ""
	}
	return ""
}

// chainFrom lists the programs from pid upwards, to the app a person sits in.
func chainFrom(pid int) (out []step) {
	for range 16 {
		if pid <= 1 {
			return out
		}
		exe, argv := agent.Program(pid)
		if exe == "" {
			return out
		}
		s := stepOf(exe, argv)
		out = append(out, s)
		if s.window {
			return out
		}
		up, _, ok := agent.Above(pid)
		if !ok {
			return out
		}
		pid = up
	}
	return out
}

func chainNames(c []step) (out []string) {
	for _, s := range c {
		if n := firstNonEmpty(s.tool, s.name); len(out) == 0 || out[len(out)-1] != n {
			out = append(out, n)
		}
	}
	return out
}

// origin says where a use came from, and why that is worth a look, if it is.
func origin(c []step, folder string) (from string, window bool, why string) {
	for _, s := range c {
		if s.odd != "" {
			return s.name, false, s.odd
		}
	}
	for _, s := range c {
		if s.runs {
			from = s.name
			if folder != "" { // fine in one project says nothing about the next
				from += " in " + folder
			}
			return from, false, "it was started by " + s.name + ", which runs other people's code"
		}
	}
	for _, s := range c {
		switch {
		case s.window:
			return s.name, true, ""
		case s.script && folder != "":
			return s.name + " in " + folder, false, ""
		case !s.shell:
			return s.name, false, ""
		}
	}
	return "the background", false, "" // cron, launchd, or whatever started it is gone
}

func alertsFile() string { return filepath.Join(config.Dir(), "alerts.json") }

var parentPID = regexp.MustCompile(`\[(\d+)\]$`)

// whereUsed returns the project a command ran in, and the folder itself. An
// entry without one is about this process.
func whereUsed(e *audit.Entry) (project, path string) {
	dir := e.Cwd
	if dir == "" {
		dir, _ = os.Getwd()
	}
	if dir == "" || dir == "/" || !filepath.IsAbs(dir) {
		return "", ""
	}
	return printable(tilde((&roots{map[string]string{}, map[[2]uint64]string{}}).of(dir))), printable(tilde(dir))
}

func agentSession(e *audit.Entry) string {
	if e.Actor == "human" || e.Actor == "" {
		return ""
	}
	return audit.SessionID()
}

// fillAlerts adds what alerts of an older ocluso left out and the log knows:
// where the command ran, what started it, and which use of the key it was.
func fillAlerts(items []alerts.Item) {
	missing := func(it *alerts.Item) bool { return it.Use == "" && it.Kind != "refused" && it.Cluster == nil }
	if !slices.ContainsFunc(items, func(it alerts.Item) bool { return missing(&it) }) {
		return
	}
	uses := map[string][]int{} // id in the log -> items
	_ = audit.Each(func(e audit.Entry) {
		if e.ID == "" || e.Event != "access" && e.Event != "end" {
			return
		}
		for i := range items {
			it := &items[i]
			if !missing(it) || (it.Kind == "host") != (e.Event == "end") || it.Who != e.Actor || it.At.Sub(e.Time).Abs() > 2*time.Second ||
				it.Command != e.Command || it.Kind == "host" && !contains(e.Hosts, it.Host) || !slices.ContainsFunc(it.Tokens, func(t string) bool { return contains(e.Tokens, t) }) {
				continue
			}
			it.Folder, it.Path = whereUsed(&e)
			it.Session, it.Use = e.Session, e.ID
			uses[e.ID] = append(uses[e.ID], i)
		}
	})
	_ = audit.Each(func(e audit.Entry) {
		for _, i := range uses[e.ID] {
			if e.Event == "access" && len(items[i].Chain) == 0 {
				items[i].Chain = e.Chain
			}
		}
	})
}

// watch notes who used a key, or was refused one. It must never fail or slow
// down a command, so errors are dropped.
func (a *App) watch(e *audit.Entry, secrets []redact.Secret) {
	if e.Event == "end" && len(e.Hosts) > 0 && audit.Path() != "" {
		a.watchHosts(e, secrets)
		return
	}
	if e.Event != "access" && e.Event != "denied" || audit.Path() == "" {
		return
	}
	pid := os.Getppid()
	if m := parentPID.FindStringSubmatch(e.Parent); m != nil { // ssh asks a process of ocluso's that runs all day
		pid, _ = strconv.Atoi(m[1])
	}
	c := chainFrom(pid)
	e.Chain = chainNames(c)
	who := e.Actor
	if who == "human" {
		who = ""
	}
	if who != "" && e.Client != "" {
		who += "/" + e.Client
	}
	folder, path := whereUsed(e)
	from, window, why := origin(c, folder)
	if e.Remote != "" && (e.Event == "access" || strings.HasPrefix(e.Result, "remote: ")) {
		a.watchRemote(e, from, audit.MaskCommand(e.Command, secrets))
		if e.Event == "denied" { // its own alert says it
			return
		}
	}
	now := a.Now().UTC()
	it := alerts.Item{ID: audit.NewID(), At: now, Who: e.Actor, Client: e.Client, From: from, Why: why, Chain: e.Chain, Command: audit.MaskCommand(e.Command, secrets), Folder: folder, Path: path, Session: firstNonEmpty(e.Session, agentSession(e)), Use: e.ID}
	if e.Event == "denied" {
		// What a person did or declined just now is no news to them.
		if who == "" && !contains([]string{"git", "aws", "kube", "mcp-server", "ssh"}, e.Via) || e.Via == "touch-id" || e.Via == "commit-check" ||
			e.Result == "guard: "+decoyRule { // the decoy alert says it

			return
		}
		if a.secretAlertsOff(e) { // the ready-made rule is Off: refused, logged, not told
			return
		}
		it.Command = "" // the key was not read, so its value could not be hidden there
		it.Kind, it.Tokens, it.Why = "refused", e.Tokens, audit.MaskCommand(e.Result, secrets)
		_ = alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool { s.Tell(it); return true })
		return
	}
	if e.Via == "kube" {
		it.Cluster = a.use.cluster
	}
	var uses []alerts.Use
	for _, t := range e.Tokens {
		uses = append(uses, alerts.Use{Token: t, Who: who, From: from, Window: window, Why: why})
	}
	if s, err := alerts.Load(alertsFile()); err == nil && s != nil {
		known := true
		for _, u := range uses {
			known = known && s.Knows(u, now)
		}
		if known {
			return
		}
	}
	_ = alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool {
		for _, u := range uses {
			if s.Learn(u, now) {
				it.Tokens = append(it.Tokens, u.Token)
			}
		}
		if it.Kind = "new"; len(it.Tokens) > 0 {
			s.Tell(it)
		}
		return true
	})
}

// firstAlerts learns from the log, so that nothing in it is news. Entries from
// before 0.10 don't say what was behind a shell, so only agents count as
// watched since then.
func (a *App) firstAlerts() *alerts.State {
	now := a.Now().UTC()
	s := &alerts.State{Agents: now, Others: now, Known: map[string]time.Time{}, Used: map[string]bool{}}
	_ = audit.Each(func(e audit.Entry) {
		if e.Event != "access" {
			return
		}
		if e.Time.Before(s.Agents) {
			s.Agents = e.Time
		}
		who := e.Actor
		if who == "human" {
			who = ""
		}
		if who != "" && e.Client != "" {
			who += "/" + e.Client
		}
		p := stepOf(parentPID.ReplaceAllString(e.Parent, ""), nil)
		for _, t := range e.Tokens {
			s.Learn(alerts.Use{Token: t, Who: who, From: p.name}, e.Time)
		}
	})
	return s
}

// allowedHost reports whether the user said that program with token may reach
// the company that runs host. Never for a name a customer picked there.
func allowedHost(s *alerts.State, token, program, host string) bool {
	o := checks.HostOwner(host)
	return program != "" && o.Known && !o.Resource && s.Allows(token, program, o.Name)
}

// watchHosts tells the user when a command that had a key connected to a host no command with that key did before
// (keys with --record-hosts). The first days after a key's first host only
// learn what is usual, as the other alerts do.
func (a *App) watchHosts(e *audit.Entry, secrets []redact.Secret) {
	now := a.Now().UTC()
	folder, path := whereUsed(e)
	chain := chainNames(chainFrom(os.Getppid()))
	var earlier []string
	defer func() { // an update that fails and is tried again must not say it twice
		if len(earlier) > 0 {
			e.Earlier = strings.Join(earlier, "; ")
		}
	}()
	_ = alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool {
		earlier = nil
		for _, t := range e.Tokens {
			for _, h := range e.Hosts {
				if a.hostsPassed != nil && !s.KnowsHost(t, h) { // new for the key, and an earlier yes covered it (hostask.go)
					if w := a.hostsPassed(t, h); w != "" && !contains(earlier, w) {
						earlier = append(earlier, w)
					}
				}
				if s.LearnHost(t, h, now) && !a.hostsAsked[t] && !allowedHost(s, t, programOf(e.Command), h) {
					it := alerts.Item{ID: audit.NewID(), At: now, Kind: "host", Host: h, Tokens: []string{t}, Who: e.Actor, Client: e.Client,
						From: programOf(e.Command), Command: audit.MaskCommand(e.Command, secrets), Folder: folder,
						Path: path, Chain: chain, Session: firstNonEmpty(e.Session, agentSession(e)), Use: e.ID}
					s.Tell(it)
				}
			}
		}
		return true
	})
}

package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Environment variables can be removed (`env -u CLAUDECODE ocluso …`), but a
// command an agent runs is still a child of that agent. Only agents that live
// in a terminal are looked for: an editor or a desktop app also starts the
// terminals people type in, so the way up ends there. A process that detaches
// itself from its parents is not recognised here; Who says that it can't be
// seen, for the commands that make ocluso less careful. See THREAT_MODEL.md.
//
// Only a place that a program can't make up ends the way up: an app signed by
// its developer or part of macOS, an SSH session, or a terminal program the
// system installed. Any program can be called sshd or tmux, or sit in a folder
// called Fake.app.

// Parent is the agent process that started this one.
type Parent struct {
	Agent string
	env   []string // what it was started with, if the system shows it
}

// Getenv looks a variable up in what the agent was started with. ok is false
// if the system doesn't show that process's environment.
func (p *Parent) Getenv(name string) (v string, ok bool) {
	for _, kv := range p.env {
		if k, v, _ := strings.Cut(kv, "="); k == name {
			return v, true
		}
	}
	return "", len(p.env) > 0
}

type process struct {
	parent int
	exe    string
	argv   []string
	env    []string
	tty    bool // it has a controlling terminal
	other  bool // another user's, such as root's: the system shows only its name
	// signer is who signed the program that runs, for an app's (macOS): its
	// developer's Team ID, "apple" for a part of macOS, "" for none or ad hoc.
	signer string
}

// cliAgents maps program names to agents. Case matters: "Claude" is the
// desktop app, whose Terminal panel people use.
var cliAgents = map[string]string{
	"claude": "claude-code", "codex": "codex", "cursor-agent": "cursor", "gemini": "gemini-cli",
	"aider": "aider", "opencode": "opencode", "amp": "amp", "goose": "goose", "qwen": "qwen-code", "crush": "crush",
	"junie": "junie", "cline": "cline", "grok": "grok", "copilot": "copilot", "agy": "antigravity", "auggie": "augment", "kiro-cli": "kiro", "kiro-cli-chat": "kiro",
}

// appAgents are desktop apps that run commands as an agent and nothing else: no
// person has a terminal there. Grok's marks its commands as Cursor's do.
var appAgents = map[string]string{"Grok Bot": "grok"}

var appName = regexp.MustCompile(`/([^/]+)\.app/Contents/`)

// AppOf is the name of the outermost app a program is part of, or "".
func AppOf(exe string) string {
	if m := appName.FindStringSubmatch(exe); m != nil {
		return m[1]
	}
	return ""
}

// named is the agent a program's file name stands for.
func named(base string) string {
	if a := cliAgents[base]; a != "" {
		return a
	}
	if a := Added[base]; a != "" || len(Added) == 0 {
		return a
	}
	return Added[suffix.ReplaceAllString(base, "")]
}

// suffix is what a name in a trace leaves out: a version, or a script's ending.
var suffix = regexp.MustCompile(`(?:[-_]?v?[0-9]+(?:\.[0-9]+)+|(?:-cli)?\.[cm]?js|\.py)$`)

// npmAgents are the same programs started by path inside their npm package.
var npmAgents = map[string]string{
	"/@anthropic-ai/claude-code/": "claude-code", "/@openai/codex/": "codex", "/@google/gemini-cli/": "gemini-cli", "/@github/copilot/": "copilot", "/@augmentcode/auggie/": "augment",
}

var interpreters = map[string]bool{"node": true, "bun": true, "deno": true, "python": true, "python3": true, "sh": true, "bash": true, "zsh": true, "dash": true}

// terminals are programs people open terminals in on Linux and the BSDs, and
// editors with one. On macOS those are apps, told apart by their signature.
var terminals = map[string]bool{"code": true, "cursor": true,
	"gnome-terminal-server": true, "konsole": true, "xterm": true, "kitty": true, "alacritty": true, "wezterm-gui": true, "ghostty": true, "foot": true}

// muxes go on running when nobody is attached, and any program that reaches
// their socket can type into them (tmux send-keys, screen -X stuff). So what
// runs there could have been typed by anyone.
var muxes = map[string]bool{"tmux": true, "screen": true, "SCREEN": true, "zellij": true}

func sshServer(name string) bool {
	return name == "sshd" || strings.HasPrefix(name, "sshd-") || strings.HasPrefix(name, "sshd:")
}

// seat says what p is, if it is a place where a person sits: "app", "ssh" or
// "terminal". A name alone doesn't make one: a program called sshd counts only
// if it is root's, or the system installed it. An app counts only if it was
// opened as people open apps (see opened).
func seat(p process, inspect func(int) (process, bool)) string {
	name := strings.TrimSuffix(filepath.Base(p.exe), ":")
	switch {
	case sshServer(name):
		if p.other || systemFile(p.exe) {
			return "ssh"
		}
	case terminals[name]:
		if p.other || systemFile(p.exe) {
			return "terminal"
		}
	case realApp(p) && opened(p, inspect):
		return "app"
	case itermServer(p):
		return "app"
	}
	return ""
}

// iTermTeam signs iTerm2. Its iTermServer keeps the sessions while the app
// restarts, from a folder outside the app, and then launchd is its parent.
const iTermTeam = "H7V7XYVQ7D"

func itermServer(p process) bool {
	return strings.HasPrefix(filepath.Base(p.exe), "iTermServer-") && p.signer == iTermTeam
}

// opened reports whether the app p is part of was opened by launchd, as the
// Dock, Finder, Spotlight and `open` do. An app's program that a shell started
// runs what that shell gave it: an Electron app, for one, runs scripts as node.
func opened(p process, inspect func(int) (process, bool)) bool {
	app := AppOf(p.exe)
	for range 10 {
		if p.parent <= 1 {
			return true
		}
		q, ok := inspect(p.parent)
		if !ok || AppOf(q.exe) != app {
			return false
		}
		p = q
	}
	return false
}

// realApp reports whether p is an app's own program, signed by the app's
// developer, or part of macOS where nobody else can write. An ad hoc signature
// is anyone's: ocluso's own build, a script made into an app. The programs
// tools keep inside an app (Xcode's git, Python) aren't: they run what they
// are told.
func realApp(p process) bool {
	if !strings.Contains(p.exe, ".app/Contents/MacOS/") || agentName(p) != "" {
		return false
	}
	name := filepath.Base(p.exe)
	if interpreters[strings.ToLower(strings.TrimRight(name, "0123456789."))] || name == "ocluso" {
		return false
	}
	switch p.signer {
	case "":
		return false
	case "apple":
		return strings.HasPrefix(p.exe, "/System/")
	}
	return true
}

// systemFile reports whether path is a program only an administrator could
// have put there: it and its folder belong to root, and nobody else may write
// to either. Tests replace it.
var systemFile = func(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	for _, p := range []string{real, filepath.Dir(real)} {
		fi, err := os.Stat(p)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return false
		}
	}
	return true
}

func agentName(p process) string {
	base := filepath.Base(p.exe)
	if a := named(base); a != "" {
		return a
	}
	if app := AppOf(p.exe); appAgents[app] != "" || Added[app] != "" {
		return firstOf(appAgents[app], Added[app])
	}
	if len(p.argv) == 0 {
		return ""
	}
	// ~/.local/share/claude/versions/2.1.0 runs as "claude".
	if a := named(filepath.Base(p.argv[0])); a != "" {
		return a
	}
	name := strings.TrimRight(base, "0123456789.")
	if !interpreters[name] && !strings.HasPrefix(base, "python") && !strings.HasPrefix(base, "Python") {
		return ""
	}
	for _, s := range p.argv[1:] {
		if s == "-c" || s == "-e" || s == "-m" {
			return ""
		}
		if strings.HasPrefix(s, "-") {
			continue
		}
		for dir, a := range npmAgents {
			if strings.Contains(s, dir) {
				return a
			}
		}
		return named(filepath.Base(s))
	}
	return ""
}

// NameOf is the agent a program is, from its file and the words it was
// started with, or "". The keychain watch names agents so, from the programs
// it saw start; it has no process of its own to look at.
func NameOf(exe string, argv []string) string { return agentName(process{exe: exe, argv: argv}) }

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// FindParent looks for an agent among the programs that started this one. It
// returns nil when there is none or the system doesn't say.
func FindParent() *Parent {
	if ignoreParents() {
		return nil
	}
	return findParent(os.Getppid(), inspect)
}

func findParent(pid int, inspect func(int) (process, bool)) *Parent {
	for range 40 {
		if pid <= 1 {
			return nil
		}
		p, ok := inspect(pid)
		if !ok {
			return nil
		}
		if a := agentName(p); a != "" {
			return &Parent{Agent: a, env: p.env}
		}
		// login, sudo, tmux and screen go on: who started them says who it is.
		if seat(p, inspect) != "" {
			return nil
		}
		pid = p.parent
	}
	return nil
}

// known reports whether name is an agent this package recognises.
func known(name string) bool {
	for _, a := range cliAgents {
		if a == name {
			return true
		}
	}
	for _, a := range Added {
		if a == name {
			return true
		}
	}
	return false
}

// DetectAll is Detect plus a look at the parent processes. A variable can't
// turn one known agent into another: the process that is running decides.
func DetectAll() (bool, string, *Parent) {
	ok, name, claimed := detect(os.Getenv)
	p := FindParent()
	if p != nil && (!ok || claimed || known(name)) {
		return true, p.Agent, p
	}
	return ok, name, p
}

// Above returns the process that started pid and the words pid was started
// with. ok is false when the system doesn't say.
func Above(pid int) (parent int, argv []string, ok bool) {
	p, ok := inspect(pid)
	return p.parent, p.argv, ok
}

package agent

import (
	"os"
	"path/filepath"
	"strings"
)

// Environment variables can be removed (`env -u CLAUDECODE ocluso …`), but a
// command an agent runs is still a child of that agent. Only agents that live
// in a terminal are looked for: an editor or a desktop app also starts the
// terminals people type in. A process that detaches itself from its parents
// is not recognised; see THREAT_MODEL.md.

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
}

// cliAgents maps program names to agents. Case matters: "Claude" is the
// desktop app, whose Terminal panel people use.
var cliAgents = map[string]string{
	"claude": "claude-code", "codex": "codex", "cursor-agent": "cursor", "gemini": "gemini-cli",
	"aider": "aider", "opencode": "opencode", "amp": "amp", "goose": "goose", "qwen": "qwen-code", "crush": "crush",
	"junie": "junie", "cline": "cline",
}

// npmAgents are the same programs started by path inside their npm package.
var npmAgents = map[string]string{
	"/@anthropic-ai/claude-code/": "claude-code", "/@openai/codex/": "codex", "/@google/gemini-cli/": "gemini-cli",
}

var interpreters = map[string]bool{"node": true, "bun": true, "deno": true, "python": true, "python3": true, "sh": true, "bash": true, "zsh": true, "dash": true}

// windows are programs people open terminals in: whoever started them, a
// person types there. On macOS, so is every other program inside an .app.
var windows = map[string]bool{"tmux": true, "screen": true, "zellij": true, "sshd": true, "login": true, "code": true, "cursor": true,
	"gnome-terminal-server": true, "konsole": true, "xterm": true, "kitty": true, "alacritty": true, "wezterm-gui": true, "ghostty": true, "foot": true}

func agentName(p process) string {
	base := filepath.Base(p.exe)
	if a := cliAgents[base]; a != "" {
		return a
	}
	if len(p.argv) == 0 {
		return ""
	}
	// ~/.local/share/claude/versions/2.1.0 runs as "claude".
	if a := cliAgents[filepath.Base(p.argv[0])]; a != "" {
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
		return cliAgents[filepath.Base(s)]
	}
	return ""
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
		name := filepath.Base(p.exe)
		if windows[strings.TrimSuffix(name, ":")] || strings.Contains(p.exe, ".app/Contents/") && !interpreters[strings.ToLower(strings.TrimRight(name, "0123456789."))] {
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
	return false
}

// DetectAll is Detect plus a look at the parent processes. A variable can't
// turn one known agent into another: the process that is running decides.
func DetectAll() (bool, string, *Parent) {
	ok, name := Detect()
	p := FindParent()
	if p != nil && (!ok || known(name)) {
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

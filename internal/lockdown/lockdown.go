// Package lockdown makes ocluso the only way an AI agent can reach a key
// (design: AGENT_LOCKDOWN.md, 19 Dec 2026). It turns on the agent's own
// sandbox with settings the agent really has, so that its commands can't read
// the keychain or ocluso's folder, can't ask to run outside the sandbox, don't
// run at all when the sandbox can't start, and can open no local socket but
// ocluso's. Then it tests that from inside the sandbox instead of trusting the
// settings, and keeps checking them: a loosened setting makes the agent
// "Not locked", and keys marked "only for locked agents" stop for it at once.
//
// Only agents whose sandbox settings were checked against their own docs and
// tried are offered: Claude Code (sandbox.* in settings.json) and Codex (a
// permission profile in config.toml). Nothing here invents a setting name.
package lockdown

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The agents lock down knows, by the names agent detection gives them.
const (
	ClaudeCode = "claude-code"
	Codex      = "codex"
)

// Supported are the agents lock down is offered for.
var Supported = []string{ClaudeCode, Codex}

// Normalize turns what a person types ("claude", "Claude Code") into the
// agent's name, and says whether lock down is offered for it.
func Normalize(name string) (string, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.ReplaceAll(n, " ", "-")
	switch n {
	case "claude", "claude-code", "claudecode":
		return ClaudeCode, true
	case "codex", "codex-cli", "openai-codex":
		return Codex, true
	}
	return n, false
}

// Label is how people know the agent.
func Label(agent string) string {
	switch agent {
	case ClaudeCode:
		return "Claude Code"
	case Codex:
		return "Codex"
	case "cursor":
		return "Cursor"
	case "gemini-cli":
		return "Gemini CLI"
	}
	return agent
}

// Profile is the name of the Codex permission profile lock down writes.
const Profile = "ocluso-locked"

// Env is where things are on this machine. Every path is absolute.
type Env struct {
	Home      string
	ConfigDir string // ocluso's folder
	ClaudeDir string // ~/.claude, or $CLAUDE_CONFIG_DIR
	CodexHome string // ~/.codex, or $CODEX_HOME
	// Sockets are ocluso's sockets besides the probe's: the broker's and the
	// holder's gateway. The agent may open these and nothing else.
	Sockets []string
	// Readable are files and folders in ConfigDir, by name, that ocluso's own
	// shims need inside the sandbox: the list of keys (names and settings,
	// never values), the rules, the shims themselves. The rest of the folder
	// can't be read.
	Readable []string
	// ClaudeManaged is Claude Code's managed settings file ("" = none looked at).
	ClaudeManaged string
	// Tmp are folders a locked Codex may still write to besides its workspace.
	Tmp []string
}

// DefaultEnv is Env for the current user, from the environment.
func DefaultEnv(home, configDir string) Env {
	e := Env{Home: home, ConfigDir: configDir,
		ClaudeDir: filepath.Join(home, ".claude"), CodexHome: filepath.Join(home, ".codex"),
		ClaudeManaged: "/Library/Application Support/ClaudeCode/managed-settings.json"}
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); filepath.IsAbs(d) {
		e.ClaudeDir = d
	}
	if d := os.Getenv("CODEX_HOME"); filepath.IsAbs(d) {
		e.CodexHome = d
	}
	e.Tmp = []string{"/private/tmp"}
	if t, err := filepath.EvalSymlinks(os.TempDir()); err == nil && t != "/private/tmp" && filepath.IsAbs(t) {
		e.Tmp = append(e.Tmp, t)
	}
	return e
}

// ProbeSocket is where `ocluso lockdown test` listens for the probe. It is
// one of ocluso's sockets, open to a locked agent like the broker's.
func (e Env) ProbeSocket() string { return filepath.Join(e.ConfigDir, "lockdown.sock") }

// DecoySocket is a socket ocluso opens during a test that a locked agent
// must not be able to reach.
func (e Env) DecoySocket() string { return filepath.Join(e.ConfigDir, "lockdown-decoy.sock") }

// CanaryFile is a file in ocluso's folder that a locked agent must not read.
func (e Env) CanaryFile() string { return filepath.Join(e.ConfigDir, "lockdown", "canary") }

// Keychains is the folder of the user's keychains.
func (e Env) Keychains() string { return filepath.Join(e.Home, "Library", "Keychains") }

// AllSockets are the sockets a locked agent may open, sorted, the probe's
// among them.
func (e Env) AllSockets() []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append([]string{e.ProbeSocket()}, e.Sockets...) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// readable are the full paths of Readable.
func (e Env) readable() []string {
	var out []string
	for _, n := range e.Readable {
		out = append(out, filepath.Join(e.ConfigDir, n))
	}
	sort.Strings(out)
	return out
}

// SettingsFile is the agent's own settings file that lock down writes.
func (e Env) SettingsFile(agent string) string {
	switch agent {
	case ClaudeCode:
		return filepath.Join(e.ClaudeDir, "settings.json")
	case Codex:
		return filepath.Join(e.CodexHome, "config.toml")
	}
	return ""
}

// Tilde writes p with ~ for the home folder, as people know it.
func (e Env) Tilde(p string) string {
	if e.Home != "" && (p == e.Home || strings.HasPrefix(p, e.Home+"/")) {
		return "~" + p[len(e.Home):]
	}
	return p
}

// expand undoes Tilde, for paths read from a settings file.
func (e Env) expand(p string) string {
	switch {
	case p == "~":
		return e.Home
	case strings.HasPrefix(p, "~/"):
		return filepath.Join(e.Home, p[2:])
	case strings.HasPrefix(p, "//"):
		return filepath.Clean(p[1:])
	}
	return filepath.Clean(p)
}

// under reports whether p is dir or inside it.
func under(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// Costs is what may stop working once the agent is locked, for the sheet.
func Costs(agent string) []string {
	switch agent {
	case ClaudeCode:
		return []string{
			"Commands that need the network, until you allow their hosts in Claude Code (npm install, gh)",
			"docker and other commands Claude Code was told to run outside its sandbox (excluded commands are removed)",
			"MCP servers and hooks keep running outside the sandbox; mcp-run covers their keys",
		}
	case Codex:
		return []string{
			"Commands that need the network, until you allow their hosts in Codex",
			"Writing outside the project and the temporary folders",
			"Commands Codex would have asked to run outside its sandbox: it no longer asks",
		}
	}
	return nil
}

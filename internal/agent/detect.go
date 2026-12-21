// Package agent detects AI coding agents and guards against obvious attempts
// to read token values.
//
// Detection is a heuristic based on environment variables agents set. An
// agent with a shell running as the user can unset them; see THREAT_MODEL.md.
package agent

import (
	"os"
	"regexp"
	"strings"
)

// Markers are environment variables that indicate an agent context, mapped
// to the agent's name. OCLUSO_AGENT is set by `ocluso setup`.
var Markers = []struct{ Env, Agent string }{
	{"OCLUSO_AGENT", ""}, // value is the agent name
	{"CLAUDECODE", "claude-code"},
	{"CLAUDE_CODE_ENTRYPOINT", "claude-code"},
	{"CODEX_SANDBOX", "codex"},
	{"CODEX_SANDBOX_NETWORK_DISABLED", "codex"},
	{"CODEX_CI", "codex"}, // also set on commands approved to run outside the sandbox
	{"CODEX_THREAD_ID", "codex"},
	{"CODEX_MANAGED_BY_NPM", "codex"},
	{"CURSOR_AGENT", "cursor"},
	{"GEMINI_CLI", "gemini-cli"},
	{"AIDER_MODEL", "aider"},
	{"OPENCODE", "opencode"},
	{"AMP_AGENT", "amp"},
	{"GOOSE_TERMINAL", "goose"}, // "1" on the commands goose runs, with AGENT=goose (goose docs: environment-variables)
}

// agentValues are the names the AGENT variable is believed when it says: goose
// sets it on the commands it runs (its docs). Anything else in it is only text.
var agentValues = map[string]string{"goose": "goose"}

// Detect returns (true, agentName) if the current process looks like it was
// started by an AI agent.
func Detect() (bool, string) {
	return DetectEnv(os.Getenv)
}

// DetectEnv is Detect with an injectable getenv.
func DetectEnv(getenv func(string) string) (bool, string) {
	for _, m := range Markers {
		v := getenv(m.Env)
		if v == "" || v == "0" {
			continue
		}
		if m.Agent == "" {
			return true, v
		}
		return true, m.Agent
	}
	if a := agentValues[getenv("AGENT")]; a != "" {
		return true, a
	}
	return false, ""
}

// Known reports whether name is one ocluso gives an agent itself. Others can
// be any text: a variable, or what an MCP client calls itself.
func Known(name string) bool {
	switch name { // connected by `ocluso setup`, and an MCP client that gives no name
	case "claude-desktop", "windsurf", "devin", "vscode", "copilot", "mcp-client", "junie", "zed", "cline":
		return true
	}
	for _, m := range Markers {
		if m.Agent != "" && m.Agent == name {
			return true
		}
	}
	for _, a := range cliAgents {
		if a == name {
			return true
		}
	}
	return false
}

var clientName = regexp.MustCompile(`^mcp:[a-z0-9][a-z0-9-]{0,39}$`)

// Canonical turns what a person calls an agent ("claude", "Claude Code") into
// the name ocluso gives it. ok is false for a name ocluso never gives: a rule
// about it would hold for nobody. A program that only says its own name over
// MCP is mcp:NAME.
func Canonical(name string) (string, bool) {
	n := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), " ", "-")
	if a := cliAgents[n]; a != "" {
		return a, true
	}
	return n, Known(n) || clientName.MatchString(n)
}

// Labels are the names people know the agents by.
var Labels = map[string]string{"claude-code": "Claude Code", "codex": "Codex", "cursor": "Cursor", "claude-desktop": "Claude Desktop", "gemini-cli": "Gemini CLI",
	"windsurf": "Windsurf", "devin": "Devin", "vscode": "VS Code", "copilot": "Copilot", "opencode": "opencode", "junie": "Junie", "zed": "Zed", "cline": "Cline", "amp": "Amp", "goose": "goose"}

// Label is an agent's name for people, or the name itself.
func Label(name string) string {
	if l := Labels[name]; l != "" {
		return l
	}
	return name
}

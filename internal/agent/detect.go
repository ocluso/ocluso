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
	{"COPILOT_CLI", "copilot"},  // on the commands Copilot CLI runs (github/copilot-cli changelog)
	{"COPILOT_AGENT_SESSION_ID", "copilot"},
	{"ANTIGRAVITY_AGENT", "antigravity"}, // on its agent's terminals, not on yours (its extension.js)
}

// grokAgent is "1" on the commands Grok Build runs (xai-org/grok-build,
// util/env.rs). A person can set it to something else, to choose how grok starts.
const grokAgent = "GROK_AGENT"

// sharedMarkers are the names tools agreed on to say which agent they are. The
// first is for agents only; the second can be in a person's own shell for
// another reason, so only a plain name or "1" counts there.
var sharedMarkers = []string{"AI_AGENT", "AGENT"}

// harness is how an AI tool ends AI_AGENT on what its own program starts, as
// opposed to a command its model runs: the Claude app asks gh for its login
// with "claude-desktop_1-5-2_harness", and Claude Code's commands have
// "claude-code_2-1-0_agent". It names no agent, so it counts as much as no
// AI_AGENT at all, which is what a command gets that removes the variable:
// every other marker, and an agent's program above the command, decide as
// they did.
const harness = "harness"

// AllMarkers are every variable Detect reads. The Mac app drops them all for
// the commands it runs (gui/Sources/CLI.swift), being a person's.
func AllMarkers() []string {
	var out []string
	for _, m := range Markers {
		out = append(out, m.Env)
	}
	return append(append(out, grokAgent), sharedMarkers...)
}

// Unnamed is an agent that says it is one, but not which.
const Unnamed = "ai-agent"

// otherNames are what tools and libraries call the agents ocluso knows.
var otherNames = map[string]string{"claude": "claude-code", "gemini": "gemini-cli", "cursor-cli": "cursor", "cursor-agent": "cursor", "github-copilot": "copilot", "github-copilot-cli": "copilot",
	"copilot-cli": "copilot", "grok-build": "grok", "augment-cli": "augment", "auggie": "augment", "kiro-cli": "kiro", "qwen": "qwen-code"}

var plainName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,39}$`)

// sharedName is the agent a shared marker names, or "".
func sharedName(env, v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	switch v {
	case "", "0", "false", "no", "off", "none", "human":
		return ""
	case "1", "true", "yes", "on":
		return Unnamed
	}
	if env == "AI_AGENT" { // "claude-code_2-1-0_agent", "goose/1.9", "Some Tool"
		if i := strings.LastIndex(v, "_"); i > 0 && v[i+1:] == harness {
			return ""
		}
		v = strings.ReplaceAll(v, " ", "-")
		if i := strings.IndexAny(v, "_/@:"); i > 0 {
			v = v[:i]
		}
	}
	if !plainName.MatchString(v) {
		if env == "AI_AGENT" {
			return Unnamed
		}
		return ""
	}
	if n := otherNames[v]; n != "" {
		return n
	}
	return v
}

// Added are the tools the user named (`ocluso agents add`): a program or app,
// and the agent it is.
var Added = map[string]string{}

// Detect returns (true, agentName) if the current process looks like it was
// started by an AI agent.
func Detect() (bool, string) {
	return DetectEnv(os.Getenv)
}

// DetectEnv is Detect with an injectable getenv.
func DetectEnv(getenv func(string) string) (bool, string) {
	ok, name, _ := detect(getenv)
	return ok, name
}

// detect also says whether the name is only what a shared marker claims.
func detect(getenv func(string) string) (ok bool, name string, claimed bool) {
	for _, m := range Markers {
		v := getenv(m.Env)
		if v == "" || v == "0" {
			continue
		}
		if m.Agent == "" {
			return true, v, false
		}
		return true, m.Agent, false
	}
	if getenv(grokAgent) == "1" {
		return true, "grok", false
	}
	for _, env := range sharedMarkers {
		if n := sharedName(env, getenv(env)); n != "" {
			return true, n, true
		}
	}
	return false, "", false
}

// Known reports whether name is one ocluso gives an agent itself. Others can
// be any text: a variable, or what an MCP client calls itself.
func Known(name string) bool {
	switch name { // connected by `ocluso setup`, and an MCP client that gives no name
	case "claude-desktop", "windsurf", "devin", "vscode", "copilot", "mcp-client", "junie", "zed", "cline", Unnamed:
		return true
	}
	for _, m := range Markers {
		if m.Agent != "" && m.Agent == name {
			return true
		}
	}
	return known(name)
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
	if a := otherNames[n]; a != "" {
		return a, true
	}
	return n, Known(n) || clientName.MatchString(n)
}

// Labels are the names people know the agents by.
var Labels = map[string]string{"claude-code": "Claude Code", "codex": "Codex", "cursor": "Cursor", "claude-desktop": "Claude Desktop", "gemini-cli": "Gemini CLI",
	"windsurf": "Windsurf", "devin": "Devin", "vscode": "VS Code", "copilot": "Copilot", "opencode": "opencode", "junie": "Junie", "zed": "Zed", "cline": "Cline", "amp": "Amp", "goose": "goose",
	"grok": "Grok", "antigravity": "Antigravity", "kiro": "Kiro", "augment": "Augment", "qwen-code": "Qwen Code", "crush": "Crush", "aider": "Aider", Unnamed: "An AI tool"}

// Label is an agent's name for people, or the name itself.
func Label(name string) string {
	if l := Labels[name]; l != "" {
		return l
	}
	return name
}

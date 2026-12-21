package agent

import (
	"strings"
	"testing"
)

func envOf(kv ...string) func(string) string {
	return func(k string) string {
		for _, x := range kv {
			if n, v, _ := strings.Cut(x, "="); n == k {
				return v
			}
		}
		return ""
	}
}

func TestDetectMoreAgents(t *testing.T) {
	for env, want := range map[string]string{
		"GROK_AGENT=1": "grok", "GROK_AGENT=reviewer": "", // chosen by a person who starts grok
		"COPILOT_CLI=1": "copilot", "COPILOT_AGENT_SESSION_ID=abc": "copilot", "ANTIGRAVITY_AGENT=1": "antigravity",
		"AI_AGENT=some-new-tool": "some-new-tool", "AI_AGENT=Some Tool": "some-tool", "AI_AGENT=claude-code_2-1-0_agent": "claude-code", "AI_AGENT=github-copilot-cli": "copilot",
		"AI_AGENT=1": Unnamed, "AI_AGENT=\x1b[31m": Unnamed, "AI_AGENT=0": "", "AI_AGENT= ": "",
		"AGENT=goose": "goose", "AGENT=amp": "amp", "AGENT=new-tool": "new-tool", "AGENT=1": Unnamed,
		"AGENT=/tmp/ssh-x/agent.1": "", "AGENT=pid 123": "", "AGENT=false": "", "AGENT=Mozilla/5.0": "",
	} {
		ok, name := DetectEnv(envOf(env))
		if name != want || ok != (want != "") {
			t.Errorf("%q: %v %q, want %q", env, ok, name, want)
		}
	}
	// What an agent sets itself says more than the shared name.
	if _, n := DetectEnv(envOf("AI_AGENT=other", "CLAUDECODE=1")); n != "claude-code" {
		t.Error(n)
	}
}

func TestFindMoreParents(t *testing.T) {
	Added = map[string]string{"mytool": "mytool", "My Helper": "my-helper", "bot.py": "bot"}
	defer func() { Added = map[string]string{} }()
	for exe, want := range map[string]string{
		"/Users/me/.local/bin/grok": "grok", "/opt/homebrew/bin/copilot": "copilot", "/Users/me/.local/bin/agy": "antigravity", "/Users/me/.local/bin/kiro-cli-chat": "kiro",
		"/Users/me/.local/bin/kiro-cli-term": "", // wraps your own shell
		"/Applications/Grok Bot.app/Contents/Frameworks/Grok Bot Helper.app/Contents/MacOS/Grok Bot Helper": "grok",
		"/Applications/Antigravity.app/Contents/MacOS/Electron":                                             "", // an editor: you have terminals there
		"/usr/local/bin/mytool": "mytool", "/usr/local/bin/mytool-1.4.2": "mytool", "/Applications/My Helper.app/Contents/MacOS/x": "my-helper", "/usr/local/bin/other": "",
	} {
		p := findParent(9, func(pid int) (process, bool) {
			if pid == 9 {
				return process{parent: 8, exe: "/bin/zsh", argv: []string{"zsh", "-c", "gh pr list"}}, true
			}
			return process{parent: 1, exe: exe, argv: []string{exe}}, true
		})
		got := ""
		if p != nil {
			got = p.Agent
		}
		if got != want {
			t.Errorf("%s: %q, want %q", exe, got, want)
		}
	}
	if a := agentName(process{exe: "/usr/bin/python3", argv: []string{"python3", "/x/bot.py"}}); a != "bot" {
		t.Errorf("a script the user added: %q", a)
	}
	if !Known("mytool") || Known("nobody") || !Known("grok") {
		t.Error("known")
	}
}

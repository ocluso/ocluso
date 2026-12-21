package cli

import "testing"

func TestStarter(t *testing.T) {
	for want, chains := range map[string][][]string{
		"grokker":   {{"zsh", "grokker", "zsh", "Terminal"}, {"sh", "node", "grokker", "iTerm2"}, {"make", "bash", "grokker"}},
		"My Helper": {{"zsh", "My Helper"}},
		"":          {nil, {"zsh", "Terminal"}, {"zsh", "Visual Studio Code"}, {"npm install", "node", "zsh", "tmux"}, {"make", "terraform", "python", "zsh", "Ghostty"}, {"bash", "Cursor"}, {"bad\x1b[31m"}},
	} {
		for _, c := range chains {
			if got := starter(c); got != want {
				t.Errorf("%q: %q, want %q", c, got, want)
			}
		}
	}
}

func TestYours(t *testing.T) {
	for _, n := range []string{"zsh", "Terminal", "iTerm2", "node", "python3.12", "tmux", "code", "Cursor", "npm", "ssh", "../x", "a\nb", "", "vim", "Claude"} {
		if yours(n) == "" {
			t.Errorf("%q could be marked", n)
		}
	}
	for _, n := range []string{"grokker", "Grok Bot", "my-tool.v2"} {
		if w := yours(n); w != "" {
			t.Errorf("%q: %s", n, w)
		}
	}
	for in, want := range map[string]string{"My Helper": "my-helper", "Grok Bot": "grok-bot", "grok": "grok", "Claude Code": "claude-code", "kiro-cli": "kiro", "!!": ""} {
		if got := agentID(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestInstalled(t *testing.T) {
	for want, argvs := range map[string][][]string{
		"newagent": {{"node", "/opt/homebrew/bin/newagent"}, {"/bin/sh", "/Users/me/.local/bin/newagent", "x"}, {"node", "--no-warnings", "/x/node_modules/newagent/newagent.js"}},
		"":         {{"zsh"}, {"-zsh"}, {"sh", "-c", "/x/bin/newagent"}, {"python3", "script.py"}, {"node", "/Users/me/app/server.js"}},
	} {
		for _, a := range argvs {
			if got := installedTool(a); got != want {
				t.Errorf("%q: %q, want %q", a, got, want)
			}
		}
	}
}

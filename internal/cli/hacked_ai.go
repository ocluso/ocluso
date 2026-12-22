package cli

import (
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/setup"
)

// After a break-in, the logins of AI tools need ending too: they open the
// user's account at the AI company, and ocluso holds none of them. Each page
// and what it does is from the company's own help.
var aiSessionEnds = []struct{ tool, name, end string }{
	// https://support.claude.com/en/articles/10310342, and
	// https://platform.claude.com/docs/en/manage-claude/api-keys
	{loginClaude, "Claude Code", "claude.ai/settings/account, Log out of all devices. That ends Claude Code's logins on every computer too, but not API keys: delete those at platform.claude.com/settings/keys"},
	// https://help.openai.com/en/articles/20001257; codex-rs/login/src/auth/revoke.rs
	{loginCodex, "Codex", "in ChatGPT, Settings > Security and login > Active sessions > Log out all. OpenAI says that list leaves out Codex CLI logins: run codex logout on each computer you use it on, which also asks OpenAI to cancel the login"},
	// https://support.google.com/accounts/answer/13533235
	{loginGemini, "Gemini CLI", "myaccount.google.com/linkedapps, Access to your Google Account: remove the access you gave Gemini CLI"},
	{"opencode", "opencode", "opencode auth logout, which signs out only this computer. Its logins are to other services, such as Anthropic, OpenAI or GitHub: end them there too"},
}

type aiSession struct {
	Tool string `json:"tool"`
	Name string `json:"name"`
	End  string `json:"end"`            // where and how to end its logins
	File string `json:"file,omitempty"` // its login lay in this file, in plain text
}

// aiSessions are the AI tools on this computer: set up, or with a login in a
// file. A login found is only counted, never shown.
func aiSessions() []aiSession {
	out := []aiSession{} // a list in JSON, also when empty
	found := setup.Detected(setup.Options{Home: config.Home()})
	files := map[string]string{}
	for _, l := range aiLogins() {
		if files[l.tool] == "" && len(l.values()) > 0 {
			files[l.tool] = tilde(l.path)
		}
	}
	known := map[string]bool{}
	for _, s := range aiSessionEnds {
		known[s.tool] = true
		if found[s.tool] || files[s.tool] != "" {
			out = append(out, aiSession{s.tool, s.name, s.end, files[s.tool]})
		}
	}
	for _, l := range aiLogins() { // one ocluso knows the file of, but not the page
		if !known[l.tool] && files[l.tool] != "" {
			known[l.tool] = true
			out = append(out, aiSession{l.tool, l.name, "sign out in " + l.name + ", and end its login at the service it signed in to", files[l.tool]})
		}
	}
	return out
}

func (a *App) printAISessions(list []aiSession) {
	if len(list) == 0 {
		return
	}
	a.printf("\nAI tools on this computer. Their logins can be taken like keys, and ocluso doesn't hold them. End them at the source:\n")
	for _, s := range list {
		a.printf("  %s: %s\n", s.Name, s.End)
		if s.File != "" {
			a.printf("    Its login lay in plain text in %s, the easiest to take.\n", printable(s.File))
		}
	}
}

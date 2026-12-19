package cli

import (
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/dialog"
)

// shellRules are the refusals of the shell functions in agent shells
// (internal/setup/templates.go), by the guard rule that refuses the same in a
// hook, with the program they stand in for.
var shellRules = map[string]string{
	"keychain-cli":  "security",
	"keychain-dump": "security",
	"1password-cli": "op",
	"secret-tool":   "secret-tool",
}

// cmdRefused is run by security(), op() and secret-tool() in an agent's shell
// when they refuse. It writes a denied entry, which becomes a "refused" alert
// as a hook's would. It takes the rule's name and nothing else: the words of
// the command may hold a value. It never fails, so the refusal is never in
// doubt, and it does no more than the hook does.
func (a *App) cmdRefused(in []string) error {
	if len(in) != 1 {
		return nil
	}
	rule := dialog.Clean(in[0], 40)
	program, ok := shellRules[rule]
	if !ok {
		return nil
	}
	a.audit(audit.Entry{Event: "denied", Via: "shell", Command: program, Result: "guard: " + rule + " (shell function)"})
	return nil
}

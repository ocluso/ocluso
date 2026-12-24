package cli

import (
	"fmt"
	"os"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// Commands that make ocluso less careful: lower a level, let agents or other
// programs have keys, delete one, show or send a value, switch alerts off,
// take a guard away. AI agents may not run them (refuseAgent). An agent that
// removes its variables and gets away from its own process (nohup and quit,
// launchd, at, a tmux or screen of its own) no longer looks like one; but
// neither does it look like a person.
//
// So these commands also look at who is behind them (agent.Who). A person's
// place passes without a question: an app signed by its developer (Terminal,
// iTerm2, the Ocluso app, Raycast), an SSH session, a terminal on Linux. What
// can't be traced to one asks for Touch ID once, where this Mac has it, and
// is refused where it hasn't. Making things stricter is never asked about.

// loosen guards a command that makes ocluso less careful.
func (a *App) loosen(what string) error {
	if err := a.refuseAgent(what); err != nil {
		return err
	}
	if a.personSeen {
		return nil
	}
	b := a.who()
	switch {
	case b.Seen():
		a.personSeen = true
		return nil
	case b.By == agent.ByAgent:
		a.Agent, a.AgentName = true, b.Name
		return a.refuseAgent(what)
	case b.By == agent.ByMux && sshVars():
		// tmux or screen in an SSH session: only the variables say so, as
		// before. What may be done over SSH is up to the SSH rules.
		a.personSeen = true
		return nil
	}
	why := fmt.Sprintf("it came from %s, so ocluso can't see that you started it", b.Says())
	if err := touchHereFn(); err == nil {
		if err = askWhoFn(a, what, "it came from "+b.Says()); err == nil {
			a.personSeen, a.personAsked = true, true
			a.audit(audit.Entry{Event: "edit", Via: "touch-id", Command: cmdline(), Result: "approved " + what + ": " + why})
			return nil
		}
		return a.refuseUnseen(what, why, "Touch ID: "+lowerFirst(err.Error()))
	}
	return a.refuseUnseen(what, why, "")
}

// lookWho is agent.Who. Unit tests are a person's, whoever runs them.
var lookWho = agent.Who

// loosenAsks is loosen for a command that asks for Touch ID by itself, if
// asks: that question is the one, where Touch ID can ask it.
func (a *App) loosenAsks(what string, asks bool) error {
	if !asks || a.personSeen {
		return a.loosen(what)
	}
	if err := a.refuseAgent(what); err != nil {
		return err
	}
	if b := a.who(); !b.Seen() && b.By != agent.ByAgent && touchHereFn() == nil {
		a.personSeen = true // Touch ID asks next, with the command in its window
		return nil
	}
	return a.loosen(what)
}

// who is agent.Who, once per command.
func (a *App) who() agent.Behind {
	if a.behind == nil {
		b := lookWho()
		a.behind = &b
	}
	return *a.behind
}

func sshVars() bool { return os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_CLIENT") != "" }

// touchHereFn and askWhoFn are touchHere and askPerson; tests replace them.
var (
	touchHereFn = touchHere
	askWhoFn    = askPerson
)

// askPerson asks the person, once, whether the command is theirs.
func askPerson(a *App, what, why string) error {
	b, err := a.touch()
	if err != nil {
		return err
	}
	cmd, _, _ := a.promptParts(80)
	q := &touchid.Ask{Who: "A program ocluso can't trace to you", Title: "Allow " + what + "?", Command: cmd}
	// It completes the system's sentence "ocluso-touch-id is trying to …".
	_, _, _, err = b.OpenAll(nil, what, "allow "+what+". "+upperFirst(why), q)
	return err
}

// refuseUnseen refuses, logs it and tells the user: something tried to make
// ocluso less careful from where nobody can be seen.
func (a *App) refuseUnseen(what, why, asked string) error {
	a.audit(audit.Entry{Event: "denied", Via: "cli", Command: cmdline(), Result: what + " refused: " + why})
	// Once an hour for the same command: a program that keeps trying is one alert.
	tellOnce("unseen|"+cmdline(), time.Hour, alerts.Item{Kind: "protection", Command: printable(cmdline()),
		Why: "A program ocluso can't trace to you tried " + what + ": " + why + ". It was refused."})
	msg := fmt.Sprintf("ocluso: %s needs you: %s.", what, why)
	if asked != "" {
		msg += " (" + asked + ")"
	}
	return exitError{exitErr, msg + "\n  Run it yourself in a terminal window, or in the Ocluso app."}
}

// alreadyAsked says whether this command asked the person with Touch ID
// already, so that it doesn't ask twice for the same thing.
func (a *App) alreadyAsked() bool { return a.personAsked }

// refuseOrLoosen is loosen when the command makes ocluso less careful, and
// refuseAgent when it doesn't.
func (a *App) refuseOrLoosen(loosens bool, what string) error {
	if loosens {
		return a.loosen(what)
	}
	return a.refuseAgent(what)
}

// guardSetup: setup adds guards, teardown takes them away.
func (a *App) guardSetup(isSetup bool) error {
	if isSetup {
		return a.refuseAgent("changing shell/agent configuration")
	}
	return a.loosen("taking ocluso's guards away (teardown)")
}

// looseEdits are the options of `ocluso edit` that let more programs or agents
// have a key, ask less, or send it somewhere else. The others only make a key
// stricter or say something about it.
var looseEdits = []string{"agents", "no-locked-agents", "no-stand-in", "no-short-lived", "no-touch-id", "every", "no-record-hosts", "no-ask-new-hosts", "allow-host",
	"for", "env", "command-env", "only", "elsewhere", "from", "field", "keep-in", "provider",
	"check-cmd", "check-url", "check-header", "with", "api-url", "base-url", "ca-file", "header"}

func editLoosens(p *args) bool {
	for _, o := range looseEdits {
		if p.has(o) {
			return true
		}
	}
	return false
}

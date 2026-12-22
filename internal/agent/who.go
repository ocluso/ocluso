package agent

import (
	"os"
	"path/filepath"
	"strings"
)

// Who is behind a command, as far as the programs that started it show. The
// commands that make ocluso less careful ask it: an agent that removes its
// variables and gets away from its own process (nohup and quitting, launchd,
// at, a tmux or screen of its own) is no longer seen as an agent, but neither
// is it seen as a person.
//
// It goes up to the first place a person sits (an app signed by its developer
// or part of macOS, an SSH session, a terminal the system installed) or an
// agent. Ending at the system instead (launchd, cron, a program whose parent
// quit) means nobody can be seen. A multiplexer on the way means anyone who
// reaches its socket may have typed it.
//
// What it can't tell: an app that runs what it is given, such as Terminal
// opening a .command file or an osascript `do script`. Those look like a
// person in a terminal. See THREAT_MODEL.md.

// The kinds of Behind.
const (
	ByAgent    = "agent"    // an AI agent's program
	ByApp      = "app"      // an app signed by its developer, or part of macOS: Terminal, the Ocluso app, Raycast
	ByTerminal = "terminal" // a terminal program the system installed (Linux)
	BySSH      = "ssh"      // an SSH session
	ByMux      = "mux"      // tmux, screen or zellij
	ByNobody   = "nobody"   // the system: launchd, cron, or a program that cut itself loose
)

// Behind says who is behind a command.
type Behind struct {
	By   string `json:"by"`
	Name string `json:"name,omitempty"` // the agent, app, program or multiplexer
}

// Seen reports whether a person's place was found, with nothing on the way
// that others can type into.
func (b Behind) Seen() bool { return b.By == ByApp || b.By == ByTerminal || b.By == BySSH }

// Says is b for people: "tmux", "launchd or a program that quit".
func (b Behind) Says() string {
	switch b.By {
	case ByMux:
		return b.Name + ", which any program can type into"
	case ByNobody:
		return "launchd, cron, or a program that started it and quit"
	case ByAgent:
		return Label(b.Name)
	}
	return firstOf(b.Name, b.By)
}

// Who looks at the programs that started this one.
func Who() Behind {
	if b, ok := testWho(); ok {
		return b
	}
	if ignoreParents() {
		return Behind{By: ByTerminal, Name: "tests"}
	}
	return behind(os.Getppid(), inspect)
}

func behind(pid int, inspect func(int) (process, bool)) Behind {
	mux := ""
	for range 40 {
		if pid <= 1 {
			break
		}
		p, ok := inspect(pid)
		if !ok {
			break
		}
		if a := agentName(p); a != "" {
			return Behind{By: ByAgent, Name: a}
		}
		name := strings.TrimSuffix(filepath.Base(p.exe), ":")
		if muxes[name] {
			mux = firstOf(mux, strings.ToLower(name))
		} else if s := seat(p, inspect); s != "" {
			if mux != "" {
				return Behind{By: ByMux, Name: mux}
			}
			if s == "app" {
				return Behind{By: ByApp, Name: firstOf(AppOf(p.exe), "iTerm2")}
			}
			return Behind{By: s, Name: name}
		}
		pid = p.parent
	}
	if mux != "" {
		return Behind{By: ByMux, Name: mux}
	}
	return Behind{By: ByNobody}
}

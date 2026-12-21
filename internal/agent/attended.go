package agent

import (
	"os"
	"path/filepath"
	"strings"
)

// Attended reports whether a person's window is behind this program: it, or a
// program that led to it, has a terminal, or one of those programs is an app
// with windows or an SSH session. Without, launchd, cron or a program that cut
// itself loose started it, and nobody is at the Mac for it.
//
// It says how the command was started, not whether somebody is looking: an app
// that does something on its own counts as attended, and so does a terminal
// left open. A program that wants to pass for attended can open a terminal for
// itself. What can't be seen counts as not attended.
func Attended() bool { return attended(os.Getpid(), inspect) }

func attended(pid int, inspect func(int) (process, bool)) bool {
	for range 40 {
		if pid <= 1 {
			return false
		}
		p, ok := inspect(pid)
		if !ok {
			return false
		}
		if p.tty || window(p) {
			return true
		}
		pid = p.parent
	}
	return false
}

// window reports whether p is an app or a session that people sit in. Tools
// that only live inside an app's folder aren't: Python, git from Xcode, an
// agent's own program, ocluso.
func window(p process) bool {
	name := strings.TrimSuffix(filepath.Base(p.exe), ":")
	if windows[name] || name == "sshd-session" {
		return true
	}
	return strings.Contains(p.exe, ".app/Contents/MacOS/") && !interpreters[strings.ToLower(strings.TrimRight(name, "0123456789."))] &&
		agentName(p) == "" && name != "ocluso"
}

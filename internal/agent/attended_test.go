package agent

import (
	"strings"
	"testing"
)

func TestAttended(t *testing.T) {
	// 100 is the command; each process's parent is the next one, up to 1.
	chain := func(ps ...process) func(int) (process, bool) {
		return func(pid int) (process, bool) {
			i := pid - 100
			if i < 0 || i >= len(ps) {
				return process{}, false
			}
			p := ps[i]
			p.parent = pid + 1
			if i == len(ps)-1 {
				p.parent = 1
			}
			return p, true
		}
	}
	exe := func(s string) process { return process{exe: s, argv: []string{s}} }
	tty := func(s string) process { return process{exe: s, argv: []string{s}, tty: true} }
	app := func(s string) process { return process{exe: s, argv: []string{s}, signer: "TEAM123456"} }
	root := func(s string) process { return process{exe: s, other: true} }
	sh := exe("/bin/sh")
	defer stubSystemFiles()()
	for _, c := range []struct {
		what string
		ps   []process
		want bool
	}{
		{"launchd job", []process{exe("/usr/local/bin/ocluso"), sh}, false},
		{"cron", []process{exe("/usr/local/bin/ocluso"), sh, exe("/usr/sbin/cron"), exe("cron")}, false},
		{"a terminal", []process{tty("/usr/local/bin/ocluso"), tty("/bin/zsh"), tty("login"), app("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")}, true},
		{"output piped, terminal above", []process{exe("/usr/local/bin/ocluso"), exe("/bin/zsh"), tty("/opt/homebrew/bin/claude")}, true},
		{"nohup, terminal gone", []process{exe("/usr/local/bin/ocluso"), exe("/bin/zsh")}, false},
		{"an app", []process{exe("/usr/local/bin/ocluso"), sh, app("/Applications/Raycast.app/Contents/MacOS/Raycast")}, true},
		{"an app made up of a folder", []process{exe("/usr/local/bin/ocluso"), sh, exe("/tmp/Fake.app/Contents/MacOS/Fake")}, false},
		{"an agent in its app", []process{exe("/usr/local/bin/ocluso"), exe("/bin/zsh"), exe("/Users/me/Library/Application Support/Claude/claude-code/2.1/claude.app/Contents/MacOS/claude"), app("/Applications/Claude.app/Contents/MacOS/Claude")}, true},
		{"the same agent from launchd", []process{exe("/usr/local/bin/ocluso"), exe("/bin/zsh"), exe("/Users/me/Library/Application Support/Claude/claude-code/2.1/claude.app/Contents/MacOS/claude")}, false},
		{"Python from cron, which lives in an app", []process{exe("/usr/local/bin/ocluso"), exe("/opt/homebrew/Cellar/python@3.12/3.12.1/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python"), sh}, false},
		{"Xcode's git from cron", []process{exe("/Applications/Ocluso.app/Contents/Resources/ocluso"), exe("/Applications/Xcode.app/Contents/Developer/usr/bin/git"), sh}, false},
		{"SSH without a terminal", []process{exe("/usr/local/bin/ocluso"), sh, root("sshd-session")}, true},
		{"a program called sshd", []process{exe("/usr/local/bin/ocluso"), sh, exe("/tmp/sshd")}, false},
		{"an editor on Linux", []process{exe("/usr/local/bin/ocluso"), exe("/usr/share/code/code")}, true},
	} {
		if got := attended(100, chain(c.ps...)); got != c.want {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
	// What can't be seen isn't attended.
	if attended(100, func(int) (process, bool) { return process{}, false }) {
		t.Error("a process that can't be seen counts as attended")
	}
}

func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{"claude": "claude-code", "Claude Code": "claude-code", "codex": "codex", "cursor-agent": "cursor", "gemini": "gemini-cli", "copilot": "copilot", "mcp:my-tool": "mcp:my-tool"} {
		if got, ok := Canonical(in); !ok || got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "robots", "codx", "mcp:", "mcp:My Tool!", "agents", "people", "ssh", "nobody"} {
		if got, ok := Canonical(in); ok {
			t.Errorf("%q is an agent: %q", in, got)
		}
	}
	for n := range Labels {
		if !Known(n) {
			t.Errorf("%s has a label and isn't known", n)
		}
	}
}

// stubSystemFiles makes programs in /usr, /bin and /System count as the
// system's, and returns what undoes it.
func stubSystemFiles() func() {
	was := systemFile
	systemFile = func(p string) bool {
		return strings.HasPrefix(p, "/usr/") || strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, "/System/")
	}
	return func() { systemFile = was }
}

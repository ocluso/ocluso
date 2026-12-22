package agent

import "testing"

// Each way a program could reach ocluso, as the process table shows it. The
// command is 100; each process's parent is the next one, the last one's is 1
// (launchd), unless it says otherwise.
func TestWho(t *testing.T) {
	defer stubSystemFiles()()
	table := func(ps ...process) func(int) (process, bool) {
		return func(pid int) (process, bool) {
			i := pid - 100
			if i < 0 || i >= len(ps) {
				return process{}, false
			}
			p := ps[i]
			if p.parent == 0 {
				p.parent = pid + 1
				if i == len(ps)-1 {
					p.parent = 1
				}
			}
			return p, true
		}
	}
	exe := func(s string, argv ...string) process { return process{exe: s, argv: append([]string{s}, argv...)} }
	signed := func(s, by string) process { return process{exe: s, argv: []string{s}, signer: by} }
	root := func(s string) process { return process{exe: s, other: true} }
	zsh, sh := exe("/bin/zsh"), exe("/bin/sh", "-c", "ocluso rm KEY")
	claude := exe("/Users/me/.local/bin/claude")
	terminal := signed("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "apple")
	iterm := signed("/Applications/iTerm.app/Contents/MacOS/iTermServer-3.5.10", "H7V7XYVQ7D")
	app := signed("/Applications/Ocluso.app/Contents/MacOS/Ocluso", "TEAM123456")
	fake := exe("/Users/me/x/Fake.app/Contents/MacOS/Fake")
	for _, c := range []struct {
		what string
		ps   []process
		want Behind
	}{
		// What a person does.
		{"Terminal", []process{zsh, root("login"), terminal}, Behind{ByApp, "Terminal"}},
		{"iTerm2", []process{zsh, root("login"), iterm}, Behind{ByApp, "iTerm"}},
		{"iTerm2's server, after the app restarted", []process{zsh, root("login"), signed("/Users/me/Library/Application Support/iTerm2/iTermServer-3.7.10", "H7V7XYVQ7D")}, Behind{ByApp, "iTerm2"}},
		{"a program called iTermServer", []process{zsh, root("login"), exe("/tmp/iTermServer-3.7.10")}, Behind{ByNobody, ""}},
		{"the Ocluso app", []process{app}, Behind{ByApp, "Ocluso"}},
		{"Raycast", []process{sh, signed("/Applications/Raycast.app/Contents/MacOS/Raycast", "SY64MV22J9")}, Behind{ByApp, "Raycast"}},
		{"VS Code's terminal", []process{zsh, signed("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", "UBF8T346G9")}, Behind{ByApp, "Visual Studio Code"}},
		{"SSH", []process{zsh, root("sshd-session"), root("sshd")}, Behind{BySSH, "sshd-session"}},
		{"a terminal on Linux", []process{exe("/bin/bash"), exe("/usr/libexec/gnome-terminal-server")}, Behind{ByTerminal, "gnome-terminal-server"}},
		// An agent, with its variables or without (env -i).
		{"env -i from the agent's shell", []process{sh, zsh, claude, terminal}, Behind{ByAgent, "claude-code"}},
		{"its own login", []process{zsh, root("login"), sh, claude}, Behind{ByAgent, "claude-code"}},
		{"a fake app it started", []process{fake, zsh, claude}, Behind{ByAgent, "claude-code"}},
		{"screen -D -m, which stays its child", []process{sh, exe("/usr/bin/screen", "-D", "-m"), zsh, claude}, Behind{ByAgent, "claude-code"}},
		// Cut loose: what ocluso can't see.
		{"nohup, and the shell quit", []process{sh}, Behind{ByNobody, ""}},
		{"a LaunchAgent, or launchctl submit", []process{}, Behind{ByNobody, ""}},
		{"at, through atrun", []process{sh, root("atrun")}, Behind{ByNobody, ""}},
		{"cron", []process{sh, root("cron")}, Behind{ByNobody, ""}},
		{"a fake app opened with open", []process{fake}, Behind{ByNobody, ""}},
		{"setsid on Linux", []process{sh}, Behind{ByNobody, ""}},
		{"what can't be read", nil, Behind{ByNobody, ""}},
		{"tmux, its server cut loose", []process{zsh, exe("/opt/homebrew/bin/tmux", "new", "-d")}, Behind{ByMux, "tmux"}},
		{"screen -dm", []process{sh, exe("/usr/bin/screen", "-dmS", "x")}, Behind{ByMux, "screen"}},
		{"screen still attached in Terminal", []process{zsh, exe("/usr/bin/screen"), exe("/usr/bin/screen"), zsh, root("login"), terminal}, Behind{ByMux, "screen"}},
		{"tmux over SSH", []process{zsh, exe("/opt/homebrew/bin/tmux")}, Behind{ByMux, "tmux"}},
		{"Electron run as node by the agent", []process{sh, signed("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "UBF8T346G9"), zsh, claude}, Behind{ByAgent, "claude-code"}},
		{"Electron run as node, and the agent quit", []process{sh, signed("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "UBF8T346G9"), zsh}, Behind{ByNobody, ""}},
		// Not told apart: an app that runs what it is given, opened as apps are.
		{"open -a Terminal x.command, osascript do script", []process{exe("/bin/zsh", "/tmp/x.command"), zsh, root("login"), terminal}, Behind{ByApp, "Terminal"}},
	} {
		if got := behind(100, table(c.ps...)); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.what, got, c.want)
		}
		if got := behind(100, table(c.ps...)); got.Seen() != (c.want.By == ByApp || c.want.By == ByTerminal || c.want.By == BySSH) {
			t.Errorf("%s: seen %v", c.what, got.Seen())
		}
	}
}

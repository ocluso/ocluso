package agent

import "testing"

// table is a made-up process table. Process 1 is launchd.
func table(ps map[int]process) procs {
	ps[1] = process{exe: "/sbin/launchd"}
	return procs{
		inspect: func(pid int) (process, bool) { p, ok := ps[pid]; return p, ok },
		all: func(string) (out []int) {
			for pid := range ps {
				out = append(out, pid)
			}
			return out
		},
	}
}

func noEnv(string) string { return "" }

const conn = "SSH_CONNECTION=192.0.2.7 50122 192.0.2.1 22"

func TestRemoteDesktopIsLocal(t *testing.T) {
	ps := table(map[int]process{
		10: {parent: 1, exe: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"},
		11: {parent: 10, exe: "login"},
		12: {parent: 11, exe: "/bin/zsh"},
		13: {parent: 12, exe: "/opt/homebrew/bin/gh"},
	})
	if w := ps.where(13, noEnv); w.SSH || w.Mux != "" {
		t.Fatalf("desktop: %+v", w)
	}
}

func TestRemoteSSHSession(t *testing.T) {
	ps := table(map[int]process{
		20: {parent: 1, exe: "sshd"},          // root's: only its name shows
		21: {parent: 20, exe: "sshd-session"}, // the privileged half
		22: {parent: 21, exe: "/usr/libexec/sshd-session"},
		23: {parent: 22, exe: "/bin/zsh", env: []string{conn}},
		24: {parent: 23, exe: "/usr/bin/env"}, // env -u SSH_CONNECTION gh
		25: {parent: 24, exe: "/opt/homebrew/bin/gh"},
	})
	w := ps.where(25, noEnv)
	if !w.SSH || w.How != "ssh" || w.Addr != "192.0.2.7" {
		t.Fatalf("ssh: %+v", w)
	}
	// Linux, before sshd-session: "sshd: me@pts/0".
	ps = table(map[int]process{30: {parent: 1, exe: "/usr/sbin/sshd"}, 31: {parent: 30, exe: "sshd:"}, 32: {parent: 31, exe: "/bin/bash"}})
	if w := ps.where(32, noEnv); !w.SSH || w.Addr != "" {
		t.Fatalf("linux sshd: %+v", w)
	}
}

// A desktop app started over SSH is that session's, and so is a program in an
// .app folder run there.
func TestRemoteAppOverSSH(t *testing.T) {
	ps := table(map[int]process{
		40: {parent: 1, exe: "sshd-session"},
		41: {parent: 40, exe: "/bin/zsh"},
		42: {parent: 41, exe: "/Applications/Some.app/Contents/MacOS/Some"},
		43: {parent: 42, exe: "/opt/homebrew/bin/gh"},
	})
	if w := ps.where(43, noEnv); !w.SSH {
		t.Fatalf(".app over ssh: %+v", w)
	}
}

func TestRemoteMosh(t *testing.T) {
	ps := table(map[int]process{50: {parent: 1, exe: "/opt/homebrew/bin/mosh-server"}, 51: {parent: 50, exe: "/bin/zsh"}})
	if w := ps.where(51, noEnv); !w.SSH || w.How != "mosh" {
		t.Fatalf("mosh: %+v", w)
	}
}

// The variables alone count, but only ever to say SSH.
func TestRemoteVariables(t *testing.T) {
	desk := table(map[int]process{
		10: {parent: 1, exe: "/Applications/iTerm.app/Contents/MacOS/iTerm2"},
		12: {parent: 10, exe: "/bin/zsh"},
	})
	env := func(k string) string {
		if k == "SSH_CONNECTION" {
			return "198.51.100.3 4000 192.0.2.1 22"
		}
		return ""
	}
	if w := desk.where(12, env); !w.SSH || w.How != "the variables" || w.Addr != "198.51.100.3" {
		t.Fatalf("variables, desktop tree: %+v", w)
	}
	// Cut loose from a session that is gone, started with them.
	gone := table(map[int]process{60: {parent: 1, exe: "/usr/bin/nohup", env: []string{"SSH_CLIENT=192.0.2.9 4000 22"}}, 61: {parent: 60, exe: "/bin/sh"}})
	if w := gone.where(61, noEnv); !w.SSH || w.Addr != "192.0.2.9" {
		t.Fatalf("nohup from ssh: %+v", w)
	}
	if w := desk.where(12, func(string) string { return "" }); w.SSH {
		t.Fatalf("no variables, desktop: %+v", w)
	}
	if w := desk.where(12, func(k string) string { return map[string]string{"SSH_CONNECTION": "not an address"}[k] }); !w.SSH || w.Addr != "" {
		t.Fatalf("a made-up value still says SSH, but is no address: %+v", w)
	}
}

func TestRemoteTmux(t *testing.T) {
	base := func() map[int]process {
		return map[int]process{
			// Started from Terminal, then the server went on by itself.
			70: {parent: 1, exe: "/opt/homebrew/bin/tmux", argv: []string{"tmux", "new", "-s", "work"}},
			71: {parent: 70, exe: "/bin/zsh"},
			72: {parent: 71, exe: "/opt/homebrew/bin/gh"},
			// The client at the Mac.
			80: {parent: 1, exe: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"},
			81: {parent: 80, exe: "/bin/zsh"},
			82: {parent: 81, exe: "/opt/homebrew/bin/tmux", argv: []string{"tmux", "attach"}},
		}
	}
	m := base()
	if w := table(m).where(72, noEnv); w.SSH || w.Mux != "tmux" {
		t.Fatalf("tmux at the Mac only: %+v", w)
	}
	// Attached over SSH too: it can't tell which client typed, so it is SSH.
	m[90] = process{parent: 1, exe: "sshd-session"}
	m[91] = process{parent: 90, exe: "/bin/zsh", env: []string{conn}}
	m[92] = process{parent: 91, exe: "/opt/homebrew/bin/tmux", argv: []string{"tmux", "a", "-t", "work"}}
	w := table(m).where(72, noEnv)
	if !w.SSH || w.How != "tmux attached over ssh" || w.Addr != "192.0.2.7" {
		t.Fatalf("tmux attached over ssh: %+v", w)
	}
	// A client of another tmux server (-L other) says nothing about this one.
	m[92] = process{parent: 91, exe: "/opt/homebrew/bin/tmux", argv: []string{"tmux", "-L", "other", "attach"}}
	if w := table(m).where(72, noEnv); w.SSH {
		t.Fatalf("other server's client: %+v", w)
	}
	// The server's own variables are from whoever started it, long ago.
	m = base()
	m[70] = process{parent: 1, exe: "/opt/homebrew/bin/tmux", env: []string{conn}}
	if w := table(m).where(72, noEnv); w.SSH {
		t.Fatalf("server started over ssh, used at the Mac: %+v", w)
	}
	// A window opened while SSH was attached was started with its variables.
	m[71] = process{parent: 70, exe: "/bin/zsh", env: []string{conn}}
	if w := table(m).where(72, noEnv); !w.SSH || w.How != "the variables" {
		t.Fatalf("window from the ssh client: %+v", w)
	}
	// tmux run inside the SSH session, attached there: the tree says so.
	m = map[int]process{90: {parent: 1, exe: "sshd-session"}, 91: {parent: 90, exe: "/bin/zsh"}, 92: {parent: 91, exe: "tmux"}, 93: {parent: 92, exe: "/bin/zsh"}}
	if w := table(m).where(93, noEnv); !w.SSH {
		t.Fatalf("tmux still under sshd: %+v", w)
	}
}

func TestRemoteScreen(t *testing.T) {
	m := map[int]process{
		70: {parent: 1, exe: "/usr/bin/screen", argv: []string{"SCREEN"}},
		71: {parent: 70, exe: "/bin/bash"},
		90: {parent: 1, exe: "/usr/sbin/sshd"},
		91: {parent: 90, exe: "/bin/bash"},
		92: {parent: 91, exe: "/usr/bin/screen", argv: []string{"screen", "-r"}},
	}
	if w := table(m).where(71, noEnv); !w.SSH || w.How != "screen attached over ssh" {
		t.Fatalf("screen -r over ssh: %+v", w)
	}
}

// What can't be seen is not SSH: the walk ends.
func TestRemoteUnseen(t *testing.T) {
	ps := table(map[int]process{12: {parent: 99, exe: "/bin/zsh"}})
	if w := ps.where(12, noEnv); w.SSH {
		t.Fatalf("unseen parent: %+v", w)
	}
}

func TestMuxSocket(t *testing.T) {
	for argv, want := range map[string]string{"tmux": "", "tmux -L work a": "-Lwork", "tmux -Lwork": "-Lwork", "tmux -S /tmp/s new": "-S/tmp/s", "tmux new -s x": ""} {
		if got := muxSocket(splitWords(argv)); got != want {
			t.Errorf("%s: %q, want %q", argv, got, want)
		}
	}
}

func splitWords(s string) (out []string) {
	w := ""
	for _, r := range s + " " {
		if r == ' ' {
			if w != "" {
				out = append(out, w)
			}
			w = ""
			continue
		}
		w += string(r)
	}
	return out
}

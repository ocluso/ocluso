package agent

import (
	"net"
	"os"
	"path/filepath"
	"strings"
)

// Where a command was typed: at the Mac, or in a session that came in over
// SSH. The processes decide: SSH_CONNECTION can be unset, but a command typed
// in an SSH session is still a child of sshd. The variables can only add to
// that: when they say SSH, it counts as SSH, even if the processes don't.
//
// The whole way up is looked at, not only up to the app a person sits in: a
// program run over SSH can be inside an .app, and an app started from an SSH
// session is still that session's.
//
// What isn't seen: a program started over SSH that cuts itself loose (it waits
// until the session is gone and has no SSH variables left, or installs a
// launchd job), or that asks a desktop app to run something for it (open -a
// Terminal, osascript). Those count as at the Mac. Screen Sharing is the Mac's
// own screen.

// Where says how a command came in.
type Where struct {
	SSH bool `json:"ssh"`
	// How: "ssh", "mosh", "Tailscale SSH", "tmux attached over ssh", or
	// "the variables" when only SSH_CONNECTION or SSH_CLIENT say so.
	How string `json:"how,omitempty"`
	// Addr is the client's address from SSH_CONNECTION, if any process on the
	// way was started with it. It is for people to read, never to trust: a
	// program can set it to anything.
	Addr string `json:"addr,omitempty"`
	// Mux: the way up ended at tmux or screen, which kept running on its own,
	// and no client attached over SSH was found.
	Mux string `json:"mux,omitempty"`
}

// sshServers are the programs that start sessions for people who logged in
// from elsewhere.
var sshServers = map[string]string{"sshd": "ssh", "sshd-session": "ssh", "sshd-auth": "ssh", "dropbear": "ssh", "mosh-server": "mosh", "tailscaled": "Tailscale SSH"}

func sshServer(name string) string {
	if s := sshServers[name]; s != "" {
		return s
	}
	if strings.HasPrefix(name, "sshd-") || strings.HasPrefix(name, "sshd:") {
		return "ssh"
	}
	return ""
}

// muxes go on running when nobody is attached. What runs in them was typed by
// whichever client is attached.
var muxes = map[string]bool{"tmux": true, "screen": true, "SCREEN": true, "zellij": true}

// procs is a process table: the system's, or a made-up one in tests.
type procs struct {
	inspect func(int) (process, bool)
	all     func(name string) []int // the user's processes whose name starts with name, in any case
}

// RemoteHere says how this program came in: its own variables, and the
// programs that started it.
func RemoteHere() Where {
	if ps, start, ok := testProcs(); ok {
		return ps.where(start, os.Getenv)
	}
	if ignoreParents() {
		return fromEnv(Where{}, os.Getenv)
	}
	return procs{inspect, userPIDs}.where(os.Getppid(), os.Getenv)
}

// RemoteOf says how another program came in, from what the system shows of
// it: a client of ocluso's SSH agent.
func RemoteOf(pid int) Where {
	if ignoreParents() {
		return Where{}
	}
	ps := procs{inspect, userPIDs}
	p, _ := ps.inspect(pid)
	return ps.where(pid, func(k string) string { v, _ := (&Parent{env: p.env}).Getenv(k); return v })
}

func (ps procs) where(pid int, env func(string) string) Where {
	w, hint := ps.walk(pid, true)
	if a := addrIn(env); a != "" {
		w.Addr = a // the nearest says best which connection it is
	}
	if !w.SSH && (hint || env("SSH_CONNECTION") != "" || env("SSH_CLIENT") != "") {
		w.SSH, w.How = true, "the variables"
	}
	return w
}

// walk goes up from pid. hint: a process on the way was started with SSH
// variables. Above a multiplexer they say nothing: it may have been started
// over SSH long ago and be used at the Mac now, and the reverse.
func (ps procs) walk(pid int, clients bool) (w Where, hint bool) {
	for range 40 {
		if pid <= 1 {
			return w, hint
		}
		p, ok := ps.inspect(pid)
		if !ok {
			return w, hint
		}
		name := strings.TrimSuffix(filepath.Base(p.exe), ":")
		if how := sshServer(name); how != "" {
			w.SSH, w.How = true, how
			return w, hint
		}
		detached := muxes[name] && ps.detached(p)
		if !detached {
			env := func(k string) string { v, _ := (&Parent{env: p.env}).Getenv(k); return v }
			if w.Addr == "" {
				w.Addr = addrIn(env)
			}
			hint = hint || env("SSH_CONNECTION") != "" || env("SSH_CLIENT") != ""
		}
		if detached {
			if clients {
				if c, ok := ps.client(pid, p, name); ok {
					c.How = name + " attached over " + c.How
					return c, hint
				}
			}
			w.Mux = name
			return w, hint
		}
		pid = p.parent
	}
	return w, hint
}

// detached reports whether p runs on its own: launchd or systemd took it over.
func (ps procs) detached(p process) bool {
	if p.parent <= 1 {
		return true
	}
	q, ok := ps.inspect(p.parent)
	n := filepath.Base(q.exe)
	return ok && (n == "launchd" || n == "systemd" || n == "init")
}

// client finds a client attached to the multiplexer server that came in over
// SSH. It can't tell which client typed the command, so one is enough.
func (ps procs) client(server int, s process, name string) (Where, bool) {
	if ps.all == nil {
		return Where{}, false
	}
	sock := muxSocket(s.argv)
	for _, pid := range ps.all(name) {
		if pid == server {
			continue
		}
		q, ok := ps.inspect(pid)
		if !ok || !strings.EqualFold(strings.TrimSuffix(filepath.Base(q.exe), ":"), name) || ps.detached(q) || name == "tmux" && muxSocket(q.argv) != sock {
			continue
		}
		if w, _ := ps.walk(pid, false); w.SSH {
			return w, true
		}
	}
	return Where{}, false
}

// muxSocket is the server a tmux client talks to: -L NAME or -S PATH.
func muxSocket(argv []string) string {
	for i, w := range argv {
		if i == 0 {
			continue
		}
		for _, f := range []string{"-L", "-S"} {
			switch {
			case w == f && i+1 < len(argv):
				return f + argv[i+1]
			case strings.HasPrefix(w, f) && len(w) > 2:
				return w
			}
		}
	}
	return ""
}

// addrIn is the client's address in SSH_CONNECTION ("client port server
// port") or SSH_CLIENT, if it is one.
func addrIn(env func(string) string) string {
	for _, k := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		if f := strings.Fields(env(k)); len(f) > 0 && net.ParseIP(f[0]) != nil {
			return f[0]
		}
	}
	return ""
}

func fromEnv(w Where, env func(string) string) Where {
	if a := addrIn(env); a != "" {
		w.Addr = a
	}
	if env("SSH_CONNECTION") != "" || env("SSH_CLIENT") != "" {
		w.SSH, w.How = true, "the variables"
	}
	return w
}

// Package procscan finds running programs that were started with a given
// environment variable. It compares names only: values are skipped while
// parsing and are never kept, returned or printed.
package procscan

import (
	"bytes"
	"sort"
	"strings"
	"time"
)

// Proc is one running program of the current user.
type Proc struct {
	PID   int      `json:"pid"`
	Name  string   `json:"name"`
	Vars  []string `json:"vars,omitempty"`  // which of the wanted variables it was started with
	Shell bool     `json:"shell,omitempty"` // an interactive shell: see Holding
}

// Process is one of the user's programs as the system shows it. Env holds the
// names of the variables it was started with that have a value. Their values
// are skipped while parsing and never kept.
type Process struct {
	PID, PPID int
	Name      string
	Start     time.Time
	Shell     bool
	Env       []string
	// Marked: it has the variable ocluso sets on what it starts. Anyone can
	// set that variable, so it proves nothing by itself.
	Marked bool
	// Injected: the names ocluso wrote into OCLUSO_INJECTED, the one value read,
	// because it is a list of names and not a key. Just as easy to set.
	Injected []string
	// Refs: the variables that hold a reference (ocluso://NAME) where a key
	// should be. The program was started without ocluso, by something that
	// read a converted .env itself.
	Refs []string
}

// activeMarker is set in processes ocluso itself started; those hold a
// token on purpose.
const activeMarker = "OCLUSO_ACTIVE"

const injectedList = "OCLUSO_INJECTED"

// Holding lists the user's processes that were started with any of vars, and
// every shell attached to a terminal. A shell exports variables after it has
// started, which the system does not show from outside, so open shells are
// reported as "may still have it". Processes the system does not let us
// inspect are left out.
func Holding(vars []string) []Proc {
	want := map[string]bool{}
	for _, v := range vars {
		want[v] = true
	}
	var out []Proc
	for _, x := range list() {
		names, active := match(environ(x.PID), want)
		if active {
			continue
		}
		p := Proc{PID: x.PID, Name: x.Name, Shell: x.Shell, Vars: names}
		if len(names) > 0 || p.Shell {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// All lists the user's processes with the names in their environment. Those
// the system does not let us inspect come with no names.
func All() []Process {
	out := list()
	for i := range out {
		out[i].Env, out[i].Marked, out[i].Injected, out[i].Refs = names(environ(out[i].PID))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// Dir is the folder the process works in, "" if the system doesn't say.
func Dir(pid int) string { return dir(pid) }

// match returns which wanted names occur in a NUL-separated environment block.
func match(env []byte, want map[string]bool) (names []string, active bool) {
	each(env, func(name string, value []byte) {
		if name == activeMarker {
			active = true
		}
		if want[name] && len(value) > 0 {
			names = append(names, name)
		}
	})
	sort.Strings(names)
	return names, active
}

// names returns the variables of a NUL-separated environment block that have
// a value. A value that only refers to a key in ocluso is no key: those
// variables are in refs.
func names(env []byte) (out []string, active bool, injected, refs []string) {
	each(env, func(name string, value []byte) {
		switch {
		case name == activeMarker:
			active = true
		case name == injectedList:
			injected = strings.FieldsFunc(string(value), func(r rune) bool { return r == ',' })
		case bytes.HasPrefix(value, []byte("ocluso://")):
			refs = append(refs, name)
		case len(value) == 0:
		default:
			out = append(out, name)
		}
	})
	sort.Strings(out)
	sort.Strings(refs)
	return out, active, injected, refs
}

// each calls fn for each NAME=VALUE of env. value is only looked at, never
// kept: it points into env.
func each(env []byte, fn func(name string, value []byte)) {
	for len(env) > 0 {
		var e []byte
		if i := bytes.IndexByte(env, 0); i >= 0 {
			e, env = env[:i], env[i+1:]
		} else {
			e, env = env, nil
		}
		eq := bytes.IndexByte(e, '=')
		if eq <= 0 {
			continue
		}
		fn(string(e[:eq]), e[eq+1:])
	}
}

func isShell(name string) bool {
	switch name {
	case "zsh", "-zsh", "bash", "-bash", "fish", "-fish":
		return true
	}
	return false
}

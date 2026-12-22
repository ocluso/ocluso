//go:build testkeyring

package agent

import (
	"encoding/json"
	"os"
	"strings"
)

// The end-to-end tests may themselves be started by an agent. Release builds
// have no such switch.
func ignoreParents() bool { return os.Getenv("OCLUSO_TEST_IGNORE_PARENTS") != "" }

// testWho is a made-up answer for Who: OCLUSO_TEST_WHO is "BY" or "BY:NAME",
// such as "mux:tmux" or "app:Terminal". Release builds have no such switch.
func testWho() (Behind, bool) {
	v := os.Getenv("OCLUSO_TEST_WHO")
	if v == "" {
		return Behind{}, false
	}
	by, name, _ := strings.Cut(v, ":")
	return Behind{By: by, Name: name}, true
}

// testProcs is a made-up process table for the programs above this one, so
// that the tests can come in over SSH without sshd: OCLUSO_TEST_PROCS is a
// JSON list, the nearest first, of {"pid", "ppid", "exe", "argv", "env"}.
// Release builds have no such switch.
func testProcs() (procs, int, bool) {
	var l []struct {
		PID, PPID int
		Exe       string
		Argv, Env []string
	}
	if json.Unmarshal([]byte(os.Getenv("OCLUSO_TEST_PROCS")), &l) != nil || len(l) == 0 {
		return procs{}, 0, false
	}
	m := map[int]process{}
	var all []int
	for _, p := range l {
		m[p.PID] = process{parent: p.PPID, exe: p.Exe, argv: p.Argv, env: p.Env}
		all = append(all, p.PID)
	}
	look := func(pid int) (process, bool) { p, ok := m[pid]; return p, ok }
	return procs{look, func(string) []int { return all }}, l[0].PID, true
}

//go:build !darwin

package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func inspect(pid int) (process, bool) {
	read := func(f string) string { b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, f)); return string(b) }
	list := func(s string) []string {
		if s = strings.TrimRight(s, "\x00"); s == "" {
			return nil
		}
		return strings.Split(s, "\x00")
	}
	stat := read("stat") // pid (comm) state ppid …
	open, end := strings.IndexByte(stat, '('), strings.LastIndexByte(stat, ')')
	if open < 0 || end < open {
		return process{}, false
	}
	f := strings.Fields(stat[end+1:])
	if len(f) < 2 {
		return process{}, false
	}
	p := process{exe: stat[open+1 : end], argv: list(read("cmdline")), env: list(read("environ"))}
	p.parent, _ = strconv.Atoi(f[1])
	p.tty = len(f) > 4 && f[4] != "0"
	if e, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		p.exe = strings.TrimSuffix(e, " (deleted)")
	} else {
		p.other = true // another user's: only its name shows
	}
	return p, true
}

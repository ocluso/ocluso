//go:build !darwin

package procscan

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func list() []Process {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	boot := bootTime()
	var out []Process
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		fi, err := os.Stat("/proc/" + d.Name())
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
			continue
		}
		b, err := os.ReadFile("/proc/" + d.Name() + "/stat")
		if err != nil {
			continue
		}
		// pid (comm) state ppid pgrp session tty_nr … starttime is field 22
		s := string(b)
		open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if open < 0 || end < open {
			continue
		}
		name, rest := s[open+1:end], strings.Fields(s[end+1:])
		p := Process{PID: pid, Name: name, Shell: isShell(name) && len(rest) > 4 && rest[4] != "0"}
		if len(rest) > 19 {
			p.PPID, _ = strconv.Atoi(rest[1])
			if ticks, err := strconv.ParseInt(rest[19], 10, 64); err == nil && !boot.IsZero() {
				p.Start = boot.Add(time.Duration(ticks) * time.Second / 100) // USER_HZ is 100 on Linux
			}
		}
		out = append(out, p)
	}
	return out
}

func bootTime() time.Time {
	b, _ := os.ReadFile("/proc/stat")
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "btime "); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

func environ(pid int) []byte {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	return b
}

func dir(pid int) string {
	d, _ := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	return d
}

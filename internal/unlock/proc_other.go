//go:build !darwin

package unlock

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func stat(pid int) []string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return nil
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return nil
	}
	return strings.Fields(s[i+1:]) // state, ppid, pgrp, session, tty_nr, …, starttime is the 20th
}

func terminal(pid int) (dev, sid int) {
	f := stat(pid)
	if len(f) < 5 {
		return 0, 0
	}
	dev, _ = strconv.Atoi(f[4])
	if dev == 0 {
		return 0, 0
	}
	sid, err := unix.Getsid(pid)
	if err != nil {
		return 0, 0
	}
	return dev, sid
}

func parent(pid int) int {
	f := stat(pid)
	if len(f) < 2 {
		return 0
	}
	p, _ := strconv.Atoi(f[1])
	return p
}

func started(pid int) int64 {
	f := stat(pid)
	if len(f) < 20 {
		return 0
	}
	n, _ := strconv.ParseInt(f[19], 10, 64)
	return n
}

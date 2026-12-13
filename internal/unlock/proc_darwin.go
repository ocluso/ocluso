package unlock

import "golang.org/x/sys/unix"

// terminal returns pid's terminal and the session it belongs to, or zeros.
func terminal(pid int) (dev, sid int) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || k.Eproc.Tdev == -1 || k.Eproc.Tdev == 0 {
		return 0, 0
	}
	sid, err = unix.Getsid(pid)
	if err != nil {
		return 0, 0
	}
	return int(uint32(k.Eproc.Tdev)), sid
}

func parent(pid int) int {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0
	}
	return int(k.Eproc.Ppid)
}

// started tells a process from a later one with the same number.
func started(pid int) int64 {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0
	}
	return k.Proc.P_starttime.Sec*1_000_000 + int64(k.Proc.P_starttime.Usec)
}

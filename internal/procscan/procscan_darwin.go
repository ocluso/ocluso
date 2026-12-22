package procscan

import (
	"bytes"
	"encoding/binary"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func list() []Process {
	ps, err := unix.SysctlKinfoProcSlice("kern.proc.uid", os.Getuid())
	if err != nil {
		return nil
	}
	var out []Process
	for _, kp := range ps {
		pid := int(kp.Proc.P_pid)
		if pid == os.Getpid() {
			continue
		}
		name := unix.ByteSliceToString(kp.Proc.P_comm[:])
		st := kp.Proc.P_starttime
		out = append(out, Process{PID: pid, PPID: int(kp.Eproc.Ppid), Name: name, Start: time.Unix(int64(st.Sec), int64(st.Usec)*1000),
			Shell: isShell(name) && kp.Eproc.Tdev != -1})
	}
	return out
}

// environ returns the environment the process was started with. macOS leaves
// it out for system programs such as /bin/zsh.
func environ(pid int) []byte {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 4 {
		return nil
	}
	argc := int(binary.LittleEndian.Uint32(b))
	b = b[4:]
	// executable path, padding, then argc arguments, then the environment
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return nil
	}
	b = bytes.TrimLeft(b[i:], "\x00")
	for ; argc > 0; argc-- {
		if i = bytes.IndexByte(b, 0); i < 0 {
			return nil
		}
		b = b[i+1:]
	}
	if end := bytes.Index(b, []byte{0, 0}); end >= 0 {
		b = b[:end]
	}
	return b
}

// dir asks the kernel for the process's current folder, as proc_pidinfo with
// PROC_PIDVNODEPATHINFO does: struct proc_vnodepathinfo starts with the
// current folder's vnode_info (152 bytes) and its path (MAXPATHLEN).
func dir(pid int) string {
	const (
		sysProcInfo      = 336
		callPidInfo      = 2
		pidVnodePathInfo = 9
		vnodeInfoSize    = 152
		maxPath          = 1024
		size             = 2 * (vnodeInfoSize + maxPath)
	)
	buf := make([]byte, size)
	n, _, errno := syscall.Syscall6(sysProcInfo, callPidInfo, uintptr(pid), pidVnodePathInfo, 0, uintptr(unsafe.Pointer(&buf[0])), size)
	if errno != 0 || int(n) < vnodeInfoSize+maxPath {
		return ""
	}
	p, _, _ := bytes.Cut(buf[vnodeInfoSize:vnodeInfoSize+maxPath], []byte{0})
	return string(p)
}

package agent

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/sys/unix"
)

func inspect(pid int) (process, bool) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return process{}, false
	}
	p := process{parent: int(kp.Eproc.Ppid), exe: unix.ByteSliceToString(kp.Proc.P_comm[:]), tty: kp.Eproc.Tdev != 0 && kp.Eproc.Tdev != -1}
	// Another user's process (login, sshd) shows only its name.
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 4 {
		return p, true
	}
	argc := int(binary.LittleEndian.Uint32(b))
	i := bytes.IndexByte(b[4:], 0)
	if i <= 0 {
		return p, true
	}
	p.exe = string(b[4 : 4+i])
	parts := bytes.Split(bytes.TrimLeft(b[4+i:], "\x00"), []byte{0})
	for n, s := range parts {
		switch {
		case n < argc:
			p.argv = append(p.argv, string(s))
		case len(s) == 0:
			return p, true
		default:
			p.env = append(p.env, string(s))
		}
	}
	return p, true
}

package agent

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"unsafe"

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
		p.other = true
		return p, true
	}
	argc := int(binary.LittleEndian.Uint32(b))
	i := bytes.IndexByte(b[4:], 0)
	if i <= 0 {
		return p, true
	}
	p.exe = string(b[4 : 4+i])
	if strings.Contains(p.exe, ".app/Contents/MacOS/") || strings.Contains(p.exe, "/iTermServer-") {
		p.signer = signer(pid)
	}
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

// What the kernel says about the code a process runs (xnu's cs_blobs.h). It
// checked the signature when the program started, and keeps checking its pages.
const (
	csopsStatus = 0
	csopsTeamID = 14

	csValid    = 0x1
	csAdhoc    = 0x2
	csPlatform = 0x4000000
)

func csops(pid, op int, buf []byte) bool {
	_, _, e := unix.Syscall6(unix.SYS_CSOPS, uintptr(pid), uintptr(op), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	return e == 0
}

// signer is the Team ID of the running program's signature, "apple" for a
// part of macOS, or "" for none, an ad hoc one or one that no longer holds.
func signer(pid int) string {
	st := make([]byte, 4)
	if !csops(pid, csopsStatus, st) {
		return ""
	}
	flags := binary.LittleEndian.Uint32(st)
	switch {
	case flags&csValid == 0, flags&csAdhoc != 0:
		return ""
	case flags&csPlatform != 0:
		return "apple"
	}
	// A blob: its type and length (big-endian, with these 8 bytes), then the ID.
	b := make([]byte, 64)
	if !csops(pid, csopsTeamID, b) {
		return ""
	}
	n := int(binary.BigEndian.Uint32(b[4:8]))
	if n <= 8 || n > len(b) {
		return ""
	}
	team := string(bytes.TrimRight(b[8:n], "\x00"))
	if len(team) != 10 {
		return ""
	}
	for _, c := range team {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return ""
		}
	}
	return team
}

// userPIDs lists this user's processes whose name starts with name.
func userPIDs(name string) (out []int) {
	ks, err := unix.SysctlKinfoProcSlice("kern.proc.uid", os.Getuid())
	if err != nil {
		return nil
	}
	for _, k := range ks {
		if c := unix.ByteSliceToString(k.Proc.P_comm[:]); len(c) >= len(name) && strings.EqualFold(c[:len(name)], name) {
			out = append(out, int(k.Proc.P_pid))
		}
	}
	return out
}

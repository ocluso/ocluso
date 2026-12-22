package keyfile

import (
	"bytes"
	"io"
	"os"
)

// PGP reports whether the file at path is a PGP private key, as
// gpg --export-secret-keys writes it, with or without --armor. ocluso does
// not keep these: gpg keeps them better.
func PGP(path string) bool {
	fd, err := os.Open(path)
	if err != nil {
		return false
	}
	defer fd.Close()
	b, err := io.ReadAll(io.LimitReader(fd, MaxSize+1))
	if err != nil || len(b) > MaxSize {
		return false
	}
	return pgpArmor(b) || pgpPacket(b)
}

func pgpArmor(b []byte) bool {
	return bytes.Contains(b, []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----"))
}

// pgpPacket reports whether b starts with a secret key packet (RFC 9580,
// section 5.5): tag 5, then a version and, after the time it was made, an
// algorithm that keys use.
func pgpPacket(b []byte) bool {
	if len(b) < 12 {
		return false
	}
	var body int // where the packet's own data starts
	switch c := b[0]; {
	case c == 0xC5: // the new format
		switch l := b[1]; {
		case l < 192:
			body = 2
		case l < 224:
			body = 3
		case l == 255:
			body = 6
		default:
			return false
		}
	case c&0xFC == 0x94: // the old one
		body = 1 + [4]int{1, 2, 4, 0}[c&3]
	default:
		return false
	}
	if body+8 > len(b) {
		return false
	}
	algo := body + 5 // version 4, 5 and 6
	switch b[body] {
	case 3:
		algo = body + 7 // and a validity in days
	case 4, 5, 6:
	default:
		return false
	}
	switch b[algo] {
	case 1, 2, 3, 16, 17, 18, 19, 22, 25, 26, 27, 28:
		return true
	}
	return false
}

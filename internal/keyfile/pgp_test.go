package keyfile

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPGP(t *testing.T) {
	noise := make([]byte, 300)
	rand.Read(noise)
	noise[0] = 0x30 // not a packet's first byte
	body := base64.StdEncoding.EncodeToString(noise)
	armor := func(kind string) []byte {
		return []byte("-----BEGIN PGP " + kind + "-----\n\n" + body + "\n=Ab3x\n-----END PGP " + kind + "-----\n")
	}
	// tag, length, version, time, algorithm
	packet := func(head ...byte) []byte {
		return append(append(head, 0x6b, 0x29, 0xb8, 0x64), append([]byte{22}, noise[:40]...)...)
	}
	dir := t.TempDir()
	for name, c := range map[string]struct {
		b    []byte
		want bool
	}{
		"secret.asc":  {armor("PRIVATE KEY BLOCK"), true},
		"old.gpg":     {packet(0x94, 0x58, 4), true},
		"new.gpg":     {packet(0xC5, 0x58, 6), true},
		"long.gpg":    {packet(0x95, 0x03, 0x98, 4), true},
		"v3.gpg":      {append(packet(0x95, 0x01, 0xd8, 3)[:8], 0, 30, 1, 1, 1, 1), true},
		"public.asc":  {armor("PUBLIC KEY BLOCK"), false},
		"sig.asc":     {armor("SIGNATURE"), false},
		"message.asc": {armor("MESSAGE"), false},
		"public.gpg":  {packet(0x98, 0x33, 4), false},
		"subkey.gpg":  {packet(0x9c, 0x33, 9), false},
		"noise.bin":   {noise, false},
		"openssh.pem": {[]byte("-----BEGIN OPENSSH PRIVATE KEY-----\n" + body + "\n-----END OPENSSH PRIVATE KEY-----\n"), false},
		"short.gpg":   {[]byte{0x94, 0x58, 4}, false},
		"unknown.gpg": {append(packet(0x94, 0x58, 4)[:7], 99, 1, 1, 1, 1), false},
	} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, c.b, 0o600)
		if PGP(p) != c.want {
			t.Errorf("%s: want %v", name, c.want)
		}
	}
	if PGP(filepath.Join(dir, "missing")) {
		t.Error("a missing file")
	}
}

// What gpg itself writes, if it is installed. A throwaway key, in a keyring
// of its own.
func TestPGPFromGPG(t *testing.T) {
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg is not installed")
	}
	home := t.TempDir()
	run := func(out string, args ...string) {
		t.Helper()
		c := exec.Command(gpg, append([]string{"--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		c.Env = append(os.Environ(), "GNUPGHOME="+home)
		b, err := c.Output()
		if err != nil {
			t.Skipf("gpg %v: %v", args, err)
		}
		if out != "" {
			os.WriteFile(filepath.Join(home, out), b, 0o600)
		}
	}
	t.Cleanup(func() {
		c := exec.Command("gpgconf", "--kill", "all")
		c.Env = append(os.Environ(), "GNUPGHOME="+home)
		c.Run()
	})
	run("", "--quick-gen-key", "Throwaway <t@example.invalid>", "ed25519", "sign", "never")
	run("secret.asc", "--export-secret-keys", "--armor", "t@example.invalid")
	run("secret.gpg", "--output", "-", "--dearmor", filepath.Join(home, "secret.asc"))
	run("public.asc", "--export", "--armor", "t@example.invalid")
	run("public.gpg", "--export", "t@example.invalid")
	for name, want := range map[string]bool{"secret.asc": true, "secret.gpg": true, "public.asc": false, "public.gpg": false} {
		p := filepath.Join(home, name)
		if PGP(p) != want {
			t.Errorf("%s: want %v", name, want)
		}
		if f, _, _ := Read(p); f != nil {
			t.Errorf("%s: read as %s", name, f.Kind)
		}
	}
}

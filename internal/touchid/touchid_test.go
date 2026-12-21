//go:build darwin && testkeyring

package touchid

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The real helper and the real Secure Enclave, without a prompt: a key that
// never asks, and one that does but is told to fail instead.
// Run with: go test -tags testkeyring ./internal/touchid
func TestRealEnclave(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "ocluso-touch-id")
	if out, err := exec.Command("../../touchid/build.sh", bin, "-D", "TESTS").CombinedOutput(); err != nil {
		t.Skipf("can't build the helper here: %s", out)
	}
	t.Setenv("OCLUSO_TEST_TOUCHID", bin)
	s, err := call(request{Do: "status"}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Enclave || s.Person == "locked" || s.Person == "no-screen" {
		t.Skipf("no usable enclave right now: %+v", s)
	}
	plain, err := newLock(true, false)
	if err != nil {
		t.Fatal(err)
	}
	r, err := call(request{Do: "open", Blob: plain.blob, Eph: plain.eph, Quiet: true}, 10*time.Second)
	if err != nil || !bytes.Equal(r.Secret, plain.secret) {
		t.Fatalf("Go and the enclave disagree about the secret: %v", err)
	}
	sealed, err := plain.seal("PROD", "made-up value")
	if err != nil {
		t.Fatal(err)
	}
	_, _, box, err := split(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := unseal(r.Secret, "PROD", box); err != nil || v != "made-up value" {
		t.Fatal(v, err)
	}
	asks, err := newLock(false, false)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := call(request{Do: "open", Blob: asks.blob, Eph: asks.eph, Quiet: true}, 10*time.Second); err == nil {
		t.Fatalf("a protected key opened without asking: %d bytes", len(r.Secret))
	} else {
		t.Logf("refused without a prompt: %v", err)
	}
	// Signed with a team, the helper refuses a caller that isn't ocluso signed
	// by it, here this unsigned test, before anything is opened.
	t.Setenv("OCLUSO_TEST_TEAM", "ABCDE12345")
	if _, err := call(request{Do: "open", Blob: plain.blob, Eph: plain.eph, Quiet: true}, 10*time.Second); !errors.Is(err, ErrNotOcluso) {
		t.Fatalf("a signed helper opened a key for another program: %v", err)
	}
	t.Setenv("OCLUSO_TEST_TEAM", "")
	long, _ := asks.seal("PROD", string(make([]byte, 700)))
	t.Logf("a 700-byte value becomes %d bytes", len(long))
}

// The real helper ties a key to itself: it opens it again, and a helper with
// another signature, which is another program to macOS, does not. The secret is
// in a keychain file made for this test.
func TestRealTie(t *testing.T) {
	dir := t.TempDir()
	bin, other := filepath.Join(dir, "ocluso-touch-id"), filepath.Join(dir, "other")
	if out, err := exec.Command("../../touchid/build.sh", bin, "-D", "TESTS").CombinedOutput(); err != nil {
		t.Skipf("can't build the helper here: %s", out)
	}
	b, _ := os.ReadFile(bin)
	os.WriteFile(other, b, 0o755)
	if out, err := exec.Command("codesign", "--force", "--sign", "-", "--identifier", "some.other.program", other).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	kc := filepath.Join(dir, "tie.keychain-db")
	if out, err := exec.Command("/usr/bin/security", "create-keychain", "-p", "made-up", kc).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command("/usr/bin/security", "delete-keychain", kc).Run() })
	t.Setenv("OCLUSO_TEST_KEYCHAIN", kc)
	t.Setenv("OCLUSO_TEST_TOUCHID", bin)

	if err := Tieable(nil); !errors.Is(err, ErrCantTie) {
		t.Fatalf("a helper without a team ties keys: %v", err)
	}
	t.Setenv("OCLUSO_TEST_TIE", "1")
	if s, err := call(request{Do: "status"}, 10*time.Second); err != nil || !s.Enclave || s.Person == "locked" || s.Person == "no-screen" {
		t.Skipf("no usable enclave right now: %+v %v", s, err)
	}
	if err := Tieable(nil); err != nil {
		t.Fatal(err)
	}
	l, err := newLock(true, true)
	if err != nil || !tied(l.blob) {
		t.Fatalf("%v, tied %v", err, l != nil && tied(l.blob))
	}
	open := request{Do: "open", Blob: l.blob, Eph: l.eph, Quiet: true}
	if r, err := call(open, 10*time.Second); err != nil || !bytes.Equal(r.Secret, l.secret) {
		t.Fatalf("the helper doesn't open what it tied: %v", err)
	}
	// Another program reads neither the secret nor the key.
	if s, err := callHelper(other, request{Do: "status", Tie: true}, 10*time.Second); err != nil || s.Tie != "" {
		t.Fatalf("another program read the helper's secret: %v %v", s, err)
	}
	if _, err := callHelper(other, open, 10*time.Second); !errors.Is(err, ErrTieSecret) {
		t.Fatalf("another program opened a tied key: %v", err)
	}
	if s, err := callHelper(bin, request{Do: "status", Tie: true}, 10*time.Second); err != nil || s.Tie == "" {
		t.Fatalf("after that, the helper lost its secret: %v %v", s, err)
	}
	// An older key is tied in place, and opens to the same secret.
	old, err := newLock(true, false)
	if err != nil {
		t.Fatal(err)
	}
	r, err := call(request{Do: "tie", Blob: old.blob}, 10*time.Second)
	if err != nil || !tied(r.Blob) || bytes.Contains(r.Blob, old.blob[:32]) {
		t.Fatalf("tie: %v", err)
	}
	if o, err := call(request{Do: "open", Blob: r.Blob, Eph: old.eph, Quiet: true}, 10*time.Second); err != nil || !bytes.Equal(o.Secret, old.secret) {
		t.Fatalf("a key tied later doesn't open: %v", err)
	}
	// Changed, or without a signed helper: refused in words that help.
	bad := bytes.Clone(l.blob)
	bad[len(bad)-1] ^= 1
	if _, err := call(request{Do: "open", Blob: bad, Eph: l.eph, Quiet: true}, 10*time.Second); !errors.Is(err, ErrTieSecret) {
		t.Fatalf("a changed blob: %v", err)
	}
	t.Setenv("OCLUSO_TEST_TIE", "")
	if _, err := call(open, 10*time.Second); !errors.Is(err, ErrTied) || !strings.Contains(err.Error(), "still there") {
		t.Fatalf("an ad hoc helper: %v", err)
	}
}

// An update of a signed helper reads the secret the last one made: macOS goes
// by the signature's identifier and team, not by the program's hash. If it
// didn't, an update would lose every tied key. Needs the certificate:
//
//	SIGN="Developer ID Application: …" go test -tags testkeyring ./internal/touchid -run SignedUpdate -v
func TestSignedUpdate(t *testing.T) {
	if os.Getenv("SIGN") == "" {
		t.Skip("SIGN names no certificate")
	}
	dir := t.TempDir()
	first, update := filepath.Join(dir, "first"), filepath.Join(dir, "update")
	for bin, how := range map[string]string{first: "-O", update: "-Onone"} { // two programs, one signature
		if out, err := exec.Command("../../touchid/build.sh", bin, "-D", "TESTS", how).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	kc := filepath.Join(dir, "tie.keychain-db")
	if out, err := exec.Command("/usr/bin/security", "create-keychain", "-p", "made-up", kc).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command("/usr/bin/security", "delete-keychain", kc).Run() })
	t.Setenv("OCLUSO_TEST_KEYCHAIN", kc)
	a, err := callHelper(first, request{Do: "status", Tie: true}, 20*time.Second)
	if err != nil || a.Tie == "" {
		t.Fatalf("the signed helper ties no keys: %+v %v", a, err)
	}
	b, err := callHelper(update, request{Do: "status", Tie: true}, 20*time.Second)
	if err != nil || b.Tie != a.Tie {
		t.Fatalf("after an update the secret can't be read: %+v %v", b, err)
	}
}

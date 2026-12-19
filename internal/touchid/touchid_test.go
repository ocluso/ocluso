//go:build darwin && testkeyring

package touchid

import (
	"bytes"
	"errors"
	"os/exec"
	"path/filepath"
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
	plain, err := newLock(true)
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
	asks, err := newLock(false)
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

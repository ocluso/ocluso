//go:build testkeyring

package touchid

import (
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/keyring"
)

// fakeHelper builds the stand-in helper the e2e tests use, with the secret tie.
func fakeHelper(t *testing.T, tie string) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "ocluso-touch-id")
	if out, err := exec.Command("go", "build", "-o", bin, "../testing/faketouchid").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	os.WriteFile(filepath.Join(dir, "tie"), []byte(tie), 0o600)
	t.Setenv("OCLUSO_TEST_TOUCHID", bin)
	t.Setenv("FAKE_TOUCHID_DIR", dir)
	t.Setenv("OCLUSO_TEST_COPIES", "")
	return dir
}

// Through the helper, as ocluso does it; and what a copy that can't says.
func TestSealerThroughTheHelper(t *testing.T) {
	dir := fakeHelper(t, "mac-1")
	s := &Sealer{}
	if err := s.Sealable(); err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal("ocluso", "GH", madeUp)
	if err != nil || !strings.HasPrefix(sealed, keyring.SealV1) {
		t.Fatalf("%q %v", sealed, err)
	}
	if v, err := s.Unseal("ocluso", "GH", sealed); err != nil || v != madeUp {
		t.Fatalf("%q %v", v, err)
	}
	if _, err := s.Unseal("ocluso", "OTHER", sealed); !errors.Is(err, ErrSealDamaged) {
		t.Errorf("another item: %v", err)
	}
	// Unsigned (no secret), or a helper from before sealing: said plainly, and the key stays.
	os.WriteFile(filepath.Join(dir, "tie"), nil, 0o600)
	if _, err := s.Unseal("ocluso", "GH", sealed); !errors.Is(err, keyring.ErrSealedHere) || !strings.Contains(err.Error(), "still there") {
		t.Errorf("unsigned: %v", err)
	}
	if err := (&Sealer{}).Sealable(); !errors.Is(err, ErrCantTie) {
		t.Errorf("unsigned seals: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "tie"), []byte("mac-1"), 0o600)
	os.WriteFile(filepath.Join(dir, "noseal"), nil, 0o600)
	if _, err := s.Unseal("ocluso", "GH", sealed); !errors.Is(err, keyring.ErrSealedHere) {
		t.Errorf("older helper: %v", err)
	}
	if err := (&Sealer{}).Sealable(); err == nil {
		t.Error("an older helper seals")
	}
}

// The cost of one use of an encrypted key: one start of the helper. Here the
// stand-in helper, a Go program; TestRealSeal times the real one.
func TestSealCost(t *testing.T) {
	fakeHelper(t, "mac-1")
	s := &Sealer{}
	sealed, err := s.Seal("ocluso", "GH", madeUp)
	if err != nil {
		t.Fatal(err)
	}
	timeUnseal(t, "stand-in helper (Go)", s, sealed)
}

func timeUnseal(t *testing.T, what string, s *Sealer, sealed string) {
	t.Helper()
	n := 200
	if testing.Short() {
		n = 20
	}
	s.Unseal("ocluso", "GH", sealed) // the first start of a new program is slower on macOS
	start := time.Now()
	for range n {
		if v, err := s.Unseal("ocluso", "GH", sealed); err != nil || v != madeUp {
			t.Fatalf("%q %v", v, err)
		}
	}
	t.Logf("%s: %d unseals, %.1f ms each", what, n, float64(time.Since(start).Microseconds())/1000/float64(n))
}

// The real helper, built for tests (no team, OCLUSO_TEST_TIE), with its secret
// in a keychain file made for this test, never the login keychain. It seals
// and opens in the very format of SealValue, and another program opens nothing.
// No prompt: neither seal nor unseal asks.
//
//	OCLUSO_KEYCHAIN_IT=1 go test -tags testkeyring ./internal/touchid -run RealSeal -v
func TestRealSeal(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Getenv("OCLUSO_KEYCHAIN_IT") == "" {
		t.Skip("set OCLUSO_KEYCHAIN_IT=1 to use a throwaway macOS keychain")
	}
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
	kc := filepath.Join(dir, "seal.keychain-db") // never login.keychain-db
	if out, err := exec.Command("/usr/bin/security", "create-keychain", "-p", "made-up", kc).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command("/usr/bin/security", "delete-keychain", kc).Run() })
	// A secret the test knows, so that Go and Swift can be checked against each other.
	secret := []byte("0123456789abcdef0123456789abcdef")
	if out, err := exec.Command("/usr/bin/security", "add-generic-password", "-s", "ocluso-touch-id-helper", "-a", "tie",
		"-T", bin, "-X", hex.EncodeToString(secret), kc).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Setenv("OCLUSO_TEST_KEYCHAIN", kc)
	t.Setenv("OCLUSO_TEST_TOUCHID", bin)
	t.Setenv("OCLUSO_TEST_TIE", "1")
	t.Setenv("OCLUSO_TEST_COPIES", "")

	s := &Sealer{}
	if err := s.Sealable(); err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal("ocluso", "GH", madeUp)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := UnsealValue(secret, "ocluso", "GH", sealed); err != nil || v != madeUp {
		t.Fatalf("Go doesn't open what Swift sealed: %v", err)
	}
	mine, _ := SealValue(secret, "ocluso", "GH", madeUp)
	if v, err := s.Unseal("ocluso", "GH", mine); err != nil || v != madeUp {
		t.Fatalf("Swift doesn't open what Go sealed: %v", err)
	}
	if _, err := s.Unseal("ocluso", "GH2", sealed); !errors.Is(err, ErrSealDamaged) {
		t.Errorf("another item: %v", err)
	}
	bad := []byte(sealed)
	bad[len(bad)-3] ^= 1
	if _, err := s.Unseal("ocluso", "GH", string(bad)); err == nil {
		t.Error("a changed copy opens")
	}
	// Another program reads neither the secret nor the key.
	if r, err := callHelper(other, request{Do: "unseal", Service: "ocluso", Account: "GH", Sealed: sealed}, 10*time.Second); err == nil {
		t.Fatalf("another program opened it: %d bytes", len(r.Value))
	}
	// Signed with a team, the helper answers only ocluso signed by it, and this test isn't.
	t.Setenv("OCLUSO_TEST_TEAM", "ABCDE12345")
	if _, err := s.Unseal("ocluso", "GH", sealed); !errors.Is(err, ErrNotOcluso) {
		t.Errorf("a signed helper opened a key for another program: %v", err)
	}
	t.Setenv("OCLUSO_TEST_TEAM", "")
	// Unsigned: says so.
	t.Setenv("OCLUSO_TEST_TIE", "")
	if _, err := s.Unseal("ocluso", "GH", sealed); !errors.Is(err, keyring.ErrSealedHere) {
		t.Errorf("unsigned: %v", err)
	}
	t.Setenv("OCLUSO_TEST_TIE", "1")
	timeUnseal(t, "real helper (Swift, built for tests, not signed)", s, sealed)
}

package touchid

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/keyring"
)

const madeUp = "made-up-0123456789abcdefghijklmnopqrstuv"

func TestSealFormat(t *testing.T) {
	secret := []byte("a secret of the test's own, 32 b")
	s, err := SealValue(secret, "ocluso", "GH", madeUp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, "ocluso-enc-1:") || !keyring.IsSealed(s) || strings.Contains(s, madeUp) {
		t.Fatalf("sealed: %q", s)
	}
	if v, err := UnsealValue(secret, "ocluso", "GH", s); err != nil || v != madeUp {
		t.Fatalf("round trip: %q %v", v, err)
	}
	if again, _ := SealValue(secret, "ocluso", "GH", madeUp); again == s {
		t.Error("the same value seals the same way twice")
	}
	// Another item, another secret: nothing opens.
	for name, open := range map[string]func() (string, error){
		"account": func() (string, error) { return UnsealValue(secret, "ocluso", "GH2", s) },
		"service": func() (string, error) { return UnsealValue(secret, "ocluso-touch-id", "GH", s) },
		"secret": func() (string, error) {
			return UnsealValue([]byte("another secret, of another Mac.."), "ocluso", "GH", s)
		},
		"marker": func() (string, error) {
			return UnsealValue(secret, "ocluso", "GH", "ocluso-enc-2:"+strings.TrimPrefix(s, "ocluso-enc-1:"))
		},
		"empty": func() (string, error) { return UnsealValue(secret, "ocluso", "GH", "ocluso-enc-1:") },
	} {
		if v, err := open(); !errors.Is(err, ErrSealDamaged) || v != "" {
			t.Errorf("another %s: %q %v", name, v, err)
		}
	}
	// "a" + "bc" is not "ab" + "c".
	t2, _ := SealValue(secret, "a", "bc", madeUp)
	if _, err := UnsealValue(secret, "ab", "c", t2); err == nil {
		t.Error("the item's name is ambiguous")
	}
	// Every byte counts.
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "ocluso-enc-1:"))
	for i := range raw {
		b := append([]byte{}, raw...)
		b[i] ^= 0x01
		if _, err := UnsealValue(secret, "ocluso", "GH", "ocluso-enc-1:"+base64.StdEncoding.EncodeToString(b)); err == nil {
			t.Fatalf("byte %d changed, and it still opens", i)
		}
	}
	if len(raw) != 12+len(madeUp)+16 {
		t.Errorf("%d bytes: nonce, value, tag", len(raw))
	}
	// A later format is a sealed value too, never a key; this ocluso says to update.
	if !keyring.IsSealed("ocluso-enc-2:AAAA") {
		t.Error("a newer format passes for a key")
	}
	if _, err := (&Sealer{}).Unseal("ocluso", "GH", "ocluso-enc-2:AAAA"); err == nil || !strings.Contains(err.Error(), "newer ocluso") {
		t.Errorf("newer: %v", err)
	}
	// A copy with no helper at all (built from source, say) says what to use instead.
	t.Setenv("OCLUSO_TEST_TOUCHID", "")
	if _, err := Helper(); err == nil {
		t.Skip("a helper is next to this test")
	}
	if _, err := (&Sealer{}).Unseal("ocluso", "GH", s); !errors.Is(err, keyring.ErrSealedHere) {
		t.Errorf("no helper: %v", err)
	}
}

// helperScript is a stand-in helper that answers every request with reply.
func helperScript(t *testing.T, dir, reply string) string {
	t.Helper()
	os.MkdirAll(dir, 0o755)
	p := filepath.Join(dir, "ocluso-touch-id")
	if err := os.WriteFile(p, []byte("#!/bin/sh\ncat >/dev/null\necho '"+reply+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// copyAt is another copy of ocluso in dir, with the helper that answers
// reply next to it, or none.
func copyAt(t *testing.T, dir, reply string) string {
	t.Helper()
	os.MkdirAll(dir, 0o755)
	p := filepath.Join(dir, "ocluso")
	os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755)
	if reply != "" {
		helperScript(t, dir, reply)
	}
	return p
}

// Keys are sealed only while every copy of ocluso on this Mac could open them.
func TestSealableOnlyIfEveryCopyCould(t *testing.T) {
	dir := t.TempDir()
	const signed = `{"enclave":true,"person":"","tie":"mac-1","seal":1}`
	me := helperScript(t, filepath.Join(dir, "me"), signed)
	if err := agreeAt(me, nil, true); err != nil {
		t.Fatalf("alone: %v", err)
	}
	same := copyAt(t, filepath.Join(dir, "app"), signed)
	gone := filepath.Join(dir, "gone", "ocluso")
	if err := agreeAt(me, []string{same, gone}, true); err != nil {
		t.Errorf("a copy that can, and one that isn't there: %v", err)
	}
	for name, reply := range map[string]string{
		"older, signed":   `{"enclave":true,"person":"","tie":"mac-1"}`,
		"unsigned":        `{"enclave":true,"person":"","tie":""}`,
		"another team":    `{"enclave":true,"person":"","tie":"mac-2","seal":1}`,
		"without helper":  "",
		"a broken helper": `not json`,
	} {
		other := copyAt(t, filepath.Join(dir, strings.ReplaceAll(name, " ", "-")), reply)
		err := agreeAt(me, []string{same, other}, true)
		if err == nil || !strings.Contains(err.Error(), other) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Touch ID keys are tied whatever copies without a helper, or older signed ones, do.
	older := copyAt(t, filepath.Join(dir, "older-tie"), `{"enclave":true,"person":"","tie":"mac-1"}`)
	if err := agreeAt(me, []string{older, copyAt(t, filepath.Join(dir, "bare"), "")}, false); err != nil {
		t.Errorf("tie: %v", err)
	}
	unsigned := helperScript(t, filepath.Join(dir, "adhoc"), `{"enclave":true,"person":""}`)
	if err := agreeAt(unsigned, nil, true); !errors.Is(err, ErrCantTie) {
		t.Errorf("an unsigned helper: %v", err)
	}
	old := helperScript(t, filepath.Join(dir, "oldme"), `{"enclave":true,"person":"","tie":"mac-1"}`)
	if err := agreeAt(old, nil, true); err == nil {
		t.Error("a helper from before sealing seals")
	}
}

// A copy that can't seal remembers why for a while, so that it doesn't start
// its helper at every command.
func TestSealableRemembersWhyNot(t *testing.T) {
	file := filepath.Join(t.TempDir(), "seal-not-now.json")
	s := &Sealer{NotNow: file}
	first := s.Sealable()
	if first == nil {
		t.Skip("this test's ocluso has a helper that seals")
	}
	var n notNow
	b, _ := os.ReadFile(file)
	if json.Unmarshal(b, &n) != nil || n.Why != first.Error() || time.Until(n.Until) > notNowFor {
		t.Fatalf("remembered: %s", b)
	}
	n.Why = "remembered"
	b, _ = json.Marshal(n)
	os.WriteFile(file, b, 0o600)
	if err := (&Sealer{NotNow: file}).Sealable(); err == nil || err.Error() != "remembered" && !testFresh() {
		t.Errorf("asked again: %v", err)
	}
	n.Until = time.Now().Add(-time.Second)
	b, _ = json.Marshal(n)
	os.WriteFile(file, b, 0o600)
	if err := (&Sealer{NotNow: file}).Sealable(); err == nil || err.Error() == "remembered" {
		t.Errorf("believed after it ran out: %v", err)
	}
	n.Until, n.Key = time.Now().Add(time.Minute), "another place"
	b, _ = json.Marshal(n)
	os.WriteFile(file, b, 0o600)
	if err := (&Sealer{NotNow: file}).Sealable(); err == nil || err.Error() == "remembered" {
		t.Errorf("believed for another copy: %v", err)
	}
}

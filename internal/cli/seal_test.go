package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// testSealer seals as the helper does, with a secret of the test's own.
type testSealer struct{ not error }

func (s *testSealer) Sealable() error { return s.not }
func (s *testSealer) Seal(service, account, value string) (string, error) {
	return touchid.SealValue([]byte("mac-1"), service, account, value)
}
func (s *testSealer) Unseal(service, account, sealed string) (string, error) {
	return touchid.UnsealValue([]byte("mac-1"), service, account, sealed)
}

const (
	sealedGH = "ghp_sealed0123456789abcdefghijklmnop"
	plainOP  = "op-value-0123456789abcdefghij"
)

// sealedApp is an app whose keychain (the platform's store, "none" here)
// encrypts, holding GH encrypted; OP is in a 1Password stand-in.
func sealedApp(t *testing.T) (*App, *bytes.Buffer, *keyring.Sealed, *keyring.Memory) {
	t.Helper()
	a, out, _ := testApp(t)
	// The keychain answers without asking, as the real one does. Its stand-in
	// below is all this test opens; the service is the test's own in any case.
	t.Setenv("OCLUSO_KEYRING", "macos-keychain")
	t.Setenv("OCLUSO_SERVICE", "ocluso-unit-test")
	os.MkdirAll(filepath.Dir(config.TokensFile()), 0o700)
	os.WriteFile(config.TokensFile(), []byte(`{"version":1,"tokens":[
		{"name":"GH","env":["GH"],"provider":"github"},
		{"name":"OP","env":["OP"],"store":"1password"}]}`), 0o600)
	mem, op := keyring.NewMemory(), keyring.NewMemory()
	k := &keyring.Sealed{Inner: mem, Service: "ocluso-unit-test", S: &testSealer{}, Locks: filepath.Join(t.TempDir(), "seal.lock")}
	if err := k.Set("GH", sealedGH); err != nil {
		t.Fatal(err)
	}
	op.Set("OP", plainOP)
	if raw, _ := mem.Get("GH"); !keyring.IsSealed(raw) {
		t.Fatal("GH isn't encrypted")
	}
	a.kr = keyring.NewRouter(keyring.PlatformDefault(), keyring.PlatformDefault(), map[string]string{"OP": keyring.OnePasswordName}, func(name string) (keyring.Backend, error) {
		if name == keyring.OnePasswordName {
			return op, nil
		}
		return k, nil
	})
	return a, out, k, mem
}

// Everything that reads a stored value without the shim gets the key, never
// its encrypted copy: to compare, to search, to hand on.
func TestDirectReadersGetTheKey(t *testing.T) {
	a, out, _, mem := sealedApp(t)
	f, _ := a.load()

	// cleanup, and scan-rc's comparison: what is on disk is compared with this.
	got, err := a.storedValues(f, &cleanupPlan{}, nil)
	if err != nil || got["GH"] != sealedGH {
		t.Errorf("cleanup: %q %v", got["GH"], err)
	}
	// commit-check, and the check of outgoing requests (both quietSecrets).
	q := a.quietSecrets(f, 5*time.Second)
	if len(q.secrets) != 1 || q.secrets[0].Value != sealedGH || len(q.failed) != 0 {
		t.Errorf("commit-check: %+v", q)
	}
	// rotate: "the same value" is the key's, not the encrypted copy's.
	if _, err := a.rotateValue("GH", sealedGH, nil, "cli"); err == nil || !strings.Contains(err.Error(), "identical") {
		t.Errorf("rotate to the same key: %v", err)
	}
	if orphan(a.kr, "GH", sealedGH) || !orphan(a.kr, "GH", "another-value-0123456789") {
		t.Error("add --force compares with the encrypted copy")
	}
	// The broker's move: the app's install (JSON), and the migrate script (lines).
	pol := filepath.Join(t.TempDir(), "pol.json")
	os.WriteFile(pol, []byte(`{"GH": {"hosts": ["api.github.com"]}}`), 0o600)
	if err := a.brokerExport([]string{"--policy", pol, "GH"}); err != nil {
		t.Fatal(err)
	}
	var req broker.SetupRequest
	if err := json.Unmarshal(out.Bytes(), &req); err != nil || len(req.Keys) != 1 || req.Keys[0].ValueHex != hex.EncodeToString([]byte(sealedGH)) {
		t.Errorf("broker export: %+v %v", req, err)
	}
	out.Reset()
	if err := a.brokerExport([]string{"--lines", "GH", "OP", "NONE"}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "GH "+hex.EncodeToString([]byte(sealedGH))+"\n" {
		t.Errorf("broker export --lines: %q", out)
	}
	// The app's Copy button.
	out.Reset()
	if err := a.cmdValue([]string{"GH"}); err != nil || out.String() != sealedGH {
		t.Errorf("_value: %q %v", out, err)
	}
	if err := a.cmdValue([]string{"OP"}); err == nil {
		t.Error("_value read a key from 1Password")
	}
	// Moves between stores: out to 1Password and back in, encrypted again.
	out.Reset()
	if err := a.cmdMigrate([]string{"--to", "1password", "GH"}); err != nil {
		t.Fatal(err)
	}
	op, _ := a.kr.Backend(keyring.OnePasswordName)
	if v, _ := op.Get("GH"); v != sealedGH {
		t.Errorf("1Password got %q", v)
	}
	if err := a.cmdMigrate([]string{"--to", "keychain", "GH", "OP"}); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]string{"GH": sealedGH, "OP": plainOP} {
		raw, _ := mem.Get(n)
		if v, err := a.kr.Get(n); !keyring.IsSealed(raw) || v != want {
			t.Errorf("%s back in the keychain: encrypted %v, %q %v", n, keyring.IsSealed(raw), v, err)
		}
	}
	if b, _ := os.ReadFile(config.TokensFile()); bytes.Contains(b, []byte(keyring.SealMark)) || bytes.Contains(out.Bytes(), []byte(keyring.SealMark)) {
		t.Error("an encrypted copy reached a file or the output")
	}
}

// The decoys in the keychain are opened without the router, so they stay
// plain: one that is stolen and used still trips.
func TestDecoysStayPlain(t *testing.T) {
	mem := keyring.NewMemory()
	k := decoyKeychain{mem}
	if err := k.Set("AWS_DECOY", "decoy-value-0123456789"); err != nil {
		t.Fatal(err)
	}
	if raw, _ := mem.Get("AWS_DECOY"); raw != "decoy-value-0123456789" {
		t.Errorf("a decoy was encrypted: %q", raw)
	}
	if keyring.SealedBackend(k.b) != nil {
		t.Error("decoys go through the encrypting keychain")
	}
}

// The way out, and back: plain for an uninstall or a downgrade, and from then
// on; then encrypted again.
func TestMigratePlainAndEncrypted(t *testing.T) {
	a, out, k, mem := sealedApp(t)
	mem.Set("OLD", "old-value-0123456789abcdefghij")
	if err := a.cmdMigrate([]string{"--to", "keychain", "--plain"}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := mem.Get("GH"); raw != sealedGH {
		t.Fatalf("GH is %q", raw)
	}
	if s, _ := a.load(); !s.Settings.KeychainPlain {
		t.Error("the choice isn't kept")
	}
	if !strings.Contains(out.String(), "GH") || !strings.Contains(out.String(), "plain again") || !strings.Contains(out.String(), "--encrypted") {
		t.Errorf("output: %s", out)
	}
	// From now on nothing is encrypted, not even at first use.
	a.kr.Get("GH")
	k.Set("NEW", "new-value-0123456789abcdefghij")
	for _, n := range []string{"GH", "NEW"} {
		if raw, _ := mem.Get(n); keyring.IsSealed(raw) {
			t.Errorf("%s encrypted after --plain", n)
		}
	}
	out.Reset()
	if err := a.cmdMigrate([]string{"--to", "keychain", "--encrypted", "GH"}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := mem.Get("GH"); !keyring.IsSealed(raw) {
		t.Error("GH not encrypted again")
	}
	if s, _ := a.load(); s.Settings.KeychainPlain {
		t.Error("still plain in the settings")
	}
	for _, bad := range [][]string{{"--to", "1password", "--plain"}, {"--to", "keychain", "--plain", "--encrypted"}, {"--to", "keychain", "--plain", "--keep-old"}} {
		var u usageError
		if err := a.cmdMigrate(bad); !errors.As(err, &u) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

func TestDoctorSaysWhatIsEncrypted(t *testing.T) {
	a, _, k, mem := sealedApp(t)
	mem.Set("OLD", "old-value-0123456789abcdefghij")
	run := func() doctorCheck {
		d := &doctor{a: a, wait: 5 * time.Second}
		d.f, _ = a.load()
		d.sealing([]string{"GH", "OLD"})
		if len(d.out) != 1 {
			t.Fatalf("doctor: %+v", d.out)
		}
		return d.out[0]
	}
	if c := run(); c.Status != "ok" || !strings.Contains(c.Detail, "1 encrypted, 1 key will be encrypted at the next use") {
		t.Errorf("%+v", c)
	}
	k.S.(*testSealer).not = touchid.OtherCopy{Path: "/opt/homebrew/bin/ocluso"}
	if c := run(); c.Status != "warn" || !strings.Contains(c.Detail, "/opt/homebrew/bin/ocluso") {
		t.Errorf("another copy: %+v", c)
	}
	k.S.(*testSealer).not = touchid.ErrCantTie
	if c := run(); c.Status != "ok" || !strings.Contains(c.Detail, "isn't signed") {
		t.Errorf("unsigned: %+v", c)
	}
	k.S.(*testSealer).not = nil
	k.Plain = true
	if c := run(); c.Status != "ok" || !strings.Contains(c.Detail, "as you chose") {
		t.Errorf("plain: %+v", c)
	}
	k.Plain = false
	k.Reseal("OLD")
	if c := run(); c.Status != "ok" || !strings.Contains(c.Detail, "2 keys encrypted") {
		t.Errorf("all: %+v", c)
	}
	// A copy that can't open them (another process: nothing opened yet): said, with what to use instead.
	*k = keyring.Sealed{Inner: mem, Service: "ocluso-unit-test"}
	if c := run(); c.Status != "fail" || !strings.Contains(c.Fix, "migrate --to keychain --plain") {
		t.Errorf("can't open: %+v", c)
	}
}

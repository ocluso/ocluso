package keyring_test

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// memSealer seals as the helper does, with a secret of the test's own.
type memSealer struct {
	secret   string
	not      error // what Sealable says
	broken   bool  // Seal fails
	unseals  int
	sealings int
}

func (m *memSealer) Sealable() error { return m.not }
func (m *memSealer) Seal(service, account, value string) (string, error) {
	m.sealings++
	if m.broken {
		return "", errors.New("the helper failed")
	}
	return touchid.SealValue([]byte(m.secret), service, account, value)
}
func (m *memSealer) Unseal(service, account, sealed string) (string, error) {
	m.unseals++
	return touchid.UnsealValue([]byte(m.secret), service, account, sealed)
}

const value = "made-up-0123456789abcdefghijklmnopqrstuv"

func sealedMem(t *testing.T, s keyring.Sealer) (*keyring.Sealed, *keyring.Memory) {
	mem := keyring.NewMemory()
	return &keyring.Sealed{Inner: mem, Service: "ocluso", S: s, Locks: filepath.Join(t.TempDir(), "seal.lock")}, mem
}

func TestSealedSetAndGet(t *testing.T) {
	s := &memSealer{secret: "mac-1"}
	k, mem := sealedMem(t, s)
	if err := k.Set("GH", value); err != nil {
		t.Fatal(err)
	}
	raw, _ := mem.Get("GH")
	if !strings.HasPrefix(raw, keyring.SealV1) || strings.Contains(raw, value) {
		t.Fatalf("the keychain holds %q", raw)
	}
	if v, err := k.Get("GH"); err != nil || v != value {
		t.Fatalf("got %q, %v", v, err)
	}
	// Opened once per process: a second read asks the helper no more.
	n := s.unseals
	k.Get("GH")
	if s.unseals != n {
		t.Error("the same sealed copy went to the helper twice")
	}
	// A key is a key: ocluso's own sealed copy isn't stored as one.
	if err := k.Set("GH", raw); !errors.Is(err, keyring.ErrNotAKey) {
		t.Errorf("a sealed copy stored as a key: %v", err)
	}
}

// A plain value from before is used as it is, then sealed on that first use.
func TestSealedOnFirstUse(t *testing.T) {
	s := &memSealer{secret: "mac-1"}
	k, mem := sealedMem(t, s)
	mem.Set("OLD", value)
	if v, err := k.Get("OLD"); err != nil || v != value {
		t.Fatalf("got %q, %v", v, err)
	}
	raw, _ := mem.Get("OLD")
	if !keyring.IsSealed(raw) {
		t.Fatalf("not sealed on first use: %q", raw)
	}
	if v, err := (&keyring.Sealed{Inner: mem, Service: "ocluso", S: s}).Get("OLD"); err != nil || v != value {
		t.Fatalf("another process: %q, %v", v, err)
	}
}

// Nothing is sealed while it can't be, or when the person said no; what is
// sealed still opens.
func TestSealedStaysPlain(t *testing.T) {
	for name, k := range map[string]func(*keyring.Sealed){
		"another copy": func(k *keyring.Sealed) {
			k.S.(*memSealer).not = errors.New("another copy of ocluso, /x/ocluso, couldn't open them")
		},
		"turned off":   func(k *keyring.Sealed) { k.Plain = true },
		"helper fails": func(k *keyring.Sealed) { k.S.(*memSealer).broken = true },
	} {
		s := &memSealer{secret: "mac-1"}
		x, mem := sealedMem(t, s)
		before, _ := touchid.SealValue([]byte("mac-1"), "ocluso", "WAS", value)
		mem.Set("WAS", before)
		mem.Set("OLD", value)
		k(x)
		if v, err := x.Get("OLD"); err != nil || v != value {
			t.Fatalf("%s: %q, %v", name, v, err)
		}
		if err := x.Set("NEW", value); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, n := range []string{"OLD", "NEW"} {
			if raw, _ := mem.Get(n); raw != value {
				t.Errorf("%s: %s is %q", name, n, raw)
			}
		}
		if v, err := x.Get("WAS"); err != nil || v != value {
			t.Errorf("%s: a sealed key doesn't open: %q, %v", name, v, err)
		}
	}
}

// A copy without the helper's secret says so, and never hands out the sealed
// copy as if it were the key.
func TestSealedElsewhere(t *testing.T) {
	mem := keyring.NewMemory()
	s, _ := touchid.SealValue([]byte("mac-1"), "ocluso", "GH", value)
	mem.Set("GH", s)
	for name, k := range map[string]*keyring.Sealed{
		"no helper":  {Inner: mem, Service: "ocluso"},
		"other key":  {Inner: mem, Service: "ocluso", S: &memSealer{secret: "mac-2"}},
		"other item": {Inner: mem, Service: "ocluso-other", S: &memSealer{secret: "mac-1"}},
	} {
		v, err := k.Get("GH")
		if err == nil || v != "" {
			t.Errorf("%s: %q, %v", name, v, err)
		}
		if v, err := keyring.GetWithin(k, "GH", time.Second); err == nil || v != "" {
			t.Errorf("%s, in the background: %q, %v", name, v, err)
		}
		if raw, _ := mem.Get("GH"); raw != s {
			t.Errorf("%s: the sealed copy changed", name)
		}
	}
	if _, err := (&keyring.Sealed{Inner: mem, Service: "ocluso"}).Get("GH"); !errors.Is(err, keyring.ErrSealedHere) || !strings.Contains(err.Error(), "still there") {
		t.Errorf("an unsigned copy says: %v", err)
	}
	// Moved to another item, a sealed copy doesn't open there.
	mem.Set("OTHER", s)
	if v, err := (&keyring.Sealed{Inner: mem, Service: "ocluso", S: &memSealer{secret: "mac-1"}}).Get("OTHER"); err == nil || v != "" {
		t.Errorf("a sealed copy opened in another item: %q", v)
	}
}

// replacing gives one value the first time, another from then on: a key
// rotated by another command between two reads.
type replacing struct {
	keyring.Backend
	gets int
}

func (r *replacing) Get(name string) (string, error) {
	r.gets++
	if r.gets == 1 {
		return value, nil
	}
	return r.Backend.Get(name)
}

func TestSealedLeavesANewValue(t *testing.T) {
	mem := keyring.NewMemory()
	mem.Set("GH", "the-new-value-0123456789")
	k := &keyring.Sealed{Inner: &replacing{Backend: mem}, Service: "ocluso", S: &memSealer{secret: "mac-1"}}
	if v, _ := k.Get("GH"); v != value {
		t.Fatal(v)
	}
	if raw, _ := mem.Get("GH"); raw != "the-new-value-0123456789" {
		t.Errorf("sealing the old value overwrote the new one: %q", raw)
	}
}

// tooLong takes values up to max bytes, as the keychain CLI does.
type tooLong struct {
	keyring.Backend
	max int
}

func (b tooLong) Set(name, v string) error {
	if len(v) > b.max {
		return keyring.ErrTooLong{Max: b.max}
	}
	return b.Backend.Set(name, v)
}

// A value that fits only plain is stored plain.
func TestSealedTooLong(t *testing.T) {
	mem := keyring.NewMemory()
	k := &keyring.Sealed{Inner: tooLong{mem, 60}, Service: "ocluso", S: &memSealer{secret: "mac-1"}}
	if err := k.Set("LONG", value); err != nil {
		t.Fatal(err)
	}
	if raw, _ := mem.Get("LONG"); raw != value {
		t.Errorf("stored %q", raw)
	}
	if err := k.Set("LONGER", strings.Repeat("x", 61)); !errors.As(err, new(keyring.ErrTooLong)) {
		t.Errorf("too long even plain: %v", err)
	}
}

func TestSealedWayOutAndBack(t *testing.T) {
	s := &memSealer{secret: "mac-1"}
	k, mem := sealedMem(t, s)
	k.Set("GH", value)
	k.Plain = true
	if done, err := k.Unseal("GH"); !done || err != nil {
		t.Fatal(done, err)
	}
	if raw, _ := mem.Get("GH"); raw != value {
		t.Fatalf("still sealed: %q", raw)
	}
	if done, err := k.Unseal("GH"); done || err != nil {
		t.Errorf("plain twice: %v %v", done, err)
	}
	if _, err := k.Reseal("GH"); err == nil {
		t.Error("sealed although it was turned off")
	}
	k.Plain = false
	if done, err := k.Reseal("GH"); !done || err != nil {
		t.Fatal(done, err)
	}
	if v, err := k.Get("GH"); err != nil || v != value {
		t.Fatalf("%q %v", v, err)
	}
	if done, _ := k.Reseal("GH"); done {
		t.Error("sealed twice")
	}
}

// Background checks (commit-check, outgoing requests) read sealed keys too,
// in time, and seal nothing on the way.
func TestSealedWithin(t *testing.T) {
	s := &memSealer{secret: "mac-1"}
	k, mem := sealedMem(t, s)
	k.Set("GH", value)
	mem.Set("OLD", value)
	for _, n := range []string{"GH", "OLD"} {
		if v, err := keyring.GetWithin(k, n, time.Second); err != nil || v != value {
			t.Errorf("%s: %q %v", n, v, err)
		}
		if has, err := keyring.Has(k, n, time.Second); !has || err != nil {
			t.Errorf("has %s: %v", n, err)
		}
	}
	if raw, _ := mem.Get("OLD"); raw != value {
		t.Error("a background read sealed a key")
	}
}

// What the router hands on, to commands and to what remembers values seen
// (seen, the trail), is the key, never its sealed copy.
func TestRouterSeesPlainValues(t *testing.T) {
	s := &memSealer{secret: "mac-1"}
	k, _ := sealedMem(t, s)
	var seen []string
	r := keyring.NewRouter("kc", "kc", map[string]string{}, func(string) (keyring.Backend, error) { return k, nil })
	r.Seen = func(name, v string, use bool, err error) { seen = append(seen, v) }
	if err := r.Set("GH", value); err != nil {
		t.Fatal(err)
	}
	for _, read := range []func(string) (string, error){r.Get, r.Fetch} {
		if v, err := read("GH"); err != nil || v != value {
			t.Errorf("%q %v", v, err)
		}
	}
	for _, v := range seen {
		if v != value {
			t.Errorf("seen: %q", v)
		}
	}
}

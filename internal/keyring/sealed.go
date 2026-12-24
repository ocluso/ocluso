package keyring

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// A Standard key is a login keychain item that trusts /usr/bin/security,
// because ocluso reads it with that program. So any program running as the
// user can read it the same way, and macOS neither asks nor logs it. Where
// ocluso's signed helper can, it seals the value with a secret that macOS gives
// only to the helper (touchid/seal.swift): the item then holds bytes that are
// of no use without asking ocluso, which logs the read and applies its rules.
// A seatbelt, not a wall: a program running as the user can still ask ocluso.

// SealMark starts every sealed value, whatever its version. People see it as
// "encrypted": ocluso's Sealed level is another thing (the key holder).
const SealMark = "ocluso-enc-"

// SealV1 starts a value sealed in the first format: AES-GCM under a key
// derived from the helper's secret for this one item (HKDF over the service
// and account name).
const SealV1 = SealMark + "1:"

// IsSealed reports whether v is a sealed value, not a key.
func IsSealed(v string) bool { return strings.HasPrefix(v, SealMark) }

// Sealer seals and opens values with the signed helper's secret.
type Sealer interface {
	// Sealable says why values must stay plain for now, or nil.
	Sealable() error
	Seal(service, account, value string) (string, error)
	Unseal(service, account, sealed string) (string, error)
}

// ErrSealedHere means that this copy of ocluso can't open a sealed value.
var ErrSealedHere = errors.New("it was encrypted by ocluso as its developer signed it, and this copy of ocluso can't open it. Use that one (the app's, or Homebrew's at the same version), or with that one store keys plain first: ocluso migrate --to keychain --plain. The key is still there")

// ErrNotAKey refuses to store a sealed value as if it were a key.
var ErrNotAKey = errors.New("this is ocluso's encrypted copy of a key, as `security` shows it, not the key itself. Give the key")

// Sealed keeps the values of Inner sealed where its Sealer can, and opens
// sealed values whatever the settings. A plain value is used as it is, then
// sealed in place on that first use, with no question.
type Sealed struct {
	Inner   Backend
	Service string
	S       Sealer // nil: nothing is sealed here, and a sealed value can't be opened
	// Plain: the person turned sealing off (ocluso migrate --to keychain
	// --plain). Nothing more is sealed; what is sealed still opens.
	Plain bool
	// Locks is a file that keeps two commands from replacing the same item at
	// once, so that sealing an old value never overwrites a new one.
	Locks string

	mu     sync.Mutex
	opened map[string]opened // what this process saw: no second helper call
}

type opened struct{ sealed, plain string }

// SealedBackend returns b as a Sealed backend, or nil.
func SealedBackend(b Backend) *Sealed {
	s, _ := b.(*Sealed)
	return s
}

func (k *Sealed) Description() string { return k.Inner.Description() }

// Sealing says why new values stay plain, or nil.
func (k *Sealed) Sealing() error {
	switch {
	case k.S == nil:
		return errors.New("this ocluso has no signed helper to encrypt keys with")
	case k.Plain:
		return errors.New("you turned encryption off: ocluso migrate --to keychain --plain")
	}
	return k.S.Sealable()
}

// Raw is the item as the keychain holds it: sealed or plain. Never hand it on.
func (k *Sealed) Raw(name string) (string, error) { return k.Inner.Get(name) }

func (k *Sealed) Get(name string) (string, error) {
	s, err := k.Inner.Get(name)
	if err != nil {
		return "", err
	}
	if !IsSealed(s) {
		k.sealOld(name, s)
		return s, nil
	}
	return k.Open(name, s)
}

// Open opens a sealed value of name, as the keychain holds it.
func (k *Sealed) Open(name, sealed string) (string, error) {
	if !IsSealed(sealed) {
		return sealed, nil
	}
	k.mu.Lock()
	o, ok := k.opened[name]
	k.mu.Unlock()
	if ok && o.sealed == sealed {
		return o.plain, nil
	}
	if k.S == nil {
		return "", ErrSealedHere
	}
	v, err := k.S.Unseal(k.Service, name, sealed)
	if err != nil {
		return "", err
	}
	if IsSealed(v) { // never a key, whatever the helper says
		return "", errors.New("the encrypted copy opened to another encrypted copy; store the key again: ocluso rotate " + name)
	}
	k.remember(name, sealed, v)
	return v, nil
}

func (k *Sealed) remember(name, sealed, plain string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.opened == nil {
		k.opened = map[string]opened{}
	}
	k.opened[name] = opened{sealed, plain}
}

func (k *Sealed) forget(name string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.opened, name)
}

// Set stores value, sealed where it can be. If sealing fails, the value is
// stored plain: a key is never lost for a seatbelt.
func (k *Sealed) Set(name, value string) error {
	if IsSealed(value) {
		return ErrNotAKey
	}
	unlock, err := k.writing(10 * time.Second)
	if err != nil {
		return err
	}
	defer unlock()
	k.forget(name)
	if k.Sealing() == nil {
		if err := k.storeSealed(name, value); err == nil {
			return nil
		}
	}
	return k.Inner.Set(name, value)
}

// storeSealed seals value into name's item and checks that it opens again to
// value. Otherwise it leaves an error, and the caller stores it plain.
func (k *Sealed) storeSealed(name, value string) error {
	s, err := k.S.Seal(k.Service, name, value)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(s, SealV1) {
		return errors.New("the helper gave no encrypted copy")
	}
	if err := k.Inner.Set(name, s); err != nil { // the keychain's Set reads it back
		return err
	}
	if v, err := k.S.Unseal(k.Service, name, s); err != nil || v != value {
		return errors.New("the encrypted copy did not open to the key")
	}
	k.remember(name, s, value)
	return nil
}

// sealOld seals a plain value that was just read, in place. Anything that goes
// wrong leaves it as it was: plain, and in use.
func (k *Sealed) sealOld(name, plain string) {
	if plain == "" || k.Sealing() != nil {
		return
	}
	unlock, err := k.writing(2 * time.Second)
	if err != nil {
		return
	}
	defer unlock()
	if now, err := k.Inner.Get(name); err != nil || now != plain {
		return // replaced meanwhile: leave the new one alone
	}
	if err := k.storeSealed(name, plain); err != nil {
		k.forget(name)
		if now, gerr := k.Inner.Get(name); gerr != nil || now != plain {
			_ = k.Inner.Set(name, plain)
		}
	}
}

// Reseal seals name's value now, if it is plain. It reports whether it did.
func (k *Sealed) Reseal(name string) (bool, error) {
	if err := k.Sealing(); err != nil {
		return false, err
	}
	s, err := k.Inner.Get(name)
	if err != nil || IsSealed(s) {
		return false, err
	}
	k.sealOld(name, s)
	if s, err = k.Inner.Get(name); err == nil && !IsSealed(s) {
		err = errors.New("it could not be encrypted, and stays plain")
	}
	return err == nil, err
}

// Unseal stores name's value plain again. It reports whether it was sealed.
func (k *Sealed) Unseal(name string) (bool, error) {
	unlock, err := k.writing(10 * time.Second)
	if err != nil {
		return false, err
	}
	defer unlock()
	s, err := k.Inner.Get(name)
	if err != nil || !IsSealed(s) {
		return false, err
	}
	v, err := k.Open(name, s)
	if err != nil {
		return false, err
	}
	if err := k.Inner.Set(name, v); err != nil { // read back by the keychain's Set
		_ = k.Inner.Set(name, s)
		return false, err
	}
	k.forget(name)
	return true, nil
}

func (k *Sealed) Delete(name string) error {
	k.forget(name)
	return k.Inner.Delete(name)
}

// writing waits for the lock that keeps two writers of one keychain apart.
func (k *Sealed) writing(wait time.Duration) (done func(), err error) {
	if k.Locks == "" {
		return func() {}, nil
	}
	_ = os.MkdirAll(filepath.Dir(k.Locks), 0o700) // the first key: no settings yet
	f, err := os.OpenFile(k.Locks, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for end := time.Now().Add(wait); ; time.Sleep(20 * time.Millisecond) {
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return func() { f.Close() }, nil
		}
		if time.Now().After(end) {
			f.Close()
			return nil, errors.New("another ocluso is storing a key; try again")
		}
	}
}

// openWithin opens a sealed value, but not for long.
func (k *Sealed) openWithin(name, sealed string, wait time.Duration) (string, error) {
	type answer struct {
		v   string
		err error
	}
	c := make(chan answer, 1)
	go func() { v, err := k.Open(name, sealed); c <- answer{v, err} }()
	select {
	case r := <-c:
		return r.v, r.err
	case <-time.After(wait):
		return "", ErrSlow
	}
}

// ErrTooLong means that a value doesn't fit in the store.
type ErrTooLong struct{ Max int }

func (e ErrTooLong) Error() string {
	return fmt.Sprintf("value too long for the macOS keychain CLI (%d bytes max)", e.Max)
}

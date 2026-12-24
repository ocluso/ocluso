package touchid

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// An enclave key comes as a blob that any program can load, and then ask for
// Touch ID in words of its own. A signed helper ties the blob to itself: it
// encrypts it with a secret that macOS gives to no other program
// (touchid/tie.swift). Here a tied blob is as opaque as one that isn't.

var tieMark = []byte("ocluso-tied-1:")

func tied(blob []byte) bool { return bytes.HasPrefix(blob, tieMark) }

// Tied says whether only ocluso's signed helper can load the key of a sealed
// copy, as the keychain holds it.
func Tied(sealed string) bool {
	blob, _, _, err := split(sealed)
	return err == nil && tied(blob)
}

// ErrTied: this helper can't open a key that a signed one tied to itself.
var ErrTied = errors.New("this key opens only with ocluso as its developer signed it, and this copy isn't. Use the one from the app or Homebrew, updated to the same version. The key is still there")

// ErrTieSecret: the helper can't read its own secret in the login keychain.
var ErrTieSecret = errors.New("the Touch ID helper can't read its own secret in your login keychain, which this key needs. If the item ocluso-touch-id-helper was deleted, store the key again: ocluso rotate NAME")

// ErrCantTie: this helper ties no keys, as it isn't signed by a developer.
var ErrCantTie = errors.New("this copy of ocluso isn't signed by its developer")

// Tieable says why keys can't be tied to the helper, or nil. Each other copy of
// ocluso must be able to open them too, or a key used in the app would stop
// working in the terminal: so each one's helper is asked whether it reads the
// same secret. A copy without a helper opens no Touch ID key anyway.
func Tieable(others []string) error { return agree(others, false) }

// agree says why another copy of ocluso, or this one, couldn't open what this
// helper ties (or, with seal, seals), or nil.
func agree(others []string, seal bool) error {
	me, err := Helper()
	if err != nil {
		return err
	}
	return agreeAt(me, others, seal)
}

// agreeAt is agree for the helper at me.
func agreeAt(me string, others []string, seal bool) error {
	own, err := callHelper(me, request{Do: "status", Tie: true}, 10*time.Second)
	if err != nil {
		return err
	}
	if own.Tie == "" {
		return ErrCantTie
	}
	if seal && own.Seal < sealFormat {
		return errors.New("this copy's Touch ID helper doesn't encrypt keys; reinstall ocluso")
	}
	self, _ := os.Executable()
	seen := map[string]bool{realPath(me): true}
	for _, o := range others {
		if seal && realPath(o) == realPath(self) {
			continue
		}
		h := helperOf(realPath(o))
		if h == "" {
			// A copy without a helper can't open an encrypted value, though it
			// reads Standard keys all the same.
			if fi, err := os.Stat(o); seal && err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
				return OtherCopy{o, ": it has no Touch ID helper"}
			}
			continue
		}
		if seen[realPath(h)] {
			continue
		}
		seen[realPath(h)] = true
		if r, err := callHelper(h, request{Do: "status", Tie: true}, 10*time.Second); err != nil || r.Tie != own.Tie || seal && r.Seal < sealFormat {
			return OtherCopy{o, ""}
		}
	}
	return nil
}

// OtherCopy: another copy of ocluso on this Mac couldn't open them.
type OtherCopy struct{ Path, Why string }

func (e OtherCopy) Error() string {
	return fmt.Sprintf("another copy of ocluso, %s, couldn't open them%s. Update it, or remove it", e.Path, e.Why)
}

// Copies are the places of other copies of ocluso on this Mac: the app's, the
// usual folders for programs, PATH, and extra (what the shims start). Many of
// them don't exist, or are this one.
func Copies(home string, extra ...string) []string {
	if t, ok := testCopies(); ok {
		return t
	}
	out := append([]string{}, extra...)
	for _, d := range []string{"/Applications", filepath.Join(home, "Applications")} {
		out = append(out, filepath.Join(d, "Ocluso.app", "Contents", "Resources", "ocluso"))
	}
	dirs := []string{"/opt/homebrew/bin", "/usr/local/bin", filepath.Join(home, ".local", "bin")}
	for _, d := range append(dirs, filepath.SplitList(os.Getenv("PATH"))...) {
		if filepath.IsAbs(d) { // never a program from the folder someone happens to be in
			out = append(out, filepath.Join(d, "ocluso"))
		}
	}
	return out
}

func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

// ErrNoMAC: the helper here makes no check values. It isn't signed by a
// developer (built from source, Linux), is older than this ocluso, or answers
// another copy of ocluso.
var ErrNoMAC = errors.New("this copy of ocluso has no signed Touch ID helper that can vouch for its records")

// MAC is a check value of data that only the signed helper can make, with its
// own secret, and only for ocluso signed by the same developer. It asks
// nothing. ocluso's record of its settings uses it (internal/record).
func MAC(data []byte) ([]byte, error) {
	if _, err := Helper(); err != nil {
		return nil, ErrNoMAC
	}
	r, err := call(request{Do: "mac", Data: data}, 10*time.Second)
	switch {
	case err == nil && len(r.MAC) == 32:
		return r.MAC, nil
	case err == nil, errors.Is(err, ErrTied), errors.Is(err, ErrNotOcluso), strings.Contains(err.Error(), "bad request"):
		return nil, ErrNoMAC // an older helper says "bad request"
	}
	return nil, err
}

// Tieable is Tieable for this Mac's copies, asked once per command.
func (b *Backend) Tieable() error {
	b.tieOnce.Do(func() {
		var others []string
		if b.Others != nil {
			others = b.Others()
		}
		b.tieErr = Tieable(others)
	})
	return b.tieErr
}

func (b *Backend) tieable() bool { return b.Tieable() == nil }

// tieOpened ties the lock of a sealed copy that was just opened, in place: the
// enclave key and the value's encryption stay as they were proven, so nobody is
// asked again. It returns the copy the keychain holds now. If anything goes
// wrong, that is the one it was given.
func (b *Backend) tieOpened(name, s string) string {
	blob, eph, box, err := split(s)
	if err != nil || tied(blob) || !b.tieable() {
		return s
	}
	r, err := call(request{Do: "tie", Blob: blob}, 15*time.Second)
	if err != nil || !tied(r.Blob) {
		return s
	}
	n := join(r.Blob, eph, box)
	unlock, err := b.writing(2 * time.Second)
	if err != nil {
		return s
	}
	defer unlock()
	if now, err := b.Inner.Get(name); err != nil || now != s {
		return s // replaced meanwhile: leave the new one alone
	}
	if err := b.Inner.Set(name, n); err == nil {
		if got, err := b.Inner.Get(name); err == nil && got == n {
			return n
		}
	}
	_ = b.Inner.Set(name, s)
	return s
}

// writing keeps two commands from replacing sealed copies at the same time, so
// that tying an old copy never overwrites a new key.
func (b *Backend) writing(wait time.Duration) (done func(), err error) {
	if b.Locks == "" {
		return func() {}, nil
	}
	f, err := os.OpenFile(b.Locks+".write", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for end := time.Now().Add(wait); ; time.Sleep(20 * time.Millisecond) {
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return func() { f.Close() }, nil
		}
		if time.Now().After(end) {
			f.Close()
			return nil, errors.New("another ocluso is storing a Touch ID key; try again")
		}
	}
}

package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// storeNewToken writes value to the token's store and records metadata.
// storeName "" uses the default store. detect fills the provider from the
// value's format. Shared by `add` and the MCP request_token flow.
func (a *App) storeNewToken(t *store.Token, value, storeName string, detect bool, via string) (backendDesc, detected string, err error) {
	if detect && t.Provider == "" {
		if d := checks.Detect(value, t.Env...); d != "" {
			t.Provider, detected = d, d
		}
	}
	if err := checkStandIn(&store.File{}, t); err != nil {
		return "", "", err
	}
	if err := checkShort(&store.File{}, t); err != nil {
		return "", "", err
	}
	jwtExpiry(t, value)
	kr, err := a.keyring()
	if err != nil {
		return "", "", err
	}
	if storeName != "" {
		kr.Assign(t.Name, storeName)
	}
	t.Store = kr.StoreName(t.Name)
	if err := kr.Set(t.Name, value); err != nil {
		return "", "", err
	}
	b, err := kr.For(t.Name)
	if err != nil {
		return "", "", err
	}
	if err := a.update(func(f *store.File) error {
		if err := f.Conflict(t); err != nil {
			return err
		}
		if x := f.Get(t.Name); x != nil && t.ID == "" { // --force: the same key, written again
			t.ID, t.Version = x.ID, max(t.Version, x.Version)
		}
		if t.Store == touchid.StoreName {
			f.Note(t, value, a.Now().UTC())
		} else if t.Store == keyring.OnePasswordName {
			f.Remember(t, value)
		}
		if o := shortPartner(f, t); o != nil && (o.ShortLived || t.ShortLived) { // one key
			o.ShortLived, t.ShortLived = true, true
		}
		f.Put(t)
		f.Unretire(value)
		a.syncShims(f)
		return nil
	}); err != nil {
		return "", "", err
	}
	a.audit(audit.Entry{Event: "add", Via: via, Tokens: []string{t.Name}, Result: "provider " + firstNonEmpty(t.Provider, "none")})
	return b.Description(), detected, nil
}

// orphan reports whether the keychain holds another value under a name ocluso
// has no record of, for example after its folder was deleted. Storing would
// overwrite what may be the only copy.
func orphan(kr *keyring.Router, name, value string) bool {
	if !keyring.Quiet(kr.StoreName(name)) {
		return false
	}
	v, err := kr.Get(name)
	return err == nil && v != "" && v != value
}

// rotateValue replaces a token's value and records the rotation.
// expires (optional) sets a manual expiry. Shared by `rotate` and MCP.
func (a *App) rotateValue(name, value string, expires *time.Time, via string) (time.Time, error) {
	kr, err := a.keyring()
	if err != nil {
		return time.Time{}, err
	}
	old, err := kr.Get(name)
	f, lerr := a.load()
	if lerr != nil {
		return time.Time{}, lerr
	}
	if l := f.Locked(value); err == nil && old == value || l != nil && l.Name == name {
		return time.Time{}, errors.New("the new value is identical to the stored one; nothing rotated")
	}
	if err := kr.Set(name, value); err != nil {
		return time.Time{}, err
	}
	now := a.Now().UTC()
	if err := a.recordRotation(name, old, value, expires, now, via); err != nil {
		return now, err
	}
	a.updateSpare(f.Get(name), value)
	return now, nil
}

// recordRotation updates the metadata after a new value was stored.
func (a *App) recordRotation(name, old, value string, expires *time.Time, now time.Time, via string) error {
	err := a.update(func(f *store.File) error {
		t := f.Get(name)
		if t == nil {
			return fmt.Errorf("token %s disappeared", name)
		}
		if kr, err := a.keyring(); err == nil && (kr.StoreName(name) == touchid.StoreName) != isTouch(t) {
			return fmt.Errorf("%s was moved by another command just now, so the new value may not be in use; run the rotation again", name)
		}
		f.Unretire(value)
		if isTouch(t) {
			f.Note(t, value, now) // retires the one before by its fingerprint
		} else {
			f.Retire(t, old, now)
			if t.Store == keyring.OnePasswordName || t.From != "" { // not read to compare: known by its fingerprint
				f.Remember(t, value)
			}
		}
		t.Renew(now)
		t.Cleaned = false // the new value has not been in a file yet
		// What the user said about the value before does not go for this one.
		if n := t.ReplaceNote; n != nil {
			if n.Left = false; n.Old == "" {
				t.ReplaceNote = nil
			}
		}
		t.LastCheck, t.CancelledAt = nil, nil
		if t.ExpirySource != "manual" {
			t.ExpiresAt, t.ExpirySource = nil, ""
		}
		if expires != nil {
			t.ExpiresAt, t.ExpirySource = expires, "manual"
		}
		jwtExpiry(t, value)
		return nil
	})
	if err == nil {
		a.audit(audit.Entry{Event: "rotate", Via: via, Tokens: []string{name}})
	}
	return err
}

// refuseRetired stops a value that was already rotated out from being stored
// again: pasting the old key instead of the new one is an easy mistake.
func (a *App) refuseRetired(value string) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	if t, at := f.Retired(value); t != nil {
		return fmt.Errorf("that is an old value of %s, replaced on %s; nothing was stored. If you really want it back, add --force", t.Name, at.Local().Format("2 Jan 2006"))
	}
	return nil
}

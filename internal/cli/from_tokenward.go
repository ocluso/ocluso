package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/store"
)

// migrateFromTokenward copies what was stored before the rename: values,
// metadata, settings and the audit log. It can be repeated; a token that
// already exists here is never overwritten. removeOld deletes an old value
// only when the same value can be read back from its new place.
func (a *App) migrateFromTokenward(removeOld bool) error {
	dir := config.LegacyDir()
	old, err := store.Load(filepath.Join(dir, "tokens.json"))
	if err != nil {
		return err
	}
	if len(old.Tokens) == 0 {
		a.printf("No tokenward tokens found in %s.\n", dir)
		return nil
	}
	if err := config.EnsureDir(); err != nil {
		return err
	}
	// Before anything is logged here, so the history stays in order.
	for _, n := range []string{"audit.log.1", "audit.log"} {
		if err := copyIfAbsent(filepath.Join(dir, n), filepath.Join(config.Dir(), n)); err != nil {
			return err
		}
	}
	if err := a.update(func(f *store.File) error {
		if len(f.Tokens) == 0 {
			f.Settings = old.Settings
		}
		return nil
	}); err != nil {
		return err
	}
	a.kr = nil // reopen with the copied settings
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	var failed []string
	for _, t := range old.Tokens {
		note, err := a.migrateOne(kr, t, old.Settings.OPVault, removeOld)
		if err != nil {
			failed = append(failed, t.Name)
			a.eprintf("  %-24s %v\n", t.Name, err)
			continue
		}
		a.printf("  %-24s %s\n", t.Name, note)
	}
	if len(failed) > 0 {
		return fmt.Errorf("could not migrate: %s", strings.Join(failed, ", "))
	}
	if _, err := os.Stat(filepath.Join(dir, "setup-manifest.json")); err == nil {
		a.printf("\ntokenward is still integrated with your shell and agents. Run: tokenward teardown\n")
	}
	if !removeOld {
		a.printf("\nThe old values are still stored. Once all is well: ocluso migrate --from-tokenward --remove-old\n")
	}
	return nil
}

func (a *App) migrateOne(kr *keyring.Router, t *store.Token, opVault string, removeOld bool) (string, error) {
	f, err := a.load()
	if err != nil {
		return "", err
	}
	exists := f.Get(t.Name) != nil
	if exists && (!removeOld || t.AWSProfile != "") {
		return "already here", nil
	}
	where := t.Store
	if where == "" {
		where = keyring.PlatformDefault()
	}
	var src keyring.Backend
	var value string
	if t.AWSProfile == "" {
		if src, err = keyring.OpenLegacy(where, opVault); err != nil {
			return "", err
		}
		value, err = src.Get(t.Name)
		if exists && errors.Is(err, keyring.ErrNotFound) {
			return "already here", nil
		}
		if err != nil {
			return "", fmt.Errorf("cannot read the old value: %w", err)
		}
	}
	note := "already here"
	if !exists {
		if src != nil {
			kr.Assign(t.Name, where)
			if err := kr.Set(t.Name, value); err != nil {
				return "", err
			}
		}
		if err := a.update(func(f *store.File) error {
			if err := f.Conflict(t); err != nil {
				return err
			}
			f.Put(t)
			a.syncShims(f)
			return nil
		}); err != nil {
			return "", err
		}
		a.audit(audit.Entry{Event: "add", Via: "cli", Tokens: []string{t.Name}, Result: "copied from tokenward"})
		note = "copied"
	}
	if !removeOld || src == nil {
		return note, nil
	}
	if now, err := kr.Get(t.Name); err != nil || now != value {
		return note + "; old value kept, because the one here is different", nil
	}
	if err := src.Delete(t.Name); err != nil {
		return "", fmt.Errorf("%s, but the old value could not be removed: %w", note, err)
	}
	return note + "; old value removed", nil
}

func copyIfAbsent(src, dst string) error {
	b, err := os.ReadFile(src)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = out.Write(b)
	return errors.Join(err, out.Close())
}

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// normalizeStore maps user-friendly names to backend names ("" if unknown).
func normalizeStore(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1password", "op", "onepassword":
		return keyring.OnePasswordName
	case "keychain", "macos-keychain", "secret-service", "os", "system":
		return keyring.PlatformDefault()
	}
	for _, n := range keyring.Available() {
		if n == s {
			return s
		}
	}
	return ""
}

func storeLabel(name string) string {
	if s := sources.ByID(name); s != nil {
		return s.Name
	}
	if (&store.Token{Store: name}).Incomplete() {
		return "not usable: details missing"
	}
	switch name {
	case keyring.OnePasswordName:
		return "1Password"
	case store.AWSProfileStore:
		return "AWS profile (nothing stored)"
	case touchid.StoreName:
		return "Touch ID on this Mac"
	case holderStore:
		return "ocluso's key holder"
	case "macos-keychain":
		return "macOS Keychain"
	case "secret-service":
		return "Secret Service"
	}
	return name
}

// cmdBackend shows or sets where values are stored.
//
//	ocluso backend                         # show stores and per-token placement
//	ocluso backend set 1password [--vault NAME]
//	ocluso backend set keychain
func (a *App) cmdBackend(in []string) error {
	p, err := parse(in, []spec{{"vault", "", kString}, {"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	if len(p.pos) >= 1 && p.pos[0] == "set" {
		if err := a.loosen("changing the storage backend"); err != nil {
			return err
		}
		if len(p.pos) != 2 {
			return usagef("usage: ocluso backend set keychain|1password|PLACE [--vault NAME]")
		}
		if isPlace(p.pos[1]) {
			return a.backendPlace(p.pos[1])
		}
		name := normalizeStore(p.pos[1])
		if name == "" {
			return usagef("unknown store %q (use keychain, 1password, or a place in another secret manager such as %s)", p.pos[1], sources.PlaceExamples["vault"])
		}
		if name == keyring.OnePasswordName {
			if _, err := keyring.OnePasswordBinary(); err != nil {
				return err
			}
		}
		err := a.update(func(f *store.File) error {
			f.Settings.Backend = name
			if name == keyring.PlatformDefault() {
				f.Settings.Backend = ""
			}
			if p.has("vault") {
				f.Settings.OPVault = p.str("vault")
			}
			f.Settings.KeepAt = ""
			return nil
		})
		if err != nil {
			return err
		}
		a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "new tokens go to " + storeLabel(name)})
		a.printf("New tokens will be stored in %s.\n", storeLabel(name))
		var others []string
		for _, t := range f.Tokens {
			if t.From != "" || isTouch(t) {
				continue
			}
			if s := t.Store; (s == "" && keyring.PlatformDefault() != name) || (s != "" && s != name) {
				others = append(others, t.Name)
			}
		}
		if len(others) > 0 {
			a.printf("Existing tokens stay where they are (%s). Move them with:\n  ocluso migrate --to %s\n", strings.Join(others, ", "), p.pos[1])
		}
		return nil
	}
	if len(p.pos) > 0 {
		return usagef("usage: ocluso backend [set keychain|1password|PLACE [--vault NAME]]")
	}
	def := f.Settings.Backend
	if def == "" {
		def = keyring.PlatformDefault()
	}
	if p.has("json") { // settings only: does not call op
		return json.NewEncoder(a.Stdout).Encode(map[string]string{"default": def, "label": storeLabel(def), "vault": f.Settings.OPVault, "keep_at": f.Settings.KeepAt})
	}
	if at := f.Settings.KeepAt; at != "" {
		where := "another secret manager"
		if src, err := sources.At(at); err == nil {
			where = src.Name
		}
		a.printf("New tokens go to: %s, at %s\n", where, printable(at))
		a.printf("Logins, key files and Touch ID keys go to: %s", storeLabel(def))
	} else {
		a.printf("New tokens go to: %s", storeLabel(def))
	}
	if def == keyring.OnePasswordName {
		v := f.Settings.OPVault
		if v == "" {
			v = "default vault"
		}
		a.printf(" (%s)", v)
	}
	a.printf("\n")
	switch st := sources.Ready("op", false, a.sourceOptions()); {
	case st.Asks:
		a.printf("1Password: connected; it may ask for approval when a key is read\n")
	case st.Status == sources.Usable:
		a.printf("1Password: signed in\n")
	case st.Status == sources.Unknown:
		a.printf("1Password: no answer. To fix it, %s\n", st.Fix)
	case st.Status == sources.NotInstalled:
		a.printf("1Password: its CLI is not installed. To use it: %s\n", st.Fix)
	default:
		a.printf("1Password: not connected. To use it, %s\n", st.Fix)
	}
	if len(f.Tokens) > 0 {
		a.printf("\n")
		for _, t := range f.Tokens {
			s := t.Store
			if s == "" {
				s = keyring.PlatformDefault()
			}
			if t.From != "" {
				a.printf("  %-24s %s, at %s\n", t.Name, storeLabel(s), printable(t.From))
				continue
			}
			a.printf("  %-24s %s\n", t.Name, storeLabel(s))
		}
	}
	return nil
}

// cmdMigrate moves token values between stores (verified copy, then removal).
//
//	ocluso migrate --to 1password [NAME...] [--keep-old]
func (a *App) cmdMigrate(in []string) error {
	if err := a.loosen("migrating tokens"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"to", "", kString}, {"keep-old", "", kBool}, {"from-tokenward", "", kBool}, {"remove-old", "", kBool},
		{"plain", "", kBool}, {"encrypted", "", kBool}}, false)
	if err != nil {
		return err
	}
	if p.has("plain") || p.has("encrypted") {
		if p.has("plain") == p.has("encrypted") || normalizeStore(p.str("to")) != keyring.PlatformDefault() || p.has("keep-old") || p.has("from-tokenward") {
			return usagef("usage: ocluso migrate --to keychain --plain|--encrypted [NAME...]")
		}
		return a.migrateSealing(p.has("encrypted"), p.pos)
	}
	if p.has("from-tokenward") {
		if p.has("to") || p.has("keep-old") || len(p.pos) > 0 {
			return usagef("usage: ocluso migrate --from-tokenward [--remove-old]")
		}
		return a.migrateFromTokenward(p.has("remove-old"))
	}
	if p.has("remove-old") {
		return usagef("--remove-old only goes with --from-tokenward")
	}
	if isPlace(p.str("to")) {
		return a.migrateInto(p)
	}
	to := normalizeStore(p.str("to"))
	if to == "" {
		return usagef("usage: ocluso migrate --to keychain|1password|PLACE [NAME...] [--keep-old]")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	names := p.pos
	if len(names) == 0 {
		for _, t := range f.Tokens {
			if isTouch(t) { // locked on purpose
				a.printf("  %-24s stays behind Touch ID (to change that: ocluso edit %s --no-touch-id)\n", t.Name, t.Name)
				continue
			}
			if t.Login != "" {
				a.printf("  %-24s stays in this computer's keychain: it is a program's own login\n", t.Name)
				continue
			}
			if t.From != "" { // kept elsewhere on purpose
				a.printf("  %-24s stays in %s (to copy it here: ocluso migrate --to %s %s)\n", t.Name, storeLabel(t.Store), p.str("to"), t.Name)
				continue
			}
			names = append(names, t.Name)
		}
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	dst, err := kr.Backend(to)
	if err != nil {
		return err
	}
	moved := 0
	var failed []string
	for _, n := range names {
		t := f.Get(n)
		if t == nil {
			return noToken(f, n)
		}
		if t.AWSProfile != "" {
			continue // nothing stored
		}
		if t.Login != "" { // two computers with one vault would overwrite each other's
			return fmt.Errorf("%s is a program's own login, which stays in this computer's keychain", n)
		}
		from := kr.StoreName(n)
		if from == to {
			a.printf("  %-24s already in %s\n", n, storeLabel(to))
			continue
		}
		src, err := kr.Backend(from)
		if err != nil {
			return err
		}
		v, err := src.Get(n)
		if err != nil {
			failed = append(failed, n)
			a.eprintf("  %-24s cannot read from %s: %v\n", n, storeLabel(from), err)
			continue
		}
		if err := dst.Set(n, v); err != nil { // Set verifies by reading back
			failed = append(failed, n)
			a.eprintf("  %-24s cannot write to %s: %v\n", n, storeLabel(to), err)
			continue
		}
		if err := a.update(func(f *store.File) error {
			if t := f.Get(n); t != nil {
				t.Store, t.From, t.LastPrint, t.Repo, t.KeptIn = to, "", "", "", ""
				if to == keyring.OnePasswordName {
					f.Remember(t, v)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		kr.Assign(n, to)
		note, done := "", "moved"
		if t.From != "" {
			done = "copied"
			note = fmt.Sprintf("; ocluso no longer reads it from %s, where it still is", storeLabel(from))
		} else if !p.has("keep-old") {
			if err := src.Delete(n); err != nil && !errors.Is(err, keyring.ErrNotFound) {
				note = fmt.Sprintf(" (old copy NOT removed from %s: %v)", storeLabel(from), err)
			} else {
				note = fmt.Sprintf(" (removed from %s)", storeLabel(from))
			}
		}
		a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{n}, Result: "moved " + storeLabel(from) + " -> " + storeLabel(to)})
		a.printf("  %-24s %s to %s%s\n", n, done, storeLabel(to), note)
		moved++
	}
	a.printf("Migrated %d token(s).\n", moved)
	if len(failed) > 0 {
		return fmt.Errorf("could not migrate: %s", strings.Join(failed, ", "))
	}
	return nil
}

// backendPlace makes `add` keep new keys at a place in another secret manager.
func (a *App) backendPlace(place string) error {
	src, err := sources.At(place)
	if err != nil {
		return usagef("%v", err)
	}
	if !src.Installed(a.sourceOptions()) {
		return fmt.Errorf("the command-line tool of %s is not installed or not on PATH, so nothing was changed", src.Name)
	}
	if err := a.update(func(f *store.File) error {
		f.Settings.KeepAt = place
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "new keys go to " + src.Name})
	a.printf("New keys will be kept in %s, at %s: written there once, and read there each time a command needs them.\n", src.Name, printable(place))
	a.printf("  That goes for keys you add and for keys ocluso takes out of your files (start, convert, mcp-keys). Everyone who can read that place can read them.\n")
	a.printf("  One key elsewhere: ocluso add NAME --store keychain. Program logins, key files, keys behind Touch ID and keys an AI agent adds stay on this computer.\n")
	a.printf("  Existing keys stay where they are. Move one with: ocluso migrate --to %s NAME\n", shellQuote(place))
	a.printf("  To stop: ocluso backend set keychain\n")
	return nil
}

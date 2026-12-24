package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Keys that ocluso itself puts into another secret manager: Vault, AWS,
// Google Cloud, Azure, Doppler or Infisical. The value is written there once,
// at a place the user chose (vault://secret/team), and from then on the key
// is like any other that is kept there: ocluso holds the reference and reads
// the value when a command needs it.
//
// The place is the default store: a key a person adds goes there, and so does
// one that ocluso takes out of a file for them (start, convert, mcp-keys) or
// that they type into ocluso's own window. What is not one value with a name
// stays on this computer: a program's login, a key file, a key behind Touch
// ID. So does a key that an AI agent adds. A key ocluso already has moves
// only by name: `migrate --to PLACE NAME`.

// isPlace reports whether s is written like a place in a secret manager.
func isPlace(s string) bool { return strings.Contains(s, "://") }

// keepPlace returns where `add` keeps a new key, if that is in another secret
// manager: --store PLACE, else the place set with `backend set`.
func keepPlace(p *args, f *store.File) string {
	if st := p.str("store"); st != "" {
		if isPlace(st) {
			return st
		}
		return "" // keychain or 1password, for this one
	}
	return f.Settings.KeepAt
}

// addInto adds a key and keeps its value in another secret manager.
func (a *App) addInto(p *args, name, place string) error {
	if err := a.refuseAgent("keeping a key in another secret manager"); err != nil {
		return err
	}
	for _, o := range []string{"from-rc", "force"} {
		if p.has(o) {
			return usagef("--%s doesn't go with a key that is kept in another secret manager", o)
		}
	}
	src, err := sources.At(place)
	if err != nil {
		return usagef("%v", err)
	}
	if err := src.Missing(a.sourceOptions()); err != nil { // before the key is asked for
		return fmt.Errorf("%s was not added: it would be kept in %s, and %w. To keep this one on this computer: ocluso add %s --store keychain", name, src.Name, err, name)
	}
	ref, err := sources.Child(place, name)
	if err != nil {
		return fmt.Errorf("%s was not added: %w. To keep this one on this computer: ocluso add %s --store keychain", name, err, name)
	}
	t := &store.Token{Name: name, Env: []string{store.DefaultEnvName(name)}, CreatedAt: a.Now().UTC()}
	if err := a.applyMeta(t, p); err != nil {
		return err
	}
	if err := a.applyScope(t, p); err != nil {
		return err
	}
	ready := func(f *store.File) error {
		if f.Get(name) != nil {
			return fmt.Errorf("token %s already exists; use `ocluso rotate %s` to replace its value or `ocluso edit %s` for metadata", name, name, name)
		}
		return f.Conflict(t)
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	if err := ready(f); err != nil { // before asking for the value
		return err
	}
	a.printf("%s will be kept in %s, at %s.\n", name, src.Name, printable(ref))
	value, err := a.readValue(p, name, t.Env)
	if err != nil {
		return err
	}
	if err := validateValue(value); err != nil {
		return err
	}
	if err := a.refuseRetired(value); err != nil {
		return err
	}
	if !p.has("provider") && t.Provider == "" {
		t.Provider = checks.Detect(value, t.Env...)
	}
	if err := checkStandIn(f, t); err != nil {
		return err
	}
	if _, err := sources.NewBackend(src, nil, a.sourceOptions()).Write(ref, value, true); err != nil {
		return fmt.Errorf("%s was not added, because it could not be kept in %s: %w", name, src.Name, err)
	}
	jwtExpiry(t, value)
	t.Store, t.From = src.ID, ref
	if err := a.update(func(f *store.File) error {
		if err := ready(f); err != nil {
			return err
		}
		f.Unretire(value)
		f.Note(t, value, a.Now().UTC())
		f.Put(t)
		a.syncShims(f)
		return nil
	}); err != nil {
		return fmt.Errorf("the key is in %s now, but ocluso could not save its entry: %w\n  To add the entry: ocluso add %s --from %s", src.Name, err, name, shellQuote(ref))
	}
	a.kr = nil // reopen: it was built without this token
	a.audit(audit.Entry{Event: "add", Via: "cli", Tokens: []string{name}, Result: "kept in " + src.Name})
	a.printf("Stored %s in %s. Ocluso reads it there each time a command needs it.\n", name, src.Name)
	a.printf("  injected as: $%s", strings.ReplaceAll(t.EnvSummary(), ", ", ", $"))
	if len(t.Commands) > 0 {
		a.printf(" into: %s (automatic via shims)", strings.Join(t.Commands, ", "))
	}
	a.printf("\n")
	a.warnShort(value)
	if p.has("check") {
		_, err := a.runChecks([]string{name}, false, false)
		return err
	}
	a.printf("Use it: ocluso run -t %s -- <command>   |   verify: ocluso check %s\n", name, name)
	return nil
}

// migrateInto moves named keys from ocluso's own store into another secret
// manager. The new copy is written and read back before the old one goes.
func (a *App) migrateInto(p *args) error {
	place := p.str("to")
	src, err := sources.At(place)
	if err != nil {
		return usagef("%v", err)
	}
	if len(p.pos) == 0 {
		return usagef("name the keys to move there: ocluso migrate --to %s NAME...   (a place others can read is not filled with all your keys at once)", shellQuote(place))
	}
	if err := src.Missing(a.sourceOptions()); err != nil {
		return fmt.Errorf("nothing was moved: %s: %w", src.Name, err)
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	dst := sources.NewBackend(src, nil, a.sourceOptions())
	moved := 0
	var failed []string
	skip := func(n, why string) {
		failed = append(failed, n)
		a.eprintf("  %-24s %s\n", n, why)
	}
	for _, n := range p.pos {
		t := f.Get(n)
		switch {
		case t == nil:
			return noToken(f, n)
		case t.From != "":
			a.printf("  %-24s already kept in %s (%s)\n", n, storeLabel(t.Store), printable(t.From))
			continue
		case isTouch(t):
			skip(n, fmt.Sprintf("asks for Touch ID. First turn that off: ocluso edit %s --no-touch-id", n))
			continue
		case t.AWSProfile != "" || t.Login != "" || t.SignIn != "" || t.KeyFile != nil || t.Kube.Whole():
			skip(n, "is a login or a key file, not one key with a value; it stays on this computer")
			continue
		}
		ref, err := sources.Child(place, n)
		if err != nil {
			skip(n, err.Error())
			continue
		}
		from := kr.StoreName(n)
		old, err := kr.Backend(from)
		if err != nil {
			return err
		}
		v, err := old.Get(n)
		if err != nil {
			skip(n, fmt.Sprintf("cannot read from %s: %v", storeLabel(from), err))
			continue
		}
		if _, err := dst.Write(ref, v, true); err != nil {
			skip(n, fmt.Sprintf("cannot be kept in %s: %v", src.Name, err))
			continue
		}
		if err := a.update(func(f *store.File) error {
			t := f.Get(n)
			if t == nil || t.From != "" {
				return fmt.Errorf("%s was changed by another command just now; its copy is at %s", n, printable(ref))
			}
			t.Store, t.From, t.LastPrint, t.Repo, t.KeptIn = src.ID, ref, "", "", ""
			f.Note(t, v, a.Now().UTC())
			return nil
		}); err != nil {
			return err
		}
		note := ""
		if !p.has("keep-old") {
			if err := old.Delete(n); err != nil && !errors.Is(err, keyring.ErrNotFound) {
				note = fmt.Sprintf(" (old copy NOT removed from %s: %v)", storeLabel(from), err)
			} else {
				note = fmt.Sprintf(" (removed from %s)", storeLabel(from))
			}
		}
		a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{n}, Result: "moved " + storeLabel(from) + " -> " + src.Name})
		a.printf("  %-24s moved to %s, at %s%s\n", n, src.Name, printable(ref), note)
		moved++
	}
	a.kr = nil // reopen with the new references
	a.printf("Migrated %d token(s).\n", moved)
	if len(failed) > 0 {
		return fmt.Errorf("could not migrate: %s", strings.Join(failed, ", "))
	}
	return nil
}

// whereNew names where a new key will be kept: the place in another secret
// manager, if one was chosen, else the store on this computer.
func whereNew(f *store.File, local string) string {
	if f != nil && f.Settings.KeepAt != "" {
		if src, err := sources.At(f.Settings.KeepAt); err == nil {
			return src.Name
		}
	}
	return local
}

// storeKey stores a new key that a person handed to ocluso some other way
// than `add`: found in a file, typed into ocluso's window, asked for by a
// project they approved. It goes where added keys go: to the place in
// another secret manager, if one was chosen, else to the usual store.
//
// A key that can't be kept at the place under its name, or whose name is
// taken there, is kept on this computer instead, and the user is told. If the
// manager can't be reached, nothing is stored.
func (a *App) storeKey(t *store.Token, value string, detect bool, via string) (backendDesc, detected string, err error) {
	local := func() (string, string, error) { return a.storeNewToken(t, value, "", detect, via) }
	f, err := a.load()
	if err != nil {
		return "", "", err
	}
	place := f.Settings.KeepAt
	single := t.Login == "" && t.KeyFile == nil && t.AWSProfile == "" && t.SignIn == "" && t.Kube == nil && validateValue(value) == nil
	if place == "" || !single || f.Get(t.Name) != nil || a.Agent && via != "dialog" {
		return local()
	}
	src, err := sources.At(place)
	if err != nil {
		return local()
	}
	if err := src.Missing(a.sourceOptions()); err != nil { // before anything is written anywhere
		return "", "", fmt.Errorf("new keys are kept in %s, and %w. Or keep them on this computer: ocluso backend set keychain", src.Name, err)
	}
	here := storeLabel(firstNonEmpty(f.Settings.Backend, keyring.PlatformDefault()))
	ref, err := sources.Child(place, t.Name)
	if err != nil {
		a.eprintf("ocluso: %s is kept in %s: %v\n", t.Name, here, err)
		return local()
	}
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
	if err := f.Conflict(t); err != nil {
		return "", "", err
	}
	if _, err := sources.NewBackend(src, nil, a.sourceOptions()).Write(ref, value, true); err != nil {
		var e *sources.Error
		if errors.As(err, &e) && e.Kind == sources.Exists {
			a.eprintf("ocluso: %s is kept in %s: %s has something under that name already. To use that one instead: ocluso edit %s --from %s\n", t.Name, here, src.Name, t.Name, shellQuote(ref))
			return local()
		}
		return "", "", fmt.Errorf("it could not be kept in %s: %w", src.Name, err)
	}
	jwtExpiry(t, value)
	t.Store, t.From = src.ID, ref
	if err := a.update(func(f *store.File) error {
		if f.Get(t.Name) != nil {
			return fmt.Errorf("token %s already exists", t.Name)
		}
		if err := f.Conflict(t); err != nil {
			return err
		}
		f.Note(t, value, a.Now().UTC())
		if o := shortPartner(f, t); o != nil && (o.ShortLived || t.ShortLived) { // one key
			o.ShortLived, t.ShortLived = true, true
		}
		f.Put(t)
		f.Unretire(value)
		a.syncShims(f)
		return nil
	}); err != nil {
		return "", "", fmt.Errorf("the key is in %s now, but ocluso could not save its entry: %w\n  To add the entry: ocluso add %s --from %s", src.Name, err, t.Name, shellQuote(ref))
	}
	a.kr = nil // reopen: it was built without this token
	a.audit(audit.Entry{Event: "add", Via: via, Tokens: []string{t.Name}, Result: "kept in " + src.Name + ", provider " + firstNonEmpty(t.Provider, "none")})
	return src.Name, detected, nil
}

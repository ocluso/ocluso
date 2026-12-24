package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
	"golang.org/x/term"
)

// Standard keys are sealed with the signed helper's secret where it can be
// done (package keyring, Sealed): a direct read of the keychain then gives
// bytes that are of no use without asking ocluso.

// sealedStore says whether values of the named store can be sealed: the
// login keychain on a Mac. The Secret Service and 1Password stay as they are.
func sealedStore(name string) bool {
	return name == "macos-keychain" && runtime.GOOS == "darwin" || name != "" && name == testSealStore()
}

// sealed wraps the keychain so that its values are sealed and opened through
// this ocluso's helper. plain: the person turned sealing off.
func (a *App) sealed(b keyring.Backend, plain bool) *keyring.Sealed {
	return &keyring.Sealed{Inner: b, Service: config.KeychainService(), S: a.sealer(), Plain: plain || testNoSeal(),
		Locks: filepath.Join(config.Dir(), "seal.lock")}
}

// sealer is this command's one way to the helper, so that it asks the other
// copies of ocluso once at most.
func (a *App) sealer() *touchid.Sealer {
	if a.seal == nil {
		a.seal = &touchid.Sealer{Others: a.otherCopies, NotNow: filepath.Join(config.Dir(), "seal-not-now.json")}
	}
	return a.seal
}

// standard is the keychain that holds Standard keys, if values there are
// sealed, else nil.
func (a *App) standard() *keyring.Sealed {
	kr, err := a.keyring()
	if err != nil {
		return nil
	}
	b, err := kr.Backend(keyring.PlatformDefault())
	if err != nil {
		return nil
	}
	return keyring.SealedBackend(b)
}

// migrateSealing is `ocluso migrate --to keychain --plain` (the way out, for
// an uninstall or a downgrade: every Standard key plain again, and none
// encrypted from then on) and `--encrypted` (back on: encrypted now where it
// can be). Only the
// keys in the keychain change; nothing moves between stores.
func (a *App) migrateSealing(seal bool, names []string) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	if err := a.update(func(f *store.File) error { f.Settings.KeychainPlain = !seal; return nil }); err != nil {
		return err
	}
	k := a.standard()
	if k != nil {
		k.Plain = !seal || testNoSeal()
	}
	if k == nil {
		a.printf("Keys in %s are never encrypted here, so nothing changed.\n", storeLabel(keyring.PlatformDefault()))
		return nil
	}
	if len(names) == 0 {
		for _, t := range f.Tokens {
			if t.AWSProfile == "" && inLoginKeychain(t) {
				names = append(names, t.Name)
			}
		}
	}
	if seal {
		if why := k.Sealing(); why != nil {
			a.printf("Encryption is on again, but no key can be encrypted now: %s.\nThey are encrypted at their next use once that is fixed: ocluso doctor\n", why)
			a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "keychain encryption on; nothing encrypted: " + why.Error()})
			return nil
		}
	}
	changed, failed := 0, []string{}
	for _, n := range names {
		t := f.Get(n)
		if t == nil {
			return noToken(f, n)
		}
		if s := a.kr.StoreName(n); s != keyring.PlatformDefault() {
			a.printf("  %-24s not in %s (it is in %s): unchanged\n", n, storeLabel(keyring.PlatformDefault()), storeLabel(s))
			continue
		}
		var done bool
		if seal {
			done, err = k.Reseal(n)
		} else {
			done, err = k.Unseal(n)
		}
		switch {
		case errors.Is(err, keyring.ErrNotFound):
			a.printf("  %-24s has no stored value\n", n)
		case err != nil:
			failed = append(failed, n)
			a.eprintf("  %-24s %v\n", n, err)
		case seal && done:
			changed++
			a.printf("  %-24s encrypted\n", n)
		case done:
			changed++
			a.printf("  %-24s plain again\n", n)
		}
	}
	what := map[bool]string{true: "encrypted", false: "stored plain again"}[seal]
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: names, Command: cmdline(), Result: fmt.Sprintf("%s: %d key(s)", what, changed)})
	if seal {
		a.printf("%s encrypted. New keys are encrypted too.\n", plural(changed, "key"))
	} else {
		a.printf("%s stored plain again. New keys stay plain until: ocluso migrate --to keychain --encrypted\n", plural(changed, "key"))
	}
	if len(failed) > 0 {
		return fmt.Errorf("could not change: %s", strings.Join(failed, ", "))
	}
	return nil
}

// cmdValue is `ocluso _value NAME`, for the app's Copy button: the value of a
// Standard key, which the app can't open itself once it is sealed. It goes to
// a pipe, never a terminal, is refused to agents, and is logged, as reading
// through ocluso always is. The app puts it on the clipboard and logs the copy.
func (a *App) cmdValue(in []string) error {
	if err := a.loosen("reading a key's value"); err != nil { // the app opened by launchd passes; agents and programs ocluso can't trace don't
		return err
	}
	if len(in) != 1 || strings.HasPrefix(in[0], "-") {
		return usagef("_value NAME   (for the app)")
	}
	if f, ok := a.Stdout.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return errors.New("_value is for the app's Copy button; it won't print a key to a terminal. To copy one: ocluso copy NAME")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(in[0])
	if t == nil {
		return noToken(f, in[0])
	}
	if !inLoginKeychain(t) || t.AWSProfile != "" || t.KeyFile != nil || t.Kube.Whole() {
		return fmt.Errorf("%s is not a key in your login keychain, which is all this is for", t.Name)
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	a.want(t.Name)
	if err := copyRefused(t, ""); err != nil {
		return err
	}
	v, err := kr.Fetch(t.Name)
	if err != nil {
		return fmt.Errorf("cannot read %s from %s: %w", t.Name, storeLabel(kr.StoreName(t.Name)), err)
	}
	if err := copyRefused(t, v); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "access", Via: "app", Tokens: []string{t.Name}, Command: cmdline(), Result: "read for the app's Copy"})
	_, err = io.WriteString(a.Stdout, v)
	return err
}

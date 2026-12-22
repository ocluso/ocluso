package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// pairOptions refuses the add options that don't fit a key of two halves.
func pairOptions(p *args) error {
	for _, o := range []string{"from-env", "from-rc", "from", "field", "aws-profile", "force", "env", "command-env", "provider",
		"check-cmd", "check-url", "check-header", "with", "stand-in", "base-url", "ca-file", "header", "record-hosts", "keep-in", "every"} {
		if p.has(o) {
			return usagef("--%s does not go with --pair", o)
		}
	}
	return nil
}

// pairNames lists the names add --pair takes, for when it got another.
func pairNames() string {
	var out []string
	for _, p := range checks.Pairs {
		out = append(out, p.Names[0][0])
	}
	return strings.Join(out, ", ")
}

// addPair stores a key that is two values (checks.Pairs) in one step: one
// half under name and the other under the name that goes with it. Both are
// stored or neither, so a command never finds half a key.
func (a *App) addPair(p *args, name string) error {
	pr, first, otherName := checks.PairOf(name)
	if pr == nil {
		return usagef("--pair is for keys of two halves: %s. What follows the name goes on both halves: %s_WORK", pairNames(), checks.Pairs[0].Names[0][0])
	}
	var names [2]string
	names[first], names[1-first] = name, otherName
	if p.has("short-lived") && !pr.OneHour {
		return usagef("--short-lived is for AWS access keys")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	var pair [2]*store.Token
	for i, n := range names {
		if f.Get(n) != nil {
			return fmt.Errorf("%s already exists, so nothing was changed. To replace the key: ocluso rotate %s", n, n)
		}
		t := &store.Token{Name: n, Env: []string{store.DefaultEnvName(n)}, Provider: pr.Provider, CreatedAt: a.Now().UTC()}
		if err := a.applyMeta(t, p); err != nil {
			return err
		}
		if err := a.applyScope(t, p); err != nil {
			return err
		}
		if err := f.Conflict(t); err != nil {
			return err
		}
		pair[i] = t
	}
	guard, plain := pair[pr.Guard], pair[1-pr.Guard]
	storeName := ""
	if st := p.str("store"); st != "" {
		storeName = normalizeStore(st)
	}
	// Touch ID goes on one half: without it the other is of no use, and one question is enough.
	guardStore := storeName
	if p.has("touch-id") {
		b, err := a.touch()
		if err != nil {
			return err
		}
		if has, err := keyring.Has(b.Inner, guard.Name, 5*time.Second); err != nil {
			return err
		} else if has {
			return fmt.Errorf("your keychain already has a Touch ID copy called %s that ocluso has no record of. Take it back first: ocluso add %s --touch-id", guard.Name, guard.Name)
		}
		a.printf("Touch ID or your password first, to prove that you can open it later. Then the key.\n")
		if err := a.prepareTouch(guard.Name); err != nil { // before there is a value to lose
			return err
		}
		guardStore = touchid.StoreName
	}
	x, y, err := a.readPair(p, pr, names[first], names[1-first])
	if err != nil {
		return err
	}
	if pr.Provider == "aws" && (strings.HasPrefix(x, "ASIA") || strings.HasPrefix(y, "ASIA")) {
		return errors.New("that is a temporary key (ASIA…): it ends by itself and needs a session token too, so there is nothing to keep. Store the long-lived one, which starts with AKIA")
	}
	values, err := pr.Halves(x, y, first)
	if err != nil {
		return err
	}
	for _, v := range values {
		if err := validateValue(v); err != nil {
			return err
		}
		if err := a.refuseRetired(v); err != nil {
			return err
		}
	}
	// A person typed a dangerous key and said nothing about who may use it.
	note, chosen := "", false
	for _, o := range []string{"touch-id", "no-touch-id", "agents", "no-agents", "store"} {
		chosen = chosen || p.has(o)
	}
	if why := sensitive(guard, values[pr.Guard]); why != "" && !chosen && !a.Agent && a.stdinTTY() {
		guardStore, note = a.protectNew(f, guard, values[pr.Guard], why)
		plain.AgentDenied = guard.AgentDenied
	}
	if _, _, err := a.storeNewToken(plain, values[1-pr.Guard], storeName, false, "cli"); err != nil {
		return err
	}
	backend, _, err := a.storeNewToken(guard, values[pr.Guard], guardStore, false, "cli")
	if err != nil {
		a.dropHalf(plain.Name)
		a.dropHalf(guard.Name)
		return fmt.Errorf("nothing was stored: %w", err)
	}
	if isTouch(guard) {
		backend = "this Mac's keychain, the " + pr.Said(pr.Guard) + " behind Touch ID"
	}
	a.printf("Stored %s and %s in %s.\n%s", names[0], names[1], backend, note)
	if isTouch(guard) {
		a.printTouchLoss(guard)
	}
	a.printf("  injected as: $%s and $%s", pair[0].EnvSummary(), pair[1].EnvSummary())
	if len(guard.Commands) > 0 {
		a.printf(" into: %s (automatic via shims)", strings.Join(guard.Commands, ", "))
	}
	a.printf("\n")
	if w := scopeText(guard); w != "" {
		a.printf("  where: %s\n", w)
	}
	if guard.ShortLived {
		a.printf("  commands get a key that lasts an hour, made from this one. It can't change IAM\n")
	} else if pr.OneHour {
		a.printf("  commands get this key itself. For one that lasts an hour: ocluso edit %s --short-lived\n", guard.Name)
	}
	if p.has("check") {
		_, err := a.runChecks([]string{guard.Name}, false, false)
		return err
	}
	a.hintSiblings(guard)
	a.printf("Use it: ocluso run -t %s -t %s -- <command>   |   verify: ocluso check %s\n", names[0], names[1], guard.Name)
	return nil
}

// readPair reads both halves: two lines on stdin, or two hidden prompts on the
// terminal. The first is meant as the half that was named.
func (a *App) readPair(p *args, pr *checks.Pair, name, other string) (x, y string, err error) {
	if p.has("stdin") || !a.stdinTTY() {
		b, err := io.ReadAll(io.LimitReader(a.Stdin, 1<<20))
		if err != nil {
			return "", "", err
		}
		v := strings.Fields(string(b))
		if len(v) != 2 {
			return "", "", fmt.Errorf("--pair reads two lines: the %s, then the %s. Nothing was stored", pr.Said(0), pr.Said(1))
		}
		return v[0], v[1], nil
	}
	if x, err = a.readValue(p, name, nil); err != nil {
		return "", "", err
	}
	if y, err = a.readValue(p, other, nil); err != nil {
		return "", "", err
	}
	return strings.TrimSpace(x), strings.TrimSpace(y), nil
}

// dropHalf takes back one half after the other could not be stored.
func (a *App) dropHalf(name string) {
	if kr, err := a.keyring(); err == nil {
		kr.Delete(name)
	}
	gone := false
	a.update(func(f *store.File) error {
		if gone = f.Get(name) != nil; gone {
			f.Remove(name)
			a.syncShims(f)
		}
		return nil
	})
	if gone {
		a.audit(audit.Entry{Event: "remove", Via: "cli", Tokens: []string{name}, Result: "its other half could not be stored"})
	}
}

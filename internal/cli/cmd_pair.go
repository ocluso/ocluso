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
		"check-cmd", "check-url", "check-header", "with", "stand-in", "base-url", "ca-file", "header", "record-hosts", "ask-new-hosts", "allow-host", "keep-in", "every"} {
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
// half under name and the other under the name that goes with it, and with
// them the third value some pairs need (Azure's tenant). All are stored or
// none, so a command never finds part of a key.
func (a *App) addPair(p *args, name string) error {
	_, halves, extraName := checks.Family(name)
	if name == extraName { // named by its third value: the halves are what is asked for first
		name = halves[0]
	}
	pr, first, otherName := checks.PairOf(name)
	if pr == nil {
		return usagef("--pair is for keys of two halves: %s. What follows the name goes on both halves: %s_WORK", pairNames(), checks.Pairs[0].Names[0][0])
	}
	var names [2]string
	names[first], names[1-first] = name, otherName
	all := names[:]
	if extraName != "" {
		all = append(all, extraName)
	}
	if p.has("short-lived") && !pr.OneHour {
		return usagef("--short-lived is for AWS access keys and Tailscale OAuth clients")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	var pair [2]*store.Token
	var extra *store.Token
	for i, n := range all {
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
		if i == 2 {
			extra = t
		} else {
			pair[i] = t
		}
	}
	guard, plain := pair[pr.Guard], pair[1-pr.Guard]
	// AWS's one-hour keys are a mark on the key. Tailscale's are turned on once
	// both halves are stored, and put the secret behind Touch ID (shortauto.go).
	shortFlag := false
	if pr.Provider != "aws" && guard.ShortLived {
		guard.ShortLived, plain.ShortLived, shortFlag = false, false, true
	}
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
	x, y, z, err := a.readPair(p, pr, names[first], names[1-first], extraName)
	if err != nil {
		return err
	}
	if extra != nil && !pr.Extra.Shape.MatchString(z) {
		return errors.New(pr.Extra.Wrong + ". Nothing was stored")
	}
	if pr.Provider == "aws" && (strings.HasPrefix(x, "ASIA") || strings.HasPrefix(y, "ASIA")) {
		return errors.New("that is a temporary key (ASIA…): it ends by itself and needs a session token too, so there is nothing to keep. Store the long-lived one, which starts with AKIA")
	}
	values, err := pr.Halves(x, y, first)
	if err != nil {
		return err
	}
	for _, v := range values[:] {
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
		if extra != nil {
			extra.AgentDenied = guard.AgentDenied
		}
	}
	if _, _, err := a.storeNewToken(plain, values[1-pr.Guard], storeName, false, "cli"); err != nil {
		return err
	}
	undo := func(err error) error {
		for _, n := range all {
			a.dropHalf(n)
		}
		return fmt.Errorf("nothing was stored: %w", err)
	}
	if extra != nil {
		if _, _, err := a.storeNewToken(extra, z, storeName, false, "cli"); err != nil {
			return undo(err)
		}
	}
	backend, _, err := a.storeNewToken(guard, values[pr.Guard], guardStore, false, "cli")
	if err != nil {
		return undo(err)
	}
	if isTouch(guard) {
		backend = "this Mac's keychain, the " + pr.Said(pr.Guard) + " behind Touch ID"
	}
	a.printf("Stored %s in %s.\n%s", andList(all), backend, note)
	if isTouch(guard) {
		a.printTouchLoss(guard)
	}
	injected := []string{"$" + pair[0].EnvSummary(), "$" + pair[1].EnvSummary()}
	if extra != nil {
		injected = append(injected, "$"+extra.EnvSummary())
	}
	a.printf("  injected as: %s", andList(injected))
	if len(guard.Commands) > 0 {
		a.printf(" into: %s (automatic via shims)", strings.Join(guard.Commands, ", "))
	}
	a.printf("\n")
	if w := scopeText(guard); w != "" {
		a.printf("  where: %s\n", w)
	}
	switch {
	case pr.Provider != "aws":
		if pr.OneHour && !p.has("no-short-lived") { // says what it could be, or turns it on
			if err := a.offerShort(guard.Name, values[pr.Guard], shortFlag); err != nil {
				return err
			}
		}
	case guard.ShortLived:
		a.printf("  commands get a key that lasts an hour, made from this one. It can't change IAM\n")
	case pr.OneHour:
		a.printf("  commands get this key itself. For one that lasts an hour: ocluso edit %s --short-lived\n", guard.Name)
	}
	if p.has("check") {
		_, err := a.runChecks([]string{guard.Name}, false, false)
		return err
	}
	a.hintSiblings(guard)
	a.printf("Use it: ocluso run -t %s -- <command>   |   verify: ocluso check %s\n", strings.Join(all, " -t "), guard.Name)
	return nil
}

// andList writes names as a list in a sentence: "A and B", "A, B and C".
func andList(n []string) string {
	if len(n) < 2 {
		return strings.Join(n, "")
	}
	return strings.Join(n[:len(n)-1], ", ") + " and " + n[len(n)-1]
}

// readPair reads both halves, and the third value where the pair has one:
// lines on stdin, or hidden prompts on the terminal. The first is meant as
// the half that was named; z is the third value.
func (a *App) readPair(p *args, pr *checks.Pair, name, other, extra string) (x, y, z string, err error) {
	if p.has("stdin") || !a.stdinTTY() {
		b, err := io.ReadAll(io.LimitReader(a.Stdin, 1<<20))
		if err != nil {
			return "", "", "", err
		}
		v := strings.Fields(string(b))
		switch {
		case extra == "" && len(v) == 2:
			return v[0], v[1], "", nil
		case extra != "" && len(v) == 3:
			return v[0], v[1], v[2], nil
		case extra != "":
			return "", "", "", fmt.Errorf("--pair reads three lines here: the %s, the %s, then the %s. Nothing was stored", pr.Said(0), pr.Said(1), strings.ToLower(pr.Extra.Label[:1])+pr.Extra.Label[1:])
		}
		return "", "", "", fmt.Errorf("--pair reads two lines: the %s, then the %s. Nothing was stored", pr.Said(0), pr.Said(1))
	}
	if x, err = a.readValue(p, name, nil); err != nil {
		return "", "", "", err
	}
	if y, err = a.readValue(p, other, nil); err != nil {
		return "", "", "", err
	}
	if extra != "" {
		if z, err = a.readValue(p, extra, nil); err != nil {
			return "", "", "", err
		}
	}
	return strings.TrimSpace(x), strings.TrimSpace(y), strings.TrimSpace(z), nil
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

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
	"golang.org/x/term"
)

// Tokens whose value lives in another secret manager. Ocluso keeps the
// reference (Token.From) and reads the value when a command needs it.

func (a *App) sourceOptions() sources.Options {
	o := sources.Options{Home: config.Home(), ShimDir: config.ShimDir(), Extra: a.toolDirs, Mint: a.mint}
	if f, ok := a.Stderr.(interface{ Fd() uintptr }); ok && term.IsTerminal(int(f.Fd())) {
		o.Waiting = func(name string) { a.eprintf("ocluso: waiting for %s…\n", name) }
	}
	return o
}

// kept describes why the value of a token kept elsewhere was not read.
func kept(t *store.Token, err error) string {
	var nr keyring.ErrNotRead
	if errors.As(err, &nr) {
		return err.Error()
	}
	if isTouch(t) {
		return "was not opened: " + err.Error()
	}
	return fmt.Sprintf("could not be read from %s: %v", storeLabel(t.Store), err)
}

// background makes sure nothing read until the returned function is called
// can ask for Touch ID or a sign-in.
func (a *App) background() func() {
	kr, err := a.keyring()
	if err != nil || kr.Background {
		return func() {}
	}
	kr.Background = true
	return func() { kr.Background = false }
}

// notNow reports whether a value was not read for a reason that says nothing
// about the key: nobody to ask, signed out, or the tool is missing or slow.
func notNow(err error) bool {
	var nr keyring.ErrNotRead
	var no touchid.ErrDeclined
	return errors.As(err, &nr) || errors.As(err, &no) || sources.Passing(err)
}

// cmdSources lists the secret managers a token can be read from. It only
// looks for their tools and runs none of them.
func (a *App) cmdSources(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return usagef("usage: ocluso sources [--json]")
	}
	type view struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		Scheme    string `json:"scheme"`
		Installed bool   `json:"installed"`
		Example   string `json:"example"`
		Writes    bool   `json:"writes"`          // rotate writes there, and keys can be kept there
		Place     string `json:"place,omitempty"` // how a place for several keys is written
	}
	var vs []view
	for _, s := range sources.All {
		vs = append(vs, view{s.ID, s.Name, s.ID + "://", s.Installed(a.sourceOptions()), s.Example, s.Writes(), sources.PlaceExamples[s.ID]})
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"sources": vs})
	}
	a.printf("Ocluso can read a key from these secret managers each time a command needs it:\n\n")
	for _, v := range vs {
		tool := "installed"
		if v.ID == "github-app" {
			tool = "no CLI needed"
		} else if !v.Installed {
			tool = "no CLI here"
		}
		a.printf("  %-22s %-14s %s\n", v.Name, tool, v.Example)
	}
	a.printf("\nUse one: ocluso add NAME --from '%s'   (keep the quotes)\n", vs[0].Example)
	a.printf("For 1Password you can also paste an item's private link, or give op://VAULT/ITEM.\n")
	a.printf("\nIn these, ocluso can also write: `ocluso rotate NAME` puts the new value there, and a new key can be kept there.\nA place for several keys is written like this:\n\n")
	for _, v := range vs {
		if v.Writes {
			a.printf("  %-22s %s\n", v.Name, v.Place)
		}
	}
	a.printf("\nKeep the keys you add there: ocluso backend set '%s'   |   one key: ocluso add NAME --store '%s'\n", sources.PlaceExamples["vault"], sources.PlaceExamples["vault"])
	a.printf("Find a project's keys there: ocluso convert --vault '%s'\n\n", sources.PlaceExamples["vault"])
	a.printf("gcloud://, azure:// and github-app:// make a new key that ends within the hour each time. Terraform's azurerm and az itself can't use azure://'s: it is for scripts and REST calls.\n")
	return nil
}

// fieldRef turns a 1Password item (a private link, or op://vault/item) into a
// reference to one field: the one meant for names if that is certain, the one
// given with --field, or the one the user picks. Other references pass through.
func (a *App) fieldRef(p *args, names []string) (string, error) {
	ref := strings.TrimSpace(p.str("from"))
	if !sources.IsItem(ref) {
		if p.has("field") {
			return "", usagef("--field only goes with a 1Password link or op://vault/item")
		}
		return ref, nil
	}
	it, err := sources.Locate(ref, a.sourceOptions())
	if err != nil {
		return "", fmt.Errorf("nothing was changed: %w", err)
	}
	f, sure := it.Pick(names...)
	if p.has("field") {
		if f, err = it.Choose(p.str("field")); err != nil {
			return "", err
		}
	} else if !sure {
		list := ""
		for i, f := range it.Fields {
			list += fmt.Sprintf("  %d  %s\n", i+1, f.Name())
		}
		if !a.stdinTTY() {
			return "", fmt.Errorf("nothing was changed: it is not clear which field of %s is %s. Run it again with --field and one of these:\n%s", it.Title, names[0], strings.TrimRight(list, "\n"))
		}
		a.printf("Which field of %s is %s?\n%s", it.Title, names[0], list)
		n, err := strconv.Atoi(a.choose("Number (Enter = stop): "))
		if err != nil || n < 1 || n > len(it.Fields) {
			return "", errors.New("stopped; nothing was changed")
		}
		f = it.Fields[n-1]
	}
	a.printf("1Password item %s, field %s\n", it.Title, f.Name())
	return f.Ref, nil
}

// readRef reads the value behind a reference the user typed.
func (a *App) readRef(ref string) (*sources.Source, string, error) {
	s, err := sources.Parse(ref)
	if err != nil {
		return nil, "", usagef("%v", err)
	}
	v, err := sources.NewBackend(s, nil, a.sourceOptions()).Read(ref)
	if err != nil {
		return nil, "", fmt.Errorf("nothing was changed, because the value could not be read from %s: %w", s.Name, err)
	}
	return s, v, nil
}

// addFrom adds a token whose value stays in another secret manager. It reads
// the value once, to be sure the reference works.
func (a *App) addFrom(p *args, name string) error {
	if err := a.refuseAgent("--from"); err != nil {
		return err
	}
	for _, o := range []string{"from-env", "from-rc", "stdin", "store", "aws-profile"} {
		if p.has(o) {
			return usagef("--%s and --from don't go together: the value stays where --from points", o)
		}
	}
	if err := validName(name); err != nil {
		return usagef("%v", err)
	}
	t := &store.Token{Name: name, Env: []string{store.DefaultEnvName(name)}, CreatedAt: a.Now().UTC()}
	if err := a.applyMeta(t, p); err != nil {
		return err
	}
	ready := func(f *store.File) error {
		if old := f.Get(name); old != nil {
			if old.From != "" && old.From == strings.TrimSpace(p.str("from")) {
				return fmt.Errorf("%s is set up already: it reads its value from that reference. Nothing was changed. Use it: ocluso run -t %s -- COMMAND", name, name)
			}
			return fmt.Errorf("token %s already exists; to read its value from there: ocluso edit %s --from REFERENCE", name, name)
		}
		return f.Conflict(t)
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	if err := ready(f); err != nil { // before asking the user to approve anything
		return err
	}
	ref, err := a.fieldRef(p, append([]string{name}, t.AllNames()...))
	if err != nil {
		return err
	}
	s, value, err := a.readRef(ref)
	if err != nil {
		return err
	}
	if !p.has("force") {
		if err := a.refuseRetired(value); err != nil {
			return err
		}
	}
	if !p.has("provider") && t.Provider == "" {
		t.Provider = checks.Detect(value, t.Env...)
	}
	if err := checkStandIn(f, t); err != nil {
		return err
	}
	jwtExpiry(t, value)
	t.Store, t.From = s.ID, ref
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
		return err
	}
	a.kr = nil // reopen: it was built without this token
	a.audit(audit.Entry{Event: "add", Via: "cli", Tokens: []string{name}, Result: "kept in " + s.Name})
	if s.Fresh {
		a.printf("Added %s. Each command gets a new key from %s, which ends by itself within about an hour.\n", name, s.Name)
	} else {
		a.printf("Added %s. Its value stays in %s; ocluso reads it there each time a command needs it.\n", name, s.Name)
	}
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

func (a *App) warnShort(value string) {
	if len(value) < 8 {
		a.eprintf("ocluso: warning: values shorter than 8 characters are hard to mask reliably\n")
	}
}

// movedKey is a change of `edit NAME --from REF`, checked but not yet saved.
type movedKey struct {
	src        *sources.Source
	ref, value string
	prev       store.Token // as it was when checked
	old        string      // the value stored by ocluso so far, if it could be read
}

// prepareFrom checks that name's value can come from a secret manager from
// now on. A stored value that differs is not given up without --force.
func (a *App) prepareFrom(p *args, name string) (*movedKey, error) {
	f, err := a.load()
	if err != nil {
		return nil, err
	}
	t := f.Get(name)
	if t == nil {
		return nil, fmt.Errorf("unknown token %s; add it with: ocluso add %s --from REFERENCE", name, name)
	}
	if t.AWSProfile != "" {
		return nil, fmt.Errorf("%s stands for an AWS profile and has no value to read; use another name: ocluso add NAME --from REFERENCE", name)
	}
	m := &movedKey{prev: *t}
	if m.ref, err = a.fieldRef(p, append([]string{name}, t.AllNames()...)); err != nil {
		return nil, err
	}
	if m.src, m.value, err = a.readRef(m.ref); err != nil {
		return nil, err
	}
	if t.From != "" {
		return m, nil
	}
	if isTouch(t) {
		return nil, fmt.Errorf("%s asks for Touch ID. First turn that off: ocluso edit %s --no-touch-id", name, name)
	}
	kr, err := a.keyring()
	if err != nil {
		return nil, err
	}
	m.old, err = kr.Get(name)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return nil, fmt.Errorf("nothing was changed, because the stored value could not be compared: %w", err)
	}
	if m.old != "" && m.old != m.value && !p.has("force") {
		return nil, fmt.Errorf("%s has a different value than the one ocluso stores, so nothing was changed. To use that one and drop the stored one, add --force", m.src.Name)
	}
	return m, nil
}

func (m *movedKey) apply(f *store.File, t *store.Token, now time.Time) error {
	if t.Store != m.prev.Store || t.From != m.prev.From {
		return fmt.Errorf("%s was changed by another command just now; try again", t.Name)
	}
	f.Unretire(m.value)
	if m.old != "" && m.old != m.value {
		f.Retire(t, m.old, now)
		t.Renew(now)
	}
	same := m.old == m.value
	if t.From == m.ref {
		changed, known := f.Note(t, m.value, now)
		if changed {
			t.Renew(now)
		}
		same = known && !changed
	} else { // another secret: that does not mean the one before was replaced
		t.LastPrint = ""
		f.Note(t, m.value, now)
	}
	if !same {
		t.LastCheck, t.CancelledAt = nil, nil
		if t.ExpirySource != "manual" {
			t.ExpiresAt, t.ExpirySource = nil, ""
		}
	}
	jwtExpiry(t, m.value)
	t.Store, t.From, t.Repo = m.src.ID, m.ref, "" // the user's own choice from now on
	return nil
}

// finishFrom removes the copy ocluso no longer uses. Only after the new
// reference is saved, so a failure never leaves the token without a value.
func (a *App) finishFrom(p *args, t *store.Token, m *movedKey) error {
	kr, err := a.keyring() // still the stores as they were
	if err != nil {
		return err
	}
	a.printf("%s now comes from %s; ocluso reads it there each time a command needs it.\n", t.Name, m.src.Name)
	if was := firstNonEmpty(m.prev.Store, keyring.PlatformDefault()); m.prev.From == "" && m.old != "" {
		if was == keyring.OnePasswordName { // the reference may point at this very item
			a.printf("  The 1Password item %s%s was left as it is.\n", keyring.OnePasswordTitlePrefix, t.Name)
		} else if err := kr.Delete(t.Name); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			a.eprintf("ocluso: warning: the old copy is still in %s: %v\n", storeLabel(was), err)
		} else {
			a.printf("  The copy in %s was removed. To go back: ocluso migrate --to keychain %s\n", storeLabel(was), t.Name)
		}
	}
	a.warnShort(m.value)
	a.kr = nil // reopen with the new reference
	if p.has("check") {
		_, err := a.runChecks([]string{t.Name}, false, false)
		return err
	}
	return nil
}

// rotateFrom replaces a key that is kept in another secret manager. Where
// ocluso can write there, it takes the new value and writes it; with --check
// and a value from a pipe or a variable, the provider is asked first, as for
// any other key. Elsewhere, and with --check alone, it looks whether the value
// was replaced there, and records the rotation only if it was.
func (a *App) rotateFrom(t *store.Token, p *args) error {
	label := storeLabel(t.Store)
	var expires *time.Time
	if p.has("expires") {
		var err error
		if expires, err = parseExpiry(p.str("expires"), a.Now()); err != nil {
			return usagef("%v", err)
		}
	}
	src, wrote := sources.ByID(t.Store), false
	gives := p.has("from-env") || p.has("stdin")
	switch writes := src != nil && src.Writes(); {
	case writes && !p.has("auto") && (!p.has("check") || gives):
		var err error
		if wrote, err = a.rotateInto(t, p, src); err != nil || !wrote {
			return err
		}
	case writes && p.has("auto"):
		return fmt.Errorf("%s is kept in %s (%s), and --auto can't write there yet. To write a new value there: ocluso rotate %s. To look whether it was replaced there: ocluso rotate %s --check", t.Name, label, printable(t.From), t.Name, t.Name)
	case !p.has("check") || p.has("auto") || gives:
		return fmt.Errorf("%s is kept in %s, which ocluso only reads. Replace the value there (%s), then run: ocluso rotate %s --check", t.Name, label, printable(t.From), t.Name)
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	kr.Fetched = nil // this command records the change itself
	v, err := kr.Fetch(t.Name)
	if err != nil {
		return fmt.Errorf("cannot read %s from %s: %w", t.Name, label, err)
	}
	now := a.Now().UTC()
	var changed, known bool
	if err := a.update(func(f *store.File) error {
		x := f.Get(t.Name)
		if x == nil || x.From != t.From {
			return fmt.Errorf("%s was changed by another command just now; try again", t.Name)
		}
		changed, known = f.Note(x, v, now)
		if !known && (p.has("force") || wrote) { // take the user's word for it, or our own
			changed = true
		}
		if !changed {
			return nil
		}
		x.Renew(now)
		x.LastCheck, x.CancelledAt = nil, nil
		if x.ExpirySource != "manual" {
			x.ExpiresAt, x.ExpirySource = nil, ""
		}
		if expires != nil {
			x.ExpiresAt, x.ExpirySource = expires, "manual"
		}
		jwtExpiry(x, v)
		return nil
	}); err != nil {
		return err
	}
	switch {
	case changed:
		a.audit(audit.Entry{Event: "rotate", Via: "cli", Tokens: []string{t.Name}, Result: "changed in " + label})
		a.printf("%s has a new value in %s. Recorded as rotated today.\n", t.Name, label)
	case known:
		a.printf("%s still has the same value in %s, so no rotation was recorded. Replace it there (%s), then run this again.\n", t.Name, label, printable(t.From))
	default:
		a.printf("No rotation was recorded: ocluso can't tell whether %s changed, because its value is short or simple. If you did replace it: ocluso rotate %s --check --force\n", t.Name, t.Name)
	}
	_, err = a.runChecks([]string{t.Name}, false, false)
	if f, lerr := a.load(); lerr == nil {
		x := f.Get(t.Name)
		a.afterRotation(t.Name, v, now, !p.has("no-send") && (x == nil || x.LastCheck == nil || x.LastCheck.Status != "invalid"))
	}
	return err
}

// rotateInto takes a new value for a key kept in another secret manager and
// writes it there. Everyone who reads that secret gets the new value, so a
// person is asked first. It reports whether anything was written.
func (a *App) rotateInto(t *store.Token, p *args, src *sources.Source) (bool, error) {
	if err := src.Missing(a.sourceOptions()); err != nil { // before the new key is asked for
		return false, fmt.Errorf("nothing was changed: %s is kept in %s, and %w", t.Name, src.Name, err)
	}
	if !p.has("yes") && !a.stdinTTY() { // before the value is taken from a pipe
		return false, fmt.Errorf("nothing was changed: the new value of %s would be written to %s (%s), for everyone who reads it there. If that is what you want, run it again with --yes", t.Name, src.Name, printable(t.From))
	}
	if f, err := a.load(); err == nil && a.stdinTTY() && !p.has("stdin") && !p.has("from-env") {
		a.impactBrief(f, t)
	}
	a.printf("%s is kept in %s, at %s. The new value is written there, for everyone who reads it there.\n", t.Name, src.Name, printable(t.From))
	value, err := a.readValue(p, t.Name, t.Env)
	if err != nil {
		return false, err
	}
	if err := validateValue(value); err != nil {
		return false, err
	}
	if !p.has("force") {
		if err := a.refuseRetired(value); err != nil {
			return false, err
		}
	}
	// Asked for with a value: a key its provider rejects is not written where
	// others read it.
	if p.has("check") {
		f, err := a.load()
		if err != nil {
			return false, err
		}
		kr, err := a.keyring()
		if err != nil {
			return false, err
		}
		if r := a.checkValue(f, kr, t, value, config.ShimDir()); r.Status == "invalid" && !r.Unsure && (t.Check == nil || len(t.Check.With) == 0) {
			return false, fmt.Errorf("the new value was rejected, so %s was not changed: %s. To store it anyway, rotate without the check", t.Name, strings.TrimRight(r.Message, ": "))
		}
	}
	if !p.has("yes") && !a.confirm(fmt.Sprintf("Write the new value of %s to %s?", t.Name, src.Name)) {
		return false, errors.New("aborted; nothing changed")
	}
	wrote, err := sources.NewBackend(src, nil, a.sourceOptions()).Write(t.From, value, false)
	switch {
	case err != nil && wrote:
		return false, fmt.Errorf("%s in %s: %w. When it is right there, record it with: ocluso rotate %s --check", t.Name, src.Name, err, t.Name)
	case err != nil:
		return false, fmt.Errorf("%s was not changed in %s: %w", t.Name, src.Name, err)
	case !wrote:
		a.printf("%s has that value in %s already. Nothing was changed.\n", t.Name, src.Name)
		return false, nil
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{t.Name}, Result: "new value written to " + src.Name})
	return true, nil
}

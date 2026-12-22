package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/standin"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// `ocluso move` takes the list of keys to another computer: names and
// settings, never a value. There, keys that live in 1Password or another
// secret manager work again by themselves, and ocluso asks for the rest.

const moveFileName = "ocluso-keys.json"

type moveKey struct {
	*store.Token
	OwnCheck bool `json:"own_check,omitempty"` // a check of the user's own: it runs a command, so it isn't moved
	OwnCerts bool `json:"own_certs,omitempty"` // --ca-file: a path on the old computer
}

type moveFile struct {
	Format  int       `json:"ocluso_move"`
	SavedAt time.Time `json:"saved_at"`
	Backend string    `json:"backend,omitempty"`
	OPVault string    `json:"op_vault,omitempty"`
	Warn    int       `json:"warn_days,omitempty"`
	Shims   []string  `json:"extra_shims,omitempty"`
	Kube    []string  `json:"kubernetes,omitempty"` // logins to get again from the cluster
	Keys    []moveKey `json:"keys"`

	bad []string // entries that can't be used, and why
}

func (a *App) cmdMove(in []string) error {
	if err := a.refuseAgent("moving to another computer"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"save", "", kBool}, {"dry-run", "n", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 1 || len(p.pos) == 0 && !p.has("save") || p.has("save") && p.has("dry-run") {
		return usagef("usage: ocluso move --save [FILE]   then, on the new computer: ocluso move FILE")
	}
	if p.has("save") {
		path := moveFileName
		if len(p.pos) == 1 {
			path = p.pos[0]
		}
		return a.moveSave(path)
	}
	return a.moveLoad(p.pos[0], p.has("dry-run"))
}

// portable is what of t means the same on another computer.
func portable(t *store.Token) *store.Token {
	return &store.Token{Name: t.Name, Env: t.Env, CommandEnv: t.CommandEnv, Provider: t.Provider, APIURL: t.APIURL, Commands: t.Commands,
		Store: t.Store, AWSProfile: t.AWSProfile, From: t.From, KeptIn: t.KeptIn, BaseURL: t.BaseURL, Headers: t.Headers, StandIn: t.StandIn, ShortLived: t.ShortLived, ShortPolicies: t.ShortPolicies, MakesKeys: t.MakesKeys,
		AgentDenied: t.AgentDenied, AgentsAllowed: t.AgentsAllowed, Only: t.Only, Elsewhere: t.Elsewhere, Note: t.Note, CreatedAt: t.CreatedAt, RotatedAt: t.RotatedAt,
		ExpiresAt: t.ExpiresAt, ExpirySource: t.ExpirySource, RotateEveryDays: t.RotateEveryDays, WarnDays: t.WarnDays, Copies: portableCopies(t.Copies)}
}

// portableCopies leaves out the fingerprints that only this computer can make.
func portableCopies(l []store.Copy) []store.Copy {
	l = slices.Clone(l)
	for i, c := range l {
		if s := siteOf(c.Place); s != nil && s.id == "gitlab" {
			l[i].Seen = ""
		}
	}
	return l
}

func validAPI(s string) bool {
	u, err := url.Parse(s)
	return s == "" || err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && printable(s) == s
}

func hasKey(s string) bool {
	return looksLikeKey(s) || len(commitcheck.NewFinder(nil).Keys([]byte(s))) > 0
}

func (a *App) moveSave(path string) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	m := &moveFile{Format: 1, SavedAt: a.Now().UTC(), Backend: f.Settings.Backend, OPVault: f.Settings.OPVault, Warn: f.Settings.WarnDays, Shims: f.Settings.ExtraShims}
	if m.Backend != keyring.OnePasswordName {
		m.Backend = ""
	}
	var typed, repos, notes []string
	ready := 0
	values := map[string]string{}
	for _, t := range f.Tokens {
		switch {
		case t.Kube != nil:
			m.Kube = append(m.Kube, t.Name)
			continue
		case t.Login != "":
			a.printf("%s is a login of another program and is not in the list. Sign in there again on the new computer.\n", t.Name)
			continue
		case t.KeyFile != nil:
			a.printf("%s is a key file and is not in the list. To take it along yourself: ocluso keep --back %s\n", t.Name, t.Name)
			continue
		case t.Incomplete():
			a.eprintf("ocluso: warning: %s was left out: its details are missing\n", t.Name)
			continue
		case t.Repo != "": // made by approving a project, and made again that way
			repos = append(repos, t.Name)
			continue
		}
		c := portable(t)
		c.Note = strings.Join(strings.Fields(c.Note), " ")
		if !validAPI(c.APIURL) { // it may have a password in it
			c.APIURL = ""
			a.printf("The --api-url of %s is not in the list, because it isn't a plain https address. Set it again on the new computer.\n", t.Name)
		}
		if hasKey(c.Note) {
			c.Note, notes = "", append(notes, t.Name)
		}
		probe := *c
		if err := checkMoved(&probe, a.Now().UTC()); err != nil {
			a.eprintf("ocluso: warning: %v, so it was left out\n", err)
			continue
		}
		where := firstNonEmpty(t.Store, keyring.PlatformDefault())
		if t.AWSProfile == "" && keyring.Quiet(where) {
			if v, err := kr.Get(t.Name); err == nil {
				values[t.Name] = v
			}
		}
		if t.AWSProfile != "" || t.From != "" || where == keyring.OnePasswordName || t.KeptIn != "" {
			ready++
		} else {
			typed = append(typed, t.Name)
		}
		m.Keys = append(m.Keys, moveKey{c, t.Check != nil, t.CAFile != ""})
	}
	if len(m.Keys)+len(m.Kube) == 0 {
		return errors.New("there are no keys to list yet")
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	// Nothing in there should be a key. Make sure of it.
	for n, v := range values {
		if q, _ := json.Marshal(v); len(v) >= 8 && (bytes.Contains(b, []byte(v)) || bytes.Contains(b, bytes.Trim(q, `"`))) {
			return fmt.Errorf("nothing was written: the value of %s is also in some setting, such as a note or an address. Change that first: ocluso edit NAME", n)
		}
	}
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists already. Delete it or give another name: ocluso move --save FILE", printable(path))
	}
	if err != nil {
		return err
	}
	_, err = out.Write(append(b, '\n'))
	if err = errors.Join(err, out.Close()); err != nil {
		os.Remove(path)
		return err
	}
	a.audit(audit.Entry{Event: "move", Via: "cli", Result: "saved the list of keys"})
	a.printf("Wrote %s: the names and settings of %s. No key is in it.\n", printable(path), plural(len(m.Keys), "key"))
	if ready > 0 {
		a.printf("\n%s will work on the new computer once you are signed in there (1Password, your secret manager, AWS).\n", plural(ready, "key"))
	}
	if len(typed) > 0 {
		a.printf("\nOnly on this computer: %s.\n", strings.Join(typed, ", "))
		a.printf("  Make new ones when ocluso asks for them on the new computer, and cancel the old ones. That is the safest way.\n" +
			"  To take the same keys along, move them to 1Password before you save the list: ocluso migrate --to 1password\n")
	}
	if len(repos) > 0 {
		a.printf("\nNot in the list: %s. They come back when you approve their projects there.\n", strings.Join(repos, ", "))
	}
	if len(m.Kube) > 0 {
		a.printf("\nKubernetes logins have to be made again: %s.\n", strings.Join(m.Kube, ", "))
	}
	if len(notes) > 0 {
		a.printf("\nThe note of %s was left out, because it looks like it has a key in it.\n", strings.Join(notes, ", "))
	}
	a.printf("\nOn the new computer, install ocluso, copy the file there and run: ocluso move %s\n", typedPath(filepath.Base(path)))
	return nil
}

// --- the new computer -------------------------------------------------------------

// checkMoved refuses anything that `ocluso add` would refuse too. The file may
// not be the one the user thinks it is.
func checkMoved(t *store.Token, now time.Time) error {
	if err := validName(t.Name); err != nil {
		return err
	}
	bad := func(what string) error { return fmt.Errorf("%s: its %s can't be right", t.Name, what) }
	if looksLikeKey(t.Name) || len(t.Env) == 0 {
		return bad("name")
	}
	envs := append([]string{}, t.Env...)
	for c, l := range t.CommandEnv {
		if !store.ValidCommandName(c) {
			return bad("list of commands")
		}
		envs = append(envs, l...)
	}
	for _, e := range envs {
		if !store.ValidEnvName(e) || looksLikeKey(e) {
			return bad("variable")
		}
		if project.UnsafeVar(e) { // it could make any program run something
			return fmt.Errorf("%s: $%s decides what programs run. If that is what you want, add the key yourself", t.Name, e)
		}
	}
	for _, c := range t.Commands {
		if !store.ValidCommandName(c) {
			return bad("list of commands")
		}
	}
	for _, n := range t.AgentsAllowed {
		if !store.ValidAgentName(n) {
			return bad("list of agents")
		}
	}
	t.AgentDenied = t.AgentDenied || len(t.AgentsAllowed) > 0
	if !contains(checks.Providers, t.Provider) || t.Provider == "custom" {
		t.Provider = ""
	}
	if !validAPI(t.APIURL) {
		return bad("address")
	}
	if t.BaseURL != "" {
		if _, err := standin.ParseBase(t.BaseURL); err != nil {
			return bad("gateway address")
		}
		t.StandIn = true
	}
	if !t.StandIn {
		t.Headers = nil
	}
	for _, h := range t.Headers {
		if x, err := gatewayHeader(h); err != nil || x != h {
			return bad("header")
		}
	}
	if t.StandIn {
		if why := standInProblem(t); why != "" {
			return errors.New(why)
		}
	}
	if hasKey(t.Note) || printable(t.Note) != t.Note {
		t.Note = ""
	}
	switch {
	case t.AWSProfile != "":
		if printable(t.AWSProfile) != t.AWSProfile || t.From != "" {
			return bad("AWS profile")
		}
		t.Store = store.AWSProfileStore
	case t.From != "":
		s, err := sources.Parse(t.From)
		if err != nil || printable(t.From) != t.From {
			return bad("address in the secret manager")
		}
		t.Store = s.ID
	case t.Store != keyring.OnePasswordName && t.Store != touchid.StoreName:
		t.Store = keyring.PlatformDefault()
	}
	if t.Store != touchid.StoreName || t.KeptIn != keyring.OnePasswordName {
		t.KeptIn = ""
	}
	for _, c := range t.Copies {
		ok := c.Place != "" && len(c.Place) <= 200 && printable(c.String()) == c.String() && !looksLikeKey(c.Place)
		if !c.ByHand() && isK8s(c.Place) {
			ok = len(c.Place) <= 400 && printable(c.String()) == c.String() && !looksLikeKey(c.Place) && goodK8sCopy(c)
		} else if !c.ByHand() && siteOf(c.Place) != nil {
			ok = ok && siteCopyOK(c)
		} else if !c.ByHand() {
			g, err := parseGitHub(c.Place)
			ok = ok && err == nil && g.repo != "" && ghSecretRe.MatchString(c.Secret) && contains([]string{"", "dependabot", "codespaces"}, c.App)
		}
		if !ok {
			return bad("list of copies")
		}
	}
	if t.RotateEveryDays < 0 || t.WarnDays < 0 {
		return bad("reminder")
	}
	if t.CreatedAt.IsZero() || t.CreatedAt.After(now) {
		t.CreatedAt = now
	}
	if t.RotatedAt != nil && t.RotatedAt.After(now) {
		t.RotatedAt = nil
	}
	return nil
}

func readMove(path string, now time.Time) (*moveFile, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 8<<20 {
		return nil, fmt.Errorf("%s is not a list made by `ocluso move --save`", printable(path))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := &moveFile{}
	if json.Unmarshal(b, m) != nil || m.Format < 1 {
		return nil, fmt.Errorf("%s is not a list made by `ocluso move --save`", printable(path))
	}
	if m.Format > 1 {
		return nil, fmt.Errorf("%s was made by a newer ocluso. Update this one first", printable(path))
	}
	seen, good := map[string]bool{}, []moveKey{}
	for i := range m.Keys {
		if m.Keys[i].Token == nil {
			return nil, fmt.Errorf("%s: an entry is empty", printable(path))
		}
		t := portable(m.Keys[i].Token)
		if err := checkMoved(t, now); err != nil {
			m.bad = append(m.bad, printable(err.Error()))
			continue
		}
		if seen[t.Name] {
			return nil, fmt.Errorf("%s: %s is in it twice. Nothing was changed", printable(path), t.Name)
		}
		seen[t.Name] = true
		m.Keys[i].Token = t
		good = append(good, m.Keys[i])
	}
	m.Keys = good
	for _, c := range m.Shims {
		if !store.ValidCommandName(c) {
			return nil, fmt.Errorf("%s: its list of commands can't be right. Nothing was changed", printable(path))
		}
	}
	for _, n := range m.Kube {
		if keyring.ValidateName(n) != nil {
			return nil, fmt.Errorf("%s: its list of Kubernetes logins can't be right. Nothing was changed", printable(path))
		}
	}
	if printable(m.OPVault) != m.OPVault || m.Backend != keyring.OnePasswordName || m.Warn < 0 {
		if m.Backend = ""; m.Warn < 0 || printable(m.OPVault) != m.OPVault {
			return nil, fmt.Errorf("%s: its settings can't be right. Nothing was changed", printable(path))
		}
	}
	return m, nil
}

func (a *App) moveLoad(path string, dry bool) error {
	m, err := readMove(path, a.Now().UTC())
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	// What can be done, before anything is.
	var todo []moveKey
	have := 0
	skip, careful := append([]string{}, m.bad...), []string{}
	plan := &store.File{Tokens: append([]*store.Token{}, f.Tokens...)}
	for _, k := range m.Keys {
		if f.Get(k.Name) != nil {
			have++
			continue
		}
		if err := plan.Conflict(k.Token); err != nil {
			skip = append(skip, fmt.Sprintf("%s: %v", k.Name, err))
			continue
		}
		plan.Put(k.Token)
		todo = append(todo, k)
		if k.BaseURL != "" {
			careful = append(careful, fmt.Sprintf("requests with %s go to %s", k.Name, k.BaseURL))
		}
		if k.APIURL != "" {
			careful = append(careful, fmt.Sprintf("%s is checked at %s", k.Name, k.APIURL))
		}
		for _, c := range k.Copies {
			if !c.ByHand() {
				careful = append(careful, fmt.Sprintf("when you replace %s, it is also sent to %s", k.Name, c))
			}
		}
	}
	// All keys in 1Password share one vault, so don't move it under existing ones.
	uses1P := f.Settings.OPVault != "" || f.Settings.Backend != ""
	for _, t := range f.Tokens {
		uses1P = uses1P || t.Store == keyring.OnePasswordName || t.KeptIn != ""
	}
	if m.OPVault+m.Backend != "" && !uses1P {
		s := "keys in 1Password are kept in your default vault"
		if m.OPVault != "" {
			s = "keys in 1Password are kept in the vault " + m.OPVault
		}
		if m.Backend != "" {
			s += ", and every key you add from now on goes there"
		}
		careful = append(careful, s)
	}
	a.printf("%s, saved on %s. %d to set up here", plural(len(m.Keys), "key"), m.SavedAt.Local().Format("2 Jan 2006"), len(todo))
	if have > 0 {
		a.printf(", %d already here", have)
	}
	a.printf(".\n")
	for _, k := range todo {
		where := "you paste it"
		switch {
		case k.AWSProfile != "":
			where = "AWS profile " + k.AWSProfile
		case k.From != "":
			where = k.From
		case k.Store == keyring.OnePasswordName, k.KeptIn != "":
			where = "from 1Password"
		}
		to := ""
		if len(k.Commands) > 0 {
			to = ", for " + strings.Join(k.Commands, ", ")
		}
		if v := k.EnvSummary(); v != store.DefaultEnvName(k.Name) && k.AWSProfile == "" {
			to += ", as $" + strings.ReplaceAll(v, ", ", ", $")
		}
		a.printf("  %-28s %s%s\n", k.Name, where, to)
	}
	for _, s := range skip {
		a.printf("  Left out: %s\n", s)
	}
	for _, c := range careful {
		a.printf("  CHECK: %s.\n", c)
	}
	var shims []string
	for _, c := range m.Shims {
		if !contains(f.Settings.ExtraShims, c) {
			shims = append(shims, c)
		}
	}
	if len(shims) > 0 {
		a.printf("Commands that get a project's keys once you approve the project: %s.\n", strings.Join(shims, ", "))
	}
	if len(todo) == 0 && len(shims) == 0 {
		a.moveRest(m)
		return nil
	}
	if dry {
		a.printf("Nothing was changed.\n")
		return nil
	}
	if !a.stdinTTY() {
		return errors.New("nothing changed: run this in a terminal, where it can ask you")
	}
	if !a.confirm("Is this your own list, and shall ocluso set these up?") {
		return exitError{exitErr, "Nothing was changed."}
	}
	if err := a.update(func(f *store.File) error {
		if !uses1P {
			f.Settings.OPVault, f.Settings.Backend = m.OPVault, m.Backend
		}
		if f.Settings.WarnDays == 0 {
			f.Settings.WarnDays = m.Warn
		}
		f.Settings.ExtraShims = append(f.Settings.ExtraShims, shims...)
		sort.Strings(f.Settings.ExtraShims)
		a.syncShims(f)
		return nil
	}); err != nil {
		return err
	}
	a.kr = nil
	a.audit(audit.Entry{Event: "move", Via: "cli", Result: "from a saved list"})
	left := a.moveKeys(todo)
	a.printf("\n%d of %s set up.\n", len(todo)-len(left), plural(len(todo), "key"))
	if len(left) > 0 {
		a.printf("Still missing: %s. Run this again to add them.\n", strings.Join(left, ", "))
	}
	a.moveRest(m)
	return nil
}

// moveKeys sets up each key and returns the names of those that are missing.
func (a *App) moveKeys(todo []moveKey) (left []string) {
	var ask []moveKey
	fail := func(k moveKey, err error) {
		a.eprintf("ocluso: %s was not set up: %v\n", k.Name, err)
		left = append(left, k.Name)
	}
	put := func(t *store.Token) error {
		err := a.update(func(f *store.File) error {
			if f.Get(t.Name) != nil {
				return errors.New("it was added by another command just now")
			}
			if err := f.Conflict(t); err != nil {
				return err
			}
			f.Put(t)
			a.syncShims(f)
			return nil
		})
		if err == nil {
			a.kr = nil // reopen: it was built without this one
			a.audit(audit.Entry{Event: "add", Via: "move", Tokens: []string{t.Name}})
		}
		return err
	}
	locks := touchid.Ready()
	for _, k := range todo {
		t := k.Token
		if isTouch(t) && locks != nil {
			a.eprintf("ocluso: %s asked for Touch ID, which doesn't work here (%v). It won't ask on this computer.\n", t.Name, locks)
			t.Store, t.KeptIn = firstNonEmpty(t.KeptIn, keyring.PlatformDefault()), ""
		}
		if t.AWSProfile != "" || t.From != "" || isTouch(t) && t.KeptIn != "" {
			if err := put(t); err != nil {
				fail(k, err)
				continue
			}
			if isTouch(t) {
				f, err := a.load()
				if err == nil {
					err = a.repairTouch(f, f.Get(t.Name), false)
				}
				if err != nil {
					a.eprintf("ocluso: %s is not here yet: %v\n  Try again: ocluso edit %s --touch-id\n", t.Name, err, t.Name)
				}
			}
			continue
		}
		kr, err := a.keyring()
		if err != nil {
			fail(k, err)
			continue
		}
		if t.Store == keyring.OnePasswordName {
			b, err := kr.Backend(t.Store)
			if err == nil {
				_, err = b.Get(t.Name)
			}
			if err == nil {
				err = put(t)
			} else if errors.Is(err, keyring.ErrNotFound) {
				a.printf("%s isn't in 1Password.\n", t.Name)
				ask = append(ask, k)
				continue
			}
			if err != nil {
				fail(k, err)
			}
			continue
		}
		// The keychain may have come along with the rest of the old computer.
		if b, err := kr.Backend(keyring.PlatformDefault()); err == nil && !isTouch(t) && keyring.Quiet(keyring.PlatformDefault()) {
			if v, err := b.Get(t.Name); err == nil && validateValue(v) == nil {
				t.Store = keyring.PlatformDefault()
				if err := put(t); err != nil {
					fail(k, err)
				} else {
					a.printf("%s was already in this computer's keychain.\n", t.Name)
				}
				continue
			}
		}
		ask = append(ask, k)
	}
	if len(ask) == 0 {
		return left
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		for _, k := range ask {
			left = append(left, k.Name)
		}
		return left
	}
	defer tty.Close()
	fmt.Fprintf(tty, "\nMake a new key for each of these and paste it (input is hidden), or press Return to skip it.\n")
	for _, k := range ask {
		t := k.Token
		if page := keyPage(t.Provider, t.Env...); page != "" && t.APIURL == "" && t.BaseURL == "" {
			fmt.Fprintf(tty, "  %s\n", page)
		}
		if isTouch(t) {
			if done, err := a.adoptTouch(t, false); done {
				continue
			} else if err != nil {
				fail(k, err)
				continue
			}
			if err := a.prepareTouch(t.Name); err != nil { // before there is a value to lose
				fail(k, err)
				continue
			}
		}
		done := quietInput(tty)
		v := a.askHidden(tty, t.Name)
		done()
		if v == "" {
			left = append(left, k.Name)
			continue
		}
		if f, err := a.load(); err != nil || f.Get(t.Name) != nil || f.Conflict(t) != nil {
			fail(k, errors.New("another command added a key like it just now"))
			continue
		}
		// A new key: the old one's dates don't apply, and copies elsewhere are old.
		date := t.ExpirySource == "manual"
		t.CreatedAt, t.RotatedAt, t.ExpiresAt, t.ExpirySource = a.Now().UTC(), nil, nil, ""
		if _, _, err := a.storeNewToken(t, v, t.Store, t.Provider == "", "move"); err != nil {
			fail(k, err)
			continue
		}
		if date {
			a.printf("  The old one had an end date that you set. For this one: ocluso edit %s --expires DATE\n", t.Name)
		}
		if len(t.Copies) > 0 {
			a.printf("  Copies in %s have the old key. Update them: ocluso send %s\n", copiesOf(t), t.Name)
		}
	}
	return left
}

// moveRest says what a list of keys can't bring along.
func (a *App) moveRest(m *moveFile) {
	a.printf("\nNext:\n  ocluso setup        connect your shell and AI tools\n  ocluso check        see whether every key works\n  ocluso              in each project, to approve it on this computer\n")
	for _, k := range m.Keys {
		if k.OwnCheck {
			a.printf("%s had a check of your own. Add it again: ocluso edit %s --check-cmd CMD (or --check-url URL)\n", k.Name, k.Name)
		}
		if k.OwnCerts {
			a.printf("%s used your company's certificates. Add them again: ocluso edit %s --ca-file FILE\n", k.Name, k.Name)
		}
	}
	if len(m.Kube) > 0 {
		a.printf("Kubernetes: sign in to your clusters again, then run: ocluso kube move (was: %s)\n", strings.Join(m.Kube, ", "))
	}
}

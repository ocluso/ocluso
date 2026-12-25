package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/checks"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/health"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/policy"
	"github.com/ocluso/ocluso/internal/rules"
	"github.com/ocluso/ocluso/internal/shims"
	"github.com/ocluso/ocluso/internal/sources"
	"github.com/ocluso/ocluso/internal/standin"
	"github.com/ocluso/ocluso/internal/store"
	"github.com/ocluso/ocluso/internal/touchid"
)

var metaSpecs = []spec{
	{"env", "e", kMulti}, {"provider", "p", kString}, {"for", "", kMulti},
	{"expires", "", kString}, {"rotate-every", "", kString}, {"warn", "", kString},
	{"no-agents", "", kBool}, {"agents", "", kOpt}, {"api-url", "", kString},
	{"check-cmd", "", kString}, {"check-url", "", kString}, {"check-header", "", kMulti},
	{"with", "", kMulti}, {"note", "", kString}, {"json", "", kBool},
	{"command-env", "", kMulti}, {"stand-in", "", kBool}, {"no-stand-in", "", kBool}, {"record-hosts", "", kBool}, {"no-record-hosts", "", kBool},
	{"ask-new-hosts", "", kBool}, {"no-ask-new-hosts", "", kBool}, {"allow-host", "", kMulti}, {"forget-host", "", kMulti},
	{"base-url", "", kString}, {"ca-file", "", kString}, {"header", "", kString},
	{"short-lived", "", kBool}, {"no-short-lived", "", kBool},
	{"locked-agents", "", kBool}, {"no-locked-agents", "", kBool},
	{"read-only", "", kBool}, {"no-read-only", "", kBool}, {"ask-to-push", "", kBool}, {"no-ask-to-push", "", kBool}, {"ask-to-change", "", kBool}, {"no-ask-to-change", "", kBool},
}

// parseCommandEnv parses "gh=GH_TOKEN,glab=GITLAB_TOKEN" items.
func parseCommandEnv(items []string) (map[string][]string, error) {
	m := map[string][]string{}
	for _, it := range items {
		if it == "" {
			continue
		}
		cmd, env, ok := strings.Cut(it, "=")
		if !ok {
			cmd, env, ok = strings.Cut(it, ":")
		}
		cmd, env = strings.TrimSpace(cmd), strings.TrimSpace(env)
		if err := refuseKeyName(env, it); err != nil {
			return nil, err
		}
		if !ok || !store.ValidCommandName(cmd) || !store.ValidEnvName(env) {
			return nil, usagef("--command-env expects CMD=ENV_VAR items, e.g. gh=GH_TOKEN (got %q)", it)
		}
		m[cmd] = append(m[cmd], env)
	}
	if len(m) == 0 {
		return nil, nil
	}
	return m, nil
}

var valueSpecs = []spec{{"from-env", "", kOpt}, {"stdin", "", kBool}, {"check", "", kBool}}

// applyMeta applies metadata flags to t.
func (a *App) applyMeta(t *store.Token, p *args) error {
	if p.has("env") {
		if err := refuseKeyName(p.multi("env")...); err != nil {
			return err
		}
		var envs []string
		for _, e := range p.multi("env") {
			if !store.ValidEnvName(e) {
				return usagef("invalid env var name %q", e)
			}
			envs = append(envs, e)
		}
		if len(envs) > 0 {
			t.Env = envs
		}
	}
	if p.has("command-env") {
		m, err := parseCommandEnv(p.multi("command-env"))
		if err != nil {
			return err
		}
		t.CommandEnv = m
	}
	if p.has("provider") {
		pr := strings.ToLower(p.str("provider"))
		if pr == "none" {
			pr = ""
		}
		ok := pr == ""
		for _, x := range checks.Providers {
			ok = ok || x == pr
		}
		if !ok {
			guess := ""
			if n := nearest(pr, checks.Providers); n != "" {
				guess = " Did you mean " + n + "?"
			}
			return usagef("unknown provider%s.%s All of them: ocluso providers", typed(pr), guess)
		}
		t.Provider = pr
	}
	if p.has("for") {
		var cmds []string
		for _, c := range p.multi("for") {
			if c == "" {
				continue
			}
			if !store.ValidCommandName(c) {
				return usagef("invalid command name %q", c)
			}
			cmds = append(cmds, c)
		}
		sort.Strings(cmds)
		t.Commands = cmds
	}
	if p.has("expires") {
		e, err := parseExpiry(p.str("expires"), a.Now())
		if err != nil {
			return usagef("%v", err)
		}
		t.ExpiresAt = e
		t.ExpirySource = ""
		if e != nil {
			t.ExpirySource = "manual"
		}
	}
	if p.has("rotate-every") {
		d, err := parseDays(p.str("rotate-every"))
		if err != nil {
			return usagef("%v", err)
		}
		t.RotateEveryDays = d
	}
	if p.has("warn") {
		d, err := parseDays(p.str("warn"))
		if err != nil {
			return usagef("%v", err)
		}
		t.WarnDays = d
	}
	if p.has("no-agents") {
		t.AgentDenied, t.AgentsAllowed = true, nil
	}
	if p.has("agents") { // --agents = all, --agents=codex,cursor = only those
		t.AgentDenied, t.AgentsAllowed = false, nil
		list := p.vals["agents"]
		for _, n := range strings.Split(strings.Join(list, ","), ",") {
			if n = strings.TrimSpace(n); n == "" {
				continue
			}
			if !store.ValidAgentName(n) {
				return usagef("invalid agent name %q (e.g. claude-code, codex, cursor)", n)
			}
			if !contains(t.AgentsAllowed, n) {
				t.AgentsAllowed = append(t.AgentsAllowed, n)
			}
		}
		if len(list) > 0 && len(t.AgentsAllowed) == 0 {
			return usagef("--agents= needs agent names; use --agents alone to allow all, or --no-agents for none")
		}
		t.AgentDenied = len(t.AgentsAllowed) > 0
	}
	if err := a.applyGateway(t, p); err != nil {
		return err
	}
	if p.has("locked-agents") || p.has("no-locked-agents") {
		if p.has("locked-agents") && p.has("no-locked-agents") {
			return usagef("choose --locked-agents or --no-locked-agents")
		}
		if p.has("no-locked-agents") && t.LockedOnly {
			if err := a.loosen("giving a key to agents that aren't locked down"); err != nil {
				return err
			}
		}
		t.LockedOnly = p.has("locked-agents")
	}
	if p.has("stand-in") || p.has("no-stand-in") {
		if p.has("stand-in") && p.has("no-stand-in") {
			return usagef("choose --stand-in or --no-stand-in")
		}
		t.StandIn = p.has("stand-in")
	}
	if p.has("read-only") || p.has("no-read-only") {
		if p.has("read-only") && p.has("no-read-only") {
			return usagef("choose --read-only or --no-read-only")
		}
		if p.has("read-only") && !t.ReadOnly { // ocluso then leaves it as it is
			if err := a.refuseAgent("marking a key read-only"); err != nil {
				return err
			}
		}
		t.ReadOnly = p.has("read-only")
	}
	if on, off := p.has("ask-to-push") || p.has("ask-to-change"), p.has("no-ask-to-push") || p.has("no-ask-to-change"); on || off {
		switch {
		case on && off:
			return usagef("choose --ask-to-change or --no-ask-to-change")
		case on && ownRulesKind(t) == "":
			return usagef("--ask-to-change is for GitHub and AWS keys and Kubernetes logins: ocluso knows what gh, git, aws and kubectl do with them")
		case p.has("ask-to-push") && ownRulesKind(t) != "github":
			return usagef("--ask-to-push is for GitHub keys; for this one: --ask-to-change")
		case off && t.AskToPush:
			if err := a.refuseAgent("letting a key change things without asking"); err != nil {
				return err
			}
		}
		t.AskToPush = on
	}
	if p.has("record-hosts") || p.has("no-record-hosts") {
		if p.has("record-hosts") && p.has("no-record-hosts") {
			return usagef("choose --record-hosts or --no-record-hosts")
		}
		t.RecordHosts = p.has("record-hosts")
	}
	if p.has("ask-new-hosts") || p.has("no-ask-new-hosts") || p.has("allow-host") || p.has("forget-host") || p.has("no-record-hosts") {
		if err := a.editHosts(t, p); err != nil {
			return err
		}
	}
	if t.BaseURL != "" && !t.StandIn {
		return usagef("a key with a --base-url is only used through a stand-in, so that it goes nowhere else. To drop the address: --base-url ''")
	}
	if p.has("short-lived") || p.has("no-short-lived") {
		if p.has("short-lived") && p.has("no-short-lived") {
			return usagef("choose --short-lived or --no-short-lived")
		}
		t.ShortLived = p.has("short-lived")
	}
	if p.has("api-url") {
		t.APIURL = p.str("api-url")
	}
	if p.has("note") {
		t.Note = p.str("note")
	}
	if p.has("check-cmd") || p.has("check-url") || p.has("check-header") || p.has("with") {
		c := t.Check
		if c == nil {
			c = &store.CustomCheck{}
		}
		if p.has("check-cmd") {
			c.Command = p.str("check-cmd")
		}
		if p.has("check-url") {
			c.URL = p.str("check-url")
		}
		if p.has("check-header") {
			c.Headers = p.multi("check-header")
		}
		if p.has("with") {
			c.With = p.multi("with")
		}
		if c.Command == "" && c.URL == "" {
			t.Check = nil
		} else {
			t.Check = c
			if t.Provider == "" {
				t.Provider = "custom"
			}
		}
	}
	return nil
}

// jwtExpiry sets expiry from a JWT value unless the user set one manually.
func jwtExpiry(t *store.Token, value string) {
	if t.ExpirySource == "manual" {
		return
	}
	if c, err := checks.ParseJWT(value); err == nil && c.Exp != nil {
		t.ExpiresAt, t.ExpirySource = c.Exp, "jwt"
	}
}

func (a *App) syncShims(f *store.File) {
	bin, err := selfPath()
	if err != nil {
		return
	}
	if err := a.ownChange(f, func() error {
		_, _, err := shims.Sync(config.ShimDir(), bin, f.Commands())
		return err
	}); err != nil {
		a.eprintf("ocluso: warning: updating shims: %v\n", err)
	}
	a.knowPrograms(f.Commands())
}

func (a *App) cmdAdd(in []string) (err error) {
	p, err := parse(in, append(append(append([]spec{{"force", "f", kBool}, {"store", "", kString}, {"from-rc", "", kString}, {"aws-profile", "", kString}, {"from", "", kString}, {"field", "", kString}, {"pair", "", kBool}}, metaSpecs...), scopeSpecs[:2]...), append(touchSpecs, valueSpecs...)...), false)
	if err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return usagef("usage: ocluso add NAME [--env VAR] [--provider P] [--for cmd,...] [--only DIR,... [--elsewhere touch-id]] [--expires DATE] [--rotate-every 90d] [--no-agents] [--from-env[=VAR] | --from-rc FILE:LINE | --from REFERENCE | --stdin]\n       ocluso add AWS_ACCESS_KEY_ID --pair   both halves of a key that has two")
	}
	if p.has("pair") {
		if err := pairOptions(p); err != nil {
			return err
		}
	}
	if p.has("every") {
		if !p.has("touch-id") {
			return usagef("with add, --every goes with --touch-id")
		}
		defer func() {
			if err == nil {
				err = a.keyEvery(p.pos[0], p.str("every"))
			}
		}()
	}
	name := p.pos[0]
	if f, err := a.load(); err == nil && f.Get(name) != nil && f.Get(name).KeyFile != nil {
		return notPlainHere(f.Get(name))
	}
	if st := p.str("store"); isPlace(st) { // before asking for the value
		if _, err := sources.At(st); err != nil {
			return usagef("%v", err)
		}
		for _, o := range []string{"touch-id", "pair", "from", "aws-profile"} {
			if p.has(o) {
				return usagef("--%s doesn't go with a key that is kept in another secret manager", o)
			}
		}
	} else if st != "" && normalizeStore(st) == "" {
		return usagef("unknown store %q (use keychain, 1password, or a place in another secret manager such as %s)", st, sources.PlaceExamples["vault"])
	}
	if err := refuseKeyName(name); err != nil {
		return err
	}
	if p.has("keep-in") && !p.has("touch-id") {
		return usagef("with add, --keep-in goes with --touch-id")
	}
	if err := a.checkTouchOptions(p); err != nil {
		return err
	}
	if p.has("from") {
		return a.addFrom(p, name)
	}
	if p.has("field") {
		return usagef("--field only goes with --from")
	}
	if p.has("aws-profile") {
		return a.addAWSProfile(p, name)
	}
	if p.has("from-rc") {
		if err := a.refuseAgent("importing a value from a shell file"); err != nil {
			return err
		}
	}
	// A check runs later with the user's rights and other tokens (--with), so
	// an agent must not choose what it runs or where it sends the value.
	for _, o := range []string{"check-cmd", "check-url", "check-header", "with", "api-url", "base-url", "ca-file", "header"} {
		if p.has(o) {
			if err := a.refuseAgent("--" + o); err != nil {
				return err
			}
		}
	}
	if err := validName(name); err != nil {
		return usagef("%v", err)
	}
	if p.has("force") {
		if err := a.loosen("overwriting a token"); err != nil {
			return err
		}
	}
	if p.has("pair") {
		return a.addPair(p, name)
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	if f.Get(name) != nil && !p.has("force") {
		return fmt.Errorf("token %s already exists; use `ocluso rotate %s` to replace its value or `ocluso edit %s` for metadata", name, name, name)
	}
	// In another secret manager: when this key was sent there by name, or
	// when a person adds a new one and that is where added keys go.
	if place := keepPlace(p, f); place != "" && !p.has("touch-id") && (isPlace(p.str("store")) || f.Get(name) == nil && !a.Agent && !p.has("from-rc")) {
		return a.addInto(p, name, place)
	}
	t := &store.Token{Name: name, Env: []string{store.DefaultEnvName(name)}, CreatedAt: a.Now().UTC()}
	if err := a.applyMeta(t, p); err != nil {
		return err
	}
	if err := a.applyScope(t, p); err != nil {
		return err
	}
	if err := f.Conflict(t); err != nil {
		return err
	}
	if p.has("touch-id") {
		if f.Get(name) != nil {
			return fmt.Errorf("%s already exists. To lock it: ocluso edit %s --touch-id; to replace its value: ocluso rotate %s", name, name, name)
		}
		if done, err := a.adoptTouch(t, p.has("force")); done || err != nil {
			return err
		}
		a.printf("Touch ID or your password first, to prove that you can open it later. Then the key.\n")
	}
	if p.has("touch-id") || isTouch(f.Get(name)) {
		if p.has("store") {
			return fmt.Errorf("%s asks for Touch ID. First turn that off: ocluso edit %s --no-touch-id", name, name)
		}
		if err := a.prepareTouch(name); err != nil { // before there is a value to lose
			return err
		}
	}
	var value string
	if p.has("from-rc") {
		value, err = valueFromRC(p.str("from-rc"))
	} else {
		value, err = a.readValue(p, name, t.Env)
	}
	if err != nil {
		return err
	}
	if err := validateValue(value); err != nil {
		return err
	}
	if !p.has("force") {
		if err := a.refuseRetired(value); err != nil {
			return err
		}
	}
	// The provider decides which check runs, so say where it came from.
	from, several := "", []string(nil)
	if !p.has("provider") {
		names := append([]string{name}, t.Env...)
		switch d := checks.Detect(value, names...); {
		case d != "" && d == checks.Detect(value):
			t.Provider, from = d, "the token format"
		case d != "":
			t.Provider, from = d, "its name"
		default:
			if t.Provider, several = checks.FromName(names...); t.Provider != "" {
				from = "its name"
			}
		}
	}
	old := "" // --force: what is being overwritten
	if prev := f.Get(name); prev != nil && prev.AWSProfile == "" {
		t.Replaced = prev.Replaced
		if kr, err := a.keyring(); err == nil {
			old, _ = kr.Get(name)
		}
	}
	storeName := ""
	if st := p.str("store"); st != "" {
		if storeName = normalizeStore(st); storeName == "" {
			return usagef("unknown store %q (use keychain or 1password)", st)
		}
	}
	if p.has("touch-id") {
		storeName = touchid.StoreName
	} else if prev := f.Get(name); isTouch(prev) {
		t.KeptIn, t.LastPrint = prev.KeptIn, prev.LastPrint
	}
	if prev := f.Get(name); prev != nil && prev.From != "" && storeName == "" {
		storeName = firstNonEmpty(f.Settings.Backend, keyring.PlatformDefault()) // ocluso can't write where it was
	}
	// A person typed a dangerous key and said nothing about who may use it.
	note, chosen := "", false
	for _, o := range []string{"touch-id", "no-touch-id", "agents", "no-agents", "stand-in", "no-stand-in", "base-url", "store", "ask-to-push", "no-ask-to-push", "ask-to-change", "no-ask-to-change", "read-only"} {
		chosen = chosen || p.has(o)
	}
	why := ""
	if f.Get(name) == nil && !chosen && !a.Agent {
		why = sensitive(t, value)
	}
	if why != "" && a.stdinTTY() {
		storeName, note = a.protectNew(f, t, value, why)
	}
	every := time.Duration(0) // how long one approval lasts, when ocluso chose Touch ID by itself
	if why != "" && storeName == touchid.StoreName {
		every = autoEvery(t, value)
	}
	// --force over a key whose value ocluso could not read (a Touch ID key not
	// opened, a password manager that is locked): a Touch ID key's fingerprint
	// still tells whether it is the same; anything else counts as replaced.
	prev := f.Get(name)
	same := old != "" && old == value || old == "" && isTouch(prev) && f.Locked(value) == prev
	replaced := prev != nil && prev.AWSProfile == "" && !same
	// Tailscale's and Cloudflare's --short-lived are turned on once the key is
	// stored: that takes the other half, or asking Cloudflare with it.
	shortFlag := false
	if prov := firstNonEmpty(t.Provider, checks.Detect(value, t.Env...)); t.ShortLived && prov != "aws" && (prov == "cloudflare" || tsName(t)) {
		t.ShortLived, shortFlag = false, true
	}
	backendDesc, _, err := a.storeNewToken(t, value, storeName, false, "cli")
	if err != nil {
		return err
	}
	if replaced {
		if err := a.update(func(f *store.File) error {
			if t := f.Get(name); t != nil {
				now := a.Now().UTC()
				if old != "" {
					f.Retire(t, old, now) // a Touch ID key's was retired by its fingerprint
				}
				t.Renew(now) // a replacement, also for `hacked`
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if isTouch(t) {
		backendDesc = "this Mac's keychain, behind Touch ID"
	}
	if every > 0 {
		if err := setKeyEvery(name, every.String()); err != nil {
			a.eprintf("ocluso: warning: %s asks for Touch ID at every use: %v\n  To ask once an hour: ocluso edit %s --every 1h\n", name, err, name)
		}
	}
	a.printf("Stored %s in %s.\n%s", name, backendDesc, note)
	if prev != nil { // --force: other places may have the one before
		if same {
			late := prev.Old()
			if err := a.update(func(f *store.File) error {
				if x := f.Get(name); x != nil {
					for i, c := range x.Copies {
						if !slices.ContainsFunc(late, c.Same) {
							x.Copies[i].At = x.CreatedAt
						}
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}
		a.afterRotation(name, value, a.Now(), false)
	}
	if p.has("keep-in") {
		kr, err := a.keyring()
		if err == nil {
			t.KeptIn, err = a.keepSpare(kr, name, value)
		}
		if err == nil {
			err = a.update(func(f *store.File) error {
				if x := f.Get(name); x != nil {
					x.KeptIn = t.KeptIn
				}
				return nil
			})
		}
		if err != nil {
			a.eprintf("ocluso: warning: no spare copy: %v\n  Try again: ocluso edit %s --keep-in 1password\n", err, name)
		}
	} else {
		a.updateSpare(t, value)
	}
	if isTouch(t) {
		a.printTouchLoss(t)
	}
	switch {
	case from != "":
		a.printf("  provider: %s (from %s; change with: ocluso edit %s --provider P, or --provider none)\n", t.Provider, from, name)
	case len(several) > 1:
		a.printf("  provider: none, so no check: the name has %s in it. Choose one: ocluso edit %s --provider %s\n", strings.Join(several, " and "), name, several[0])
	}
	if why := checks.TooShort(t.Provider, value); why != "" {
		a.eprintf("ocluso: warning: is the whole key there? %s. If part is missing: ocluso rotate %s\n", why, name)
	}
	a.printf("  injected as: $%s", strings.ReplaceAll(t.EnvSummary(), ", ", ", $"))
	if len(t.Commands) > 0 {
		a.printf(" into: %s (automatic via shims)", strings.Join(t.Commands, ", "))
	}
	a.printf("\n")
	if w := scopeText(t); w != "" {
		a.printf("  where: %s\n", w)
	}
	if t.ExpiresAt != nil {
		a.printf("  expires: %s (%s)\n", fmtDate(t.ExpiresAt), t.ExpirySource)
	}
	if len(value) < 8 {
		a.eprintf("ocluso: warning: values shorter than 8 characters are hard to mask reliably\n")
	}
	if p.has("from-env") {
		a.printf("  You can now `unset %s` in this shell.\n", firstNonEmpty(p.str("from-env"), t.Env[0]))
	}
	if p.has("check") {
		_, err := a.runChecks([]string{name}, false, false)
		return err
	}
	a.hintSiblings(t)
	if !p.has("json") {
		if err := a.offerShort(name, value, shortFlag); err != nil {
			return err
		}
	}
	if why != "" && note == "" {
		a.printf("This key is sensitive (%s), and any program that asks can use it. Protect it: ocluso protect %s\n", why, name)
	}
	a.printf("Use it: ocluso run -t %s -- <command>   |   verify: ocluso check %s\n", name, name)
	return nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (a *App) cmdEdit(in []string) error {
	specs := append([]spec{{"clear-check", "", kBool}, {"from", "", kString}, {"field", "", kString}, {"check", "", kBool}, {"force", "f", kBool}, {"level", "", kString}, {"like", "", kString},
		{"remote", "", kOpt}, {"no-remote", "", kBool}}, append(append(touchSpecs, metaSpecs...), scopeSpecs...)...)
	if hasLevel(in) { // agents may raise a level (levels.go)
		p, err := parse(in, specs, false)
		if err != nil {
			return err
		}
		return a.editLevel(p)
	}
	p, err := parse(in, specs, false)
	if err != nil {
		return err
	}
	if err := a.refuseOrLoosen(editLoosens(p), "editing token settings"); err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return usagef("usage: ocluso edit NAME [metadata options] [--from REFERENCE]")
	}
	name := p.pos[0]
	touch := p.has("touch-id") || p.has("no-touch-id") || p.has("keep-in")
	// Before anything is asked of 1Password or another manager.
	if f, err := a.load(); err == nil && f.Get(name) != nil && f.Get(name).Kube.Whole() {
		for _, o := range []string{"keep-in", "from"} {
			if p.has(o) {
				return fmt.Errorf("--%s doesn't go with %s: it is a whole Kubernetes login, not one key", o, name)
			}
		}
	}
	if err := a.checkTouchOptions(p); err != nil {
		return err
	}
	if p.has("every") && p.str("every") != "0" && !p.has("touch-id") {
		if f, err := a.load(); err == nil && f.Get(name) != nil && !isTouch(f.Get(name)) && !levelAsks(f, f.Get(name)) {
			return fmt.Errorf("%s doesn't ask for Touch ID, so there is nothing to ask less often. Both at once: ocluso edit %s --touch-id --every %s", name, name, p.str("every"))
		}
	}
	if !p.has("from") && (p.has("force") && !touch || p.has("check") || p.has("field")) {
		return usagef("--force, --check and --field only go with --from; to check a token: ocluso check %s", name)
	}
	if f, err := a.load(); err == nil && f.Get(name) != nil && f.Get(name).KeyFile != nil {
		for _, o := range []string{"from", "keep-in", "provider", "api-url", "stand-in", "base-url", "check-cmd", "check-url", "check-header", "with"} {
			if p.has(o) {
				return fmt.Errorf("--%s doesn't go with a key file", o)
			}
		}
	}
	if f, err := a.load(); err == nil && f.Get(name) != nil && p.has("api-url") && shortAt(f.Get(name)) != "" && strings.TrimRight(p.str("api-url"), "/") != strings.TrimRight(f.Get(name).APIURL, "/") {
		if err := a.loosen("changing where a key that makes keys is sent"); err != nil {
			return err
		}
	}
	lowered, from := "", "" // a flag that takes the key to a lower level
	if f, err := a.load(); err == nil && f.Get(name) != nil {
		if from, lowered, err = a.lowerByFlags(f, f.Get(name), p); err != nil {
			return err
		}
	}
	var short json.RawMessage  // a Cloudflare token's rights for the tokens it makes
	var signIn *preparedSignIn // a GitHub or GitLab sign-in that takes the place of the token
	kubeAt := ""               // a Kubernetes service account's NAMESPACE/NAME
	if f, err := a.load(); err == nil && f.Get(name) != nil && f.Get(name).SignIn != "" && p.has("no-short-lived") {
		return fmt.Errorf("%s's value only opens a sign-in to %s, so it can't go back to being a token. To have one again: ocluso add %s", name, signInLabel[f.Get(name).SignIn], name)
	}
	if p.has("short-lived") || p.has("like") {
		if !p.has("short-lived") {
			return usagef("--like goes with --short-lived")
		}
		f, err := a.load()
		if err != nil {
			return err
		}
		vaultAt := ""
		if t := f.Get(name); t != nil && shortKind(f, t) == "vault" && !p.has("like") {
			if vaultAt, err = a.prepareVault(t, p.str("api-url")); err != nil {
				return err
			}
			p.set["api-url"], p.vals["api-url"] = true, []string{vaultAt} // pinned: the token goes there only
		}
		if t := f.Get(name); t != nil && shortKind(f, t) == "kube" {
			if kubeAt, err = a.prepareKube(t); err != nil {
				return err
			}
		}
		if t := f.Get(name); t != nil && shortKind(f, t) == "jfrog" && !p.has("like") {
			at, err := a.prepareJFrog(t, p.str("api-url"))
			if err != nil {
				return err
			}
			p.set["api-url"], p.vals["api-url"] = true, []string{at}
		}
		if k := signInKind(f, f.Get(name)); k != "" {
			if p.has("like") {
				return usagef("--like is for Cloudflare tokens that make tokens for the hour")
			}
			if signIn, err = a.prepareSignIn(f, f.Get(name), k); err != nil {
				return err
			}
		} else if short, err = a.prepareShort(name, p.str("like")); err != nil {
			return err
		}
	}
	remote, remoteSet := "", p.has("remote") || p.has("no-remote") // what it gets in SSH sessions (remote.go)
	if remoteSet {
		f, err := a.load()
		if err != nil {
			return err
		}
		t := f.Get(name)
		if t == nil {
			return noToken(f, name)
		}
		if remote, err = a.remoteMark(f, t, p); err != nil {
			return err
		}
	}
	var moved *movedKey
	if p.has("from") {
		if moved, err = a.prepareFrom(p, name); err != nil {
			return err
		}
	}
	var out *store.Token
	apply := func(f *store.File) error {
		t := f.Get(name)
		if t == nil {
			return noToken(f, name)
		}
		if t.AWSProfile != "" && (p.has("env") || p.has("command-env") || p.has("provider")) {
			return fmt.Errorf("%s stands for an AWS profile, so its variables and provider are fixed", name)
		}
		if err := a.applyMeta(t, p); err != nil {
			return err
		}
		if err := a.applyScope(t, p); err != nil {
			return err
		}
		if remoteSet {
			t.Remote = remote
		}
		if o := shortPartner(f, t); o != nil && (p.has("short-lived") || p.has("no-short-lived")) {
			o.ShortLived = t.ShortLived // one key
		}
		if kubeAt != "" && t.Kube != nil {
			t.Kube.SA = kubeAt
		}
		if signIn != nil {
			t.SignIn, t.ExpiresAt = signIn.kind, nil // the old token's end date is not the sign-in's
			if u := signIn.state.RefreshUntil.UTC(); !u.IsZero() {
				t.ExpiresAt = &u
			}
		}
		if short != nil {
			t.ShortPolicies, t.MakesKeys = short, true
		} else if p.has("no-short-lived") {
			t.ShortPolicies = nil
		}
		if p.has("clear-check") {
			t.Check = nil
			if t.Provider == "custom" {
				t.Provider = ""
			}
		}
		if err := f.Conflict(t); err != nil {
			return err
		}
		if err := checkShort(f, t); err != nil {
			return err
		}
		if err := checkStandIn(f, t); err != nil {
			return err
		}
		if moved != nil {
			if err := moved.apply(f, t, a.Now().UTC()); err != nil {
				return err
			}
		}
		out = t
		return nil
	}
	if touch { // a declined prompt must leave everything as it was
		f, err := a.load()
		if err == nil {
			err = apply(f)
		}
		if err == nil {
			err = a.editTouch(p, name)
		}
		if err != nil {
			return err
		}
	}
	undoSignIn := func() {}
	if signIn != nil {
		if undoSignIn, err = a.storeSignIn(signIn); err != nil {
			return err
		}
	}
	err = a.update(func(f *store.File) error {
		if err := apply(f); err != nil {
			return err
		}
		a.syncShims(f)
		return nil
	})
	if err != nil {
		undoSignIn()
		return err
	}
	if signIn != nil {
		a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{name}, Command: cmdline(), Result: "signed in to " + signInLabel[signIn.kind] + " as " + signIn.state.Who})
		where := signInLabel[signIn.kind] + " until you delete it there"
		if t := mustGet(a, name); t != nil && t.Login == loginGH {
			where = "GitHub until you take back GitHub CLI's access at " + signIn.state.Web + "/settings/applications"
		}
		a.printf("Signed in to %s as %s. %s's old value is gone from ocluso, but it still works at %s.\n", signInLabel[signIn.kind], signIn.state.Who, name, where)
	}
	if len(p.set) == 0 {
		a.printf("Nothing to change: say what, for example --for npm. All options: ocluso help edit\n")
		return nil
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{out.Name}, Command: cmdline()})
	if remoteSet {
		a.printf("%s\n", remoteSaid(out))
	}
	if lowered != "" {
		a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{out.Name}, Command: cmdline(), Result: "level " + from + " -> " + lowered})
	}
	if f, err := a.load(); err == nil && levelAsks(f, out) && (p.has("no-touch-id") || p.has("no-stand-in") || p.has("no-short-lived")) {
		level, by := keyLevel(f, out)
		why := "you chose it: to stop asking, ocluso edit " + out.Name + " --level standard"
		if by == "floor" {
			why = "every key is at least that: ocluso level"
		}
		defer a.printf("%s stays at %s (%s), so ocluso asks for Touch ID before it hands it out.\n", out.Name, store.LevelTitle(level), why)
	}
	if p.has("no-touch-id") {
		if err := setKeyEvery(out.Name, ""); err != nil {
			return err
		}
	} else if p.has("every") {
		if err := a.keyEvery(out.Name, p.str("every")); err != nil {
			return err
		}
	}
	if moved != nil {
		return a.finishFrom(p, out, moved)
	}
	if !touch {
		a.printf("Updated %s.\n", out.Name)
	}
	if p.has("short-lived") {
		if err := a.guardParent(out.Name, p); err != nil {
			return err
		}
	}
	if p.has("only") || p.has("everywhere") || p.has("elsewhere") {
		a.printf("  where: %s\n", firstNonEmpty(scopeText(out), "every folder"))
	}
	if p.has("for") {
		a.hintSiblings(out)
	}
	if why := pushScopes(checkedScopes(out)); p.has("read-only") && why != "" {
		a.printf("  GitHub said at its last check that %s. ocluso takes your word for it and won't offer to protect it.\n", why)
	}
	return nil
}

func (a *App) cmdRotate(in []string) error {
	if err := a.loosen("rotating a token"); err != nil {
		return err
	}
	p, err := parse(in, append([]spec{{"expires", "", kString}, {"auto", "", kBool}, {"no-send", "", kBool}, {"yes", "y", kBool}, {"force", "f", kBool}}, valueSpecs...), false)
	if err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return usagef("usage: ocluso rotate NAME [--from-env[=VAR] | --stdin] [--expires DATE] [--check]")
	}
	name := p.pos[0]
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(name)
	if t == nil {
		return noToken(f, name)
	}
	if t.AWSProfile != "" {
		return fmt.Errorf("%s has no stored value to rotate; sign in again with: ocluso login %s", name, name)
	}
	if t.SignIn != "" {
		return fmt.Errorf("%s is a sign-in to %s, and the keys commands get from it change by themselves. To sign in again: ocluso edit %s --short-lived", name, signInLabel[t.SignIn], name)
	}
	if t.From != "" {
		return a.rotateFrom(t, p)
	}
	if t.Kube.Whole() {
		return fmt.Errorf("%s is a whole Kubernetes login, not one key. Put the new one in kubeconfig the way you got the first (for example with your cluster's own tool), then run: ocluso kube move", name)
	}
	if t.KeyFile != nil {
		return fmt.Errorf("%s is a key file. Get a new one, then: ocluso keep FILE --replace %s", name, name)
	}
	if p.has("auto") {
		return a.rotateAuto(f, t, p)
	}
	if err := a.lockGone(t); err != nil {
		return err
	}
	if a.stdinTTY() && !p.has("stdin") && !p.has("from-env") {
		a.impactBrief(f, t)
	}
	if isTouch(t) {
		a.printf("Touch ID or your password first, then the new key.\n")
		if err := a.prepareTouch(name); err != nil { // before there is a value to lose
			return err
		}
	}
	value, err := a.readValue(p, name, t.Env)
	if err != nil {
		return err
	}
	if err := validateValue(value); err != nil {
		return err
	}
	if !p.has("force") {
		if err := a.refuseRetired(value); err != nil {
			return err
		}
	}
	var expires *time.Time
	if p.has("expires") {
		if expires, err = parseExpiry(p.str("expires"), a.Now()); err != nil {
			return usagef("%v", err)
		}
	}
	// With --check, test the new value first: a rejected one must not replace
	// a working one. Store it anyway if the check can't run (offline), isn't
	// conclusive (HTTP 403), or needs a companion token that may have to be
	// rotated too (an AWS key pair).
	var checked *checks.Result
	old := ""
	if p.has("check") {
		kr, err := a.keyring()
		if err != nil {
			return err
		}
		old, _ = kr.Get(name)
		r := a.checkValue(f, kr, t, value, config.ShimDir())
		if r.Status == "invalid" && !r.Unsure && (t.Check == nil || len(t.Check.With) == 0) {
			return fmt.Errorf("the new value was rejected, so %s was not changed: %s. To store it anyway, rotate without the check", name, strings.TrimRight(r.Message, ": "))
		}
		checked = &r
	}
	now, err := a.rotateValue(name, value, expires, "cli")
	if err != nil {
		return err
	}
	a.printf("Rotated %s at %s.\n", name, now.Local().Format("2006-01-02 15:04"))
	a.noteUsedIn(f, name)
	// A value its provider rejects must not break what runs elsewhere as well.
	a.afterRotation(name, value, now, !p.has("no-send") && (checked == nil || checked.Status != "invalid"))
	if expires == nil && t.ExpirySource == "manual" && t.ExpiresAt != nil {
		a.printf("  expiry is still the date you set, %s; update it with: ocluso edit %s --expires DATE\n", fmtDate(t.ExpiresAt), name)
	}
	page := ""
	for _, x := range checks.All() {
		if x.Name == t.Provider && t.APIURL == "" && x.Page != "" {
			page = ": " + x.Page
		}
	}
	if checked == nil {
		a.printf("Verify it: ocluso check %s\n", name)
		a.printf("If the old one is still active, revoke it%s\n", page)
		return nil
	}
	a.printf("%s: %s\n", checked.Status, checked.Message)
	if old != "" {
		if kr, err := a.keyring(); err == nil {
			switch a.checkValue(f, kr, t, old, config.ShimDir()).Status {
			case "valid":
				a.printf("The OLD value still works. Revoke it%s\n", page)
			case "invalid":
				a.printf("The old value no longer works.\n")
			}
		}
	}
	return a.update(func(f *store.File) error {
		if t := f.Get(name); t != nil {
			a.recordCheck(t, *checked, a.Now().UTC())
		}
		return nil
	})
}

// checkRefused says why the company's rules don't let t be checked, or "".
// The provider itself may see its own key; a command or address of the user's
// choice may not see one that needs a stand-in.
func checkRefused(t *store.Token, value string) string {
	if err := policyBroken(); err != nil {
		return err.Error()
	}
	if !policyNeeds(t, value) {
		return ""
	}
	pol, _ := policy.Current()
	if t.Check != nil && (t.Check.Command != "" || t.Check.URL != "") || t.APIURL != "" {
		return "its own check needs the real key, which may only be used through a stand-in" + pol.Ask()
	}
	if p := standin.Find(t.Provider); p != nil && !pol.Allows(p.Address()) {
		return fmt.Sprintf("requests to %s are not allowed%s", p.Address(), pol.Ask())
	}
	return ""
}

// checkValue tests value as t's value, without storing anything. Pass the
// shim directory as skipPathDir if value is not the stored one.
func (a *App) checkValue(f *store.File, kr *keyring.Router, t *store.Token, value, skipPathDir string) checks.Result {
	if !a.checking { // runChecks set it already
		a.checking = true
		defer func() { a.checking = false }()
	}
	if why := checkRefused(t, value); why != "" {
		return checks.Result{Status: "skipped", Message: why}
	}
	later := "" // why another token the check needs can't be read right now
	lookup := func(n string) (string, *store.Token, error) {
		t := f.Get(n)
		if t == nil {
			t = f.ByEnv(n)
		}
		if t == nil {
			return "", nil, noToken(f, n)
		}
		if why := a.unchecked(t); why != "" {
			later = n + " is " + why
			return "", nil, errors.New(later)
		}
		v, err := kr.Fetch(t.Name)
		if err == nil && policyNeeds(t, v) {
			later = copyRefused(t, v).Error()
			return "", nil, errors.New(later)
		}
		if notNow(err) {
			later = t.Name + " " + kept(t, err)
		}
		return v, t, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	e := checks.Env{HTTP: a.HTTP, Now: a.Now, Lookup: lookup, SkipPathDir: skipPathDir, Background: kr.Background}
	if a.Agent {
		e.Agent = a.AgentName
	}
	r := checks.Run(ctx, t, value, e)
	if later != "" && r.Status == "error" {
		return checks.Result{Status: "skipped", Message: later}
	}
	return r
}

// recordCheck saves a check result in t's metadata and the audit log.
func (a *App) recordCheck(t *store.Token, r checks.Result, now time.Time) {
	if r.Status == "skipped" {
		return
	}
	worked := t.LastCheck.Worked()
	t.LastCheck = &store.CheckResult{At: now, Status: r.Status, Message: r.Message, Identity: r.Identity, Scopes: r.Scopes, NoExpiry: r.NoExpiry, Accepted: worked && r.Status != "valid", Stopped: worked && r.Dead()}
	if r.Status == "valid" { // switched on again, at AWS
		t.CancelledAt = nil
	}
	if r.ExpiresAt != nil && t.ExpirySource != "manual" {
		src := "provider"
		if t.Provider == "jwt" {
			src = "jwt"
		}
		t.ExpiresAt, t.ExpirySource = r.ExpiresAt, src
	} else if r.NoExpiry && t.ExpirySource == "provider" {
		t.ExpiresAt, t.ExpirySource = nil, ""
	}
	a.audit(audit.Entry{Event: "check", Via: "check", Tokens: []string{t.Name}, Result: r.Status + ": " + r.Message})
}

func (a *App) cmdRemove(in []string) (err error) {
	if err := a.loosen("deleting a token"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"yes", "y", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return usagef("usage: ocluso rm NAME [--yes]")
	}
	defer func() {
		if err == nil {
			if f, e := a.load(); e == nil && f.Get(p.pos[0]) == nil {
				_ = setKeyEvery(p.pos[0], "")
			}
		}
	}()
	name := p.pos[0]
	f, err := a.load()
	if err != nil {
		return err
	}
	if f.Get(name) == nil {
		return noToken(f, name)
	}
	if err := removeKube(f.Get(name)); err != nil {
		return err
	}
	if err := removeLogin(f.Get(name)); err != nil {
		return err
	}
	if p := linkedTo(name); p != "" {
		return fmt.Errorf("%s needs %s, and this is the only copy. Paste the key back into the file first (ocluso copy %s), or give it up with: ocluso untrust %s", printable(tilde(p)), name, name, typedPath(p))
	}
	if in := a.usedIn(f, name); in != "" {
		a.printf("%s is used in %s.\n", name, in)
	}
	if in := copiesOf(f.Get(name)); in != "" {
		a.printf("Copies of %s stay in %s. Delete them there, or cancel the key at its provider.\n", name, in)
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("refusing to delete without --yes when not interactive")
		}
		q := fmt.Sprintf("Delete %s from %s? This cannot be undone.", name, keptIn(f.Get(name)))
		if t := f.Get(name); t.From != "" {
			q = fmt.Sprintf("Remove %s from ocluso? The value stays in %s.", name, storeLabel(t.Store))
		} else if t.KeyFile != nil {
			q = fmt.Sprintf("Delete %s? ocluso may have the only copy of this key. To keep the file: ocluso keep --back %s.", name, name)
		} else if t.KeptIn != "" {
			q = fmt.Sprintf("Delete %s from %s? The spare copy in 1Password stays.", name, keptIn(f.Get(name)))
		}
		if !a.confirm(q) {
			return errors.New("aborted")
		}
	}
	// A key moved to a broker that is no longer on this Mac: there is no value
	// left to delete, only its line here.
	gone := f.Get(name).Store == brokerStore && !a.brokerReport().Installed
	if f.Get(name).AWSProfile == "" && !gone {
		kr, err := a.keyring()
		if err != nil {
			return err
		}
		if t := f.Get(name); t.Incomplete() {
			kr.Assign(name, firstNonEmpty(t.RealStore(), kr.Legacy))
		}
		if err := kr.Delete(name); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return err
		}
		if x := f.Get(name); x != nil && x.From != "" { // a new value that rotate --auto could not send there
			if plain, err := kr.Backend(keyring.PlatformDefault()); err == nil {
				if err := plain.Delete(name); err != nil && !errors.Is(err, keyring.ErrNotFound) {
					return fmt.Errorf("a new value of %s that never reached %s is still on this computer: %w. Run this again", name, storeLabel(x.Store), err)
				}
			}
		}
		if isTouch(f.Get(name)) { // a copy that didn't ask, left by an interrupted --touch-id
			if plain, err := kr.Backend(keyring.PlatformDefault()); err == nil {
				if err := plain.Delete(name); err != nil && !errors.Is(err, keyring.ErrNotFound) {
					return fmt.Errorf("its Touch ID copy is gone, but one that doesn't ask is still in the keychain: %w. Run this again", err)
				}
			}
		}
	}
	if err := a.update(func(f *store.File) error { f.Remove(name); a.syncShims(f); return nil }); err != nil {
		return err
	}
	if k := f.Get(name).Kube; k != nil && k.Box != "" {
		os.Remove(boxPath(k.Box))
	}
	if f.Get(name).KeyFile != nil {
		os.Remove(boxPath(f.Get(name).KeyFile.Box))
		a.dropPub(f.Get(name))
		if old := f.Get(name).KeyFile.Old; old != "" {
			os.Remove(boxPath(old))
		}
	}
	a.audit(audit.Entry{Event: "remove", Via: "cli", Tokens: []string{name}})
	if t := f.Get(name); t.SignIn != "" {
		removeSignIn(name)
		web, _ := signInWeb(t.SignIn, t)
		end := web + "/settings/apps/authorizations"
		if t.SignIn == "gitlab" {
			end = web + "/-/user_settings/applications"
		}
		defer a.printf("The sign-in still works at %s until you take back the app's access: %s\n", signInLabel[t.SignIn], end)
	}
	if t := f.Get(name); t.From != "" {
		a.printf("Removed %s from ocluso. The value is still in %s.\n", name, storeLabel(t.Store))
		return nil
	}
	if t := f.Get(name); t.AWSProfile == "" && t.KeyFile == nil {
		a.printf("Deleted %s from %s.\n", name, keptIn(t))
		return nil
	}
	a.printf("Deleted %s.\n", name)
	return nil
}

// keptIn is where t's value is, for people: the store it names, else where
// keys go on this machine. "1Password", "macOS Keychain".
func keptIn(t *store.Token) string {
	return storeLabel(firstNonEmpty(t.RealStore(), keyring.PlatformDefault()))
}

// tokenView is the JSON shape of `list --json` (consumed by the GUI).
type tokenView struct {
	*store.Token
	StoreLabel string        `json:"store_label"`      // where the value lives, for people
	Writes     bool          `json:"writes,omitempty"` // kept in another secret manager that rotate can write to
	Health     health.Report `json:"health"`
	// Packs: the programs that get the key whose commands ocluso's rules sort
	// into read, write and admin. Anything else it gets is an "unknown" action.
	Packs []string `json:"packs"`
}

// keyPacks are the programs of t that a rules pack classifies.
func keyPacks(t *store.Token) []string {
	progs := append([]string{}, t.Commands...)
	if t.Login != "" {
		progs = append(progs, strings.SplitN(t.Login, ":", 2)[0])
	}
	if t.AWSProfile != "" {
		progs = append(progs, "aws")
	}
	if t.Kube != nil {
		progs = append(progs, "kubectl")
	}
	out := []string{}
	for _, p := range rules.Packs() {
		if contains(progs, p) {
			out = append(out, p)
		}
	}
	return out
}

func (a *App) views(f *store.File) []tokenView {
	now := a.Now()
	out := make([]tokenView, 0, len(f.Tokens))
	for _, t := range f.Tokens {
		c := *t
		c.Replaced, c.LastPrint, c.LoginUndo = nil, "", nil // only for ocluso itself, not for output
		t = &c
		src := sources.ByID(t.Store)
		out = append(out, tokenView{Token: t, StoreLabel: storeLabel(firstNonEmpty(t.Store, keyring.PlatformDefault())), Writes: t.From != "" && src != nil && src.Writes(),
			Health: health.Evaluate(t, now, f.EffectiveWarnDays(t)), Packs: keyPacks(t)})
	}
	return out
}

func (a *App) printTable(views []tokenView) {
	if len(views) == 0 {
		a.printf("No tokens yet. Add one: ocluso add GITHUB_TOKEN --for gh,tofu\n")
		return
	}
	now := a.Now()
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	var silent []string // nothing would ever warn about these
	fmt.Fprintln(tw, "NAME\tENV\tPROVIDER\tFOR\tEXPIRES\tROTATED\tCHECKED\tHEALTH")
	for _, v := range views {
		t := v.Token
		prov := firstNonEmpty(t.Provider, "-")
		if t.StandIn {
			prov += " (stand-in)"
		}
		forCmds := firstNonEmpty(strings.Join(t.Commands, ","), "-")
		if len(t.AgentsAllowed) > 0 {
			forCmds += " (" + t.AgentAccess() + ")"
		} else if t.AgentDenied {
			forCmds += " (no agents)"
		}
		exp := fmtDate(t.ExpiresAt)
		if t.ExpiresAt == nil && t.AWSProfile == "" {
			exp = "unknown"
			if t.LastCheck != nil && t.LastCheck.NoExpiry {
				exp = "never"
			}
		}
		if v.Health.ExpiresInDays != nil {
			exp += fmt.Sprintf(" (%dd)", *v.Health.ExpiresInDays)
		}
		rot := "-"
		if t.RotatedAt != nil {
			rot = ago(*t.RotatedAt, now)
		} else if t.AWSProfile == "" {
			rot = "never, added " + ago(t.CreatedAt, now)
		}
		if t.RotateEveryDays > 0 {
			rot += fmt.Sprintf(" /%dd", t.RotateEveryDays)
		} else if t.ExpiresAt == nil && t.AWSProfile == "" {
			silent = append(silent, t.Name)
		}
		checked := "never"
		if t.LastCheck != nil {
			checked = t.LastCheck.Status + " " + ago(t.LastCheck.At, now)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.Name, strings.ReplaceAll(t.EnvSummary(), ", ", ","), prov, forCmds, exp, rot, checked, healthLabel(v.Health))
	}
	tw.Flush()
	for _, v := range views {
		if v.Health.Level != health.OK {
			for _, r := range v.Health.Reasons {
				a.printf("  %s: %s\n", v.Name, r)
			}
		}
	}
	if len(silent) > 0 {
		a.printf("\nNo expiry date or reminder: %s\n  Add one: ocluso edit NAME --rotate-every 90d\n", strings.Join(silent, ", "))
	}
}

func healthLabel(r health.Report) string {
	switch r.Level {
	case health.OK:
		if r.Status == "unchecked" {
			return "ok (unchecked)"
		}
		return "ok"
	case health.Warning:
		return "WARN " + r.Status
	case health.Critical:
		return "CRIT " + r.Status
	}
	return "UNKNOWN " + r.Status
}

func (a *App) cmdCheck(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}, {"quiet", "q", kBool}}, false)
	if err != nil {
		return err
	}
	worst, err := a.runChecks(p.pos, p.has("json"), p.has("quiet"))
	if err != nil {
		return err
	}
	if worst != health.OK {
		return exitError{int(worst), ""}
	}
	return nil
}

type checkOutput struct {
	Name   string        `json:"name"`
	Result checks.Result `json:"result"`
	Health health.Report `json:"health"`
	Dead   bool          `json:"dead,omitempty"` // a clear no, not just an "invalid" that may have other reasons
}

// runChecks tests tokens (all if names is empty), records the results and
// returns the worst health level.
func (a *App) runChecks(names []string, asJSON, quiet bool) (health.Level, error) {
	a.checking = true // before the reads start, which may run side by side
	defer func() { a.checking = false }()
	f, err := a.load()
	if err != nil {
		return health.Unknown, err
	}
	// Checking everything, or quietly, without a terminal is background work
	// (the app's timer, cron): nobody is there to approve a prompt.
	background := (len(names) == 0 || quiet) && !a.stdinTTY()
	all := len(names) == 0
	if len(names) == 0 {
		for _, t := range f.Tokens {
			names = append(names, t.Name)
		}
	}
	kr, err := a.keyring()
	if err != nil {
		return health.Unknown, err
	}
	if err := policyBroken(); err != nil {
		return health.Unknown, err
	}
	if background {
		defer a.background()()
	}
	results := make([]checkOutput, len(names))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, n := range names {
		t := f.Get(n)
		if t == nil {
			return health.Unknown, noToken(f, n)
		}
		wg.Add(1)
		go func(i int, t *store.Token) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var r checks.Result
			if why := a.unchecked(t); why != "" {
				r = checks.Result{Status: "skipped", Message: why}
			} else if t.KeyFile != nil {
				r = checks.Result{Status: "skipped", Message: "a key file; there is no check for it"}
			} else if t.AWSProfile != "" {
				r = a.checkAWSProfile(t)
			} else if v, err := "", error(nil); fresh(t) {
				if v, err = kr.Fetch(t.Name); err == nil && v != "" {
					r = checks.Result{Status: "valid", Message: "a new short-lived key was made"}
				} else if notNow(err) {
					r = checks.Result{Status: "skipped", Message: kept(t, err)}
				} else {
					r = checks.Result{Status: "error", Message: err.Error()}
				}
			} else if all && (isTouch(t) || levelAsks(f, t)) {
				r = checks.Result{Status: "skipped", Message: "asks for Touch ID; check it with: ocluso check " + t.Name}
			} else if v, err := kr.Fetch(t.Name); notNow(err) {
				r = checks.Result{Status: "skipped", Message: kept(t, err)}
			} else if err != nil && t.From != "" {
				r = checks.Result{Status: "error", Message: kept(t, err)}
			} else if err != nil {
				r = checks.Result{Status: "error", Message: "cannot read value: " + err.Error()}
			} else if t.SignIn != "" {
				r = a.checkSignIn(t, v)
			} else {
				r = a.checkValue(f, kr, t, v, "")
				if t.From != "" && r.Status == "skipped" {
					r.Message = "can be read from " + storeLabel(t.Store) + "; " + r.Message
				}
			}
			results[i] = checkOutput{Name: t.Name, Result: r, Dead: r.Dead()}
		}(i, t)
	}
	wg.Wait()
	now := a.Now().UTC()
	worst := health.OK
	err = a.update(func(f *store.File) error {
		for i := range results {
			t := f.Get(results[i].Name)
			if t == nil {
				continue
			}
			r := results[i].Result
			a.recordCheck(t, r, now)
			results[i].Health = health.Evaluate(t, a.Now(), f.EffectiveWarnDays(t))
			worst = health.Worst(worst, results[i].Health.Level)
		}
		return nil
	})
	if err != nil {
		return health.Unknown, err
	}
	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return worst, enc.Encode(map[string]any{"results": results, "worst": worst.String()})
	}
	for _, r := range results {
		if quiet && r.Health.Level == health.OK {
			continue
		}
		style := map[string]string{"valid": green, "invalid": red, "error": yellow}[r.Result.Status]
		line := fmt.Sprintf("%-24s %s %s", r.Name, a.paint(a.Stdout, style, pad(r.Result.Status, 8)), r.Result.Message)
		if r.Result.Identity != "" && !strings.Contains(r.Result.Message, r.Result.Identity) {
			line += " [" + r.Result.Identity + "]"
		}
		a.printf("%s\n", line)
		for _, reason := range r.Health.Reasons {
			if r.Health.Level != health.OK && !strings.HasSuffix(reason, ": "+r.Result.Message) { // just said
				a.printf("%-24s   ↳ %s\n", "", reason)
			}
		}
	}
	if !quiet {
		a.printf("overall: %s\n", worst)
	}
	return worst, nil
}

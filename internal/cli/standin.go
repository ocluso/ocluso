package cli

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/ocluso/ocluso/internal/redact"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/standin"
	"github.com/ocluso/ocluso/internal/store"
)

// Stand-ins: the program gets a key that only works through ocluso, and only
// while it runs. See package standin.

// standInEnv names the tokens an outer ocluso gave as a stand-in, so that a
// shim further down doesn't hand out the real key by accident.
const standInEnv = "OCLUSO_STAND_IN"

// wantsStandIn reports whether commands may only get a stand-in for t.
func wantsStandIn(t *store.Token) bool {
	return t.StandIn || policyNeeds(t, "") || contains(strings.Split(os.Getenv(standInEnv), ","), t.Name)
}

// standInProblem says why t can't be used through a stand-in, or "".
func standInProblem(t *store.Token) string {
	switch {
	case t.AWSProfile != "":
		return t.Name + " is an AWS profile, and a stand-in only works for " + strings.Join(standin.Names(), ", ") + " keys"
	case standin.Find(t.Provider) == nil:
		return fmt.Sprintf("a stand-in only works for %s keys, because their own libraries can be pointed at ocluso. %s has provider %s (change it with: ocluso edit %s --provider NAME)",
			strings.Join(standin.Names(), ", "), t.Name, firstNonEmpty(t.Provider, "none"), t.Name)
	case t.BaseURL != "" && t.Provider != "openai" && t.Provider != "anthropic":
		return t.Name + " has a --base-url, which only works for provider openai (also for gateways that speak its language) or anthropic"
	case t.APIURL != "":
		return fmt.Sprintf("%s has its own API address (%s), and a stand-in only goes to the provider itself", t.Name, t.APIURL)
	}
	return ""
}

// checkStandIn refuses a stand-in setting that could not work.
func checkStandIn(f *store.File, t *store.Token) error {
	if !t.StandIn {
		return nil
	}
	if why := standInProblem(t); why != "" {
		return errors.New(why)
	}
	for _, l := range f.Settings.MCP {
		if contains(placeholders(l), t.Name) {
			return fmt.Errorf("an MCP server uses %s, and those need the real key. Give the server its own key first", t.Name)
		}
	}
	return nil
}

// useStandIns replaces real keys in r by stand-ins and starts the listeners
// behind them. force picks tokens besides those that always want one. Call
// the returned function when the command has ended.
//
// On an error r is unchanged and still holds real keys: don't start anything
// with it.
//
// outgoing says what to do with keys in requests: "off", "redact" (also for
// "") or "block".
func (a *App) useStandIns(f *store.File, r *resolved, argv []string, outgoing string, force func(name string) bool) (func(), error) {
	byProvider := map[string][]*store.Token{}
	wanted := map[string]bool{}
	values := map[string]string{}
	for _, s := range r.secrets {
		values[s.Name] = s.Value
	}
	for _, n := range r.names {
		t := f.Get(n)
		if t == nil {
			continue
		}
		byProvider[t.Provider] = append(byProvider[t.Provider], t)
		if wantsStandIn(t) || policyNeeds(t, values[n]) || force != nil && force(n) {
			if why := standInProblem(t); why != "" {
				return nil, errors.New(why)
			}
			wanted[t.Provider] = true
		}
	}
	if len(wanted) == 0 {
		return func() {}, nil
	}
	check, block, err := a.outgoingCheck(f, outgoing, r.secrets)
	if err != nil {
		return nil, err
	}
	getenv := func(k string) string {
		if v, ok := r.env[k]; ok {
			return strings.ReplaceAll(v, runner.Unset, "")
		}
		return os.Getenv(k)
	}
	outer := strings.Split(os.Getenv(runner.InjectedEnv), ",")
	var servers []*standin.Server
	stop := func() {
		for _, s := range servers {
			s.Close()
		}
		a.sumUp(servers, argv)
		servers = nil
	}
	swap := map[string]string{} // real key -> stand-in
	extra := map[string]string{}
	var names []string
	for _, pn := range keys(wanted) {
		p := standin.Find(pn)
		// One address for all of a provider's keys, so they must agree on it.
		first := byProvider[pn][0]
		for _, t := range byProvider[pn] {
			if t.BaseURL != first.BaseURL {
				stop()
				return nil, fmt.Errorf("%s and %s go to different addresses, so one command can't have both", first.Name, t.Name)
			}
		}
		o, err := upstream(p, first)
		if err != nil {
			stop()
			return nil, err
		}
		o.Check, o.Block = check, block
		saved := p.Address()
		if o.Base != nil {
			saved = o.Base
		}
		// Another address was chosen: a gateway, Azure, a proxy. The key may not
		// even be meant for the provider. Our own, from an outer run, is fine.
		for _, v := range append([]string{p.BaseVar}, p.Older...) {
			now := getenv(v)
			if now != "" && strings.TrimRight(now, "/") != saved.String() && !contains(outer, v) {
				stop()
				return nil, fmt.Errorf("$%s is set to %s, but %s is only sent to %s. If that is your company's gateway: ocluso edit %s --base-url %s. Otherwise unset it", v, printable(now), first.Name, saved, first.Name, "ADDRESS")
			}
			if getenv(v) != "" {
				extra[v] = "" // filled in below
			}
		}
		// All of a provider's keys, as they share the one address.
		var ks []standin.Key
		for _, t := range byProvider[pn] {
			if why := standInProblem(t); why != "" {
				stop()
				return nil, errors.New(why)
			}
			ks = append(ks, standin.Key{Name: t.Name, Value: values[t.Name]})
			names = append(names, t.Name)
		}
		s, err := standin.Start(p, ks, o)
		if err != nil {
			stop()
			return nil, fmt.Errorf("no stand-in for %s: %w", ks[0].Name, err)
		}
		servers = append(servers, s)
		extra[p.BaseVar] = s.BaseURL()
		for _, v := range p.Older {
			if _, set := extra[v]; set {
				extra[v] = s.BaseURL()
			}
		}
		for _, k := range ks {
			swap[k.Value] = s.For(k.Value)
		}
	}
	for _, arg := range argv {
		for v := range swap {
			if strings.Contains(arg, v) {
				stop()
				return nil, errors.New("the command itself contains the real key. Take it out; the program finds a stand-in in its usual variable")
			}
		}
	}
	reals := make([]string, 0, len(swap))
	for v := range swap {
		reals = append(reals, v)
	}
	sort.Slice(reals, func(i, j int) bool { return len(reals[i]) > len(reals[j]) }) // one may start with another
	replace := func(v string) string {
		for _, real := range reals {
			v = strings.ReplaceAll(v, real, swap[real])
		}
		return v
	}
	for k, v := range r.env {
		r.env[k] = replace(v)
	}
	// This shell may hold the key too, perhaps under another name.
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if _, set := r.env[k]; !set && replace(v) != v {
			r.env[k] = replace(v)
		}
	}
	for k, v := range standin.ProxyVars(getenv) {
		r.env[k] = v
	}
	for k, v := range extra {
		r.env[k] = v
	}
	for _, n := range strings.Split(os.Getenv(standInEnv), ",") {
		if n != "" && !contains(names, n) {
			names = append(names, n)
		}
	}
	r.env[standInEnv] = strings.Join(names, ",")
	for _, n := range r.names {
		if st := swap[values[n]]; st != "" {
			r.secrets = append(r.secrets, redact.Secret{Name: n, Value: st})
		}
	}
	r.standIn = true
	return stop, nil
}

// dropStandIns takes the keys that may only be used through a stand-in out of
// r, for when that did not work and the command runs anyway.
func dropStandIns(f *store.File, r *resolved) {
	var names []string
	var secrets []redact.Secret
	gone := map[string]bool{}
	for _, n := range r.names {
		if t := f.Get(n); t == nil || !wantsStandIn(t) {
			names = append(names, n)
		} else {
			gone[n] = true
		}
	}
	for _, s := range r.secrets {
		if !gone[s.Name] {
			secrets = append(secrets, s)
			continue
		}
		for k, v := range r.env {
			if v != runner.Unset && strings.Contains(v, s.Value) {
				delete(r.env, k)
			}
		}
	}
	r.names, r.secrets = names, secrets
}

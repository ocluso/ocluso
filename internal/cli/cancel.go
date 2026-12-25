package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/checks"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/store"
)

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

// cancelWait is how long a provider gets until a cancelled key really stops
// working. GitHub only says that it will see to it.
var cancelWait = []time.Duration{0, 2 * time.Second, 4 * time.Second, 6 * time.Second, 8 * time.Second}

// cancelKeys is `ocluso hacked --cancel`: every key whose provider lets it
// cancel itself, all at once. A stolen key is used within a minute or so, and
// ten browser tabs take longer than that.
func (a *App) cancelKeys(f *store.File, items []hackedItem, since time.Time, p *args) error {
	if err := policyBroken(); err != nil {
		return err
	}
	for _, n := range p.pos {
		if f.Get(n) == nil {
			return noToken(f, n)
		}
	}
	var todo, locked, hand, replaced []hackedItem
	for _, it := range items {
		named := contains(p.pos, it.Name)
		switch {
		case len(p.pos) > 0 && !named, it.Off != nil && !named:
		case it.Done != nil && !named: // the new value came after the break-in
			replaced = append(replaced, it)
		case it.Cancel == "":
			hand = append(hand, it)
		case it.Locked && !named:
			locked = append(locked, it)
		default:
			todo = append(todo, it)
		}
	}
	out := a.Stdout
	if p.has("json") { // the app shows its own words
		a.Stdout = io.Discard
	}
	defer func() { a.Stdout = out }()
	if len(todo) > 0 {
		a.printf("These stop working at once, everywhere they are used:\n")
		for _, it := range todo {
			a.printf("  %-28s %s", it.Name, it.Cancel)
			if it.Added.After(since) { // is it the stolen one, or already its replacement?
				a.printf(". Added to ocluso %s", it.Added.Local().Format("2 Jan 15:04"))
			} else if it.Renewed != nil {
				a.printf(". Last replaced %s", it.Renewed.Local().Format("2 Jan 15:04"))
			}
			a.printf("\n")
		}
	}
	if len(replaced) > 0 {
		a.printf("Replaced since %s, so left alone. If the break-in was later, name them:\n", since.Local().Format("2 Jan 15:04"))
		for _, it := range replaced {
			a.printf("  %-28s %s\n", it.Name, it.Done.Local().Format("2 Jan 15:04"))
		}
	}
	if len(locked) > 0 {
		a.printf("Behind Touch ID, so left alone unless you name them (ocluso hacked --cancel NAME):\n")
		for _, it := range locked {
			a.printf("  %s\n", it.Name)
		}
	}
	if len(hand) > 0 {
		a.printf("Only you can cancel these:\n")
		for _, it := range hand {
			a.printf("  %-28s %s\n", it.Name, firstNonEmpty(it.Page, firstNonEmpty(printable(it.From), "at the service it is for")))
		}
	}
	if len(todo) == 0 && p.has("json") {
		return json.NewEncoder(out).Encode(map[string]any{"results": []string{}})
	}
	if len(todo) == 0 {
		a.printf("Nothing here that ocluso can cancel by itself.\n")
		return nil
	}
	if p.has("dry-run") {
		return nil
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("nothing was cancelled: look at it with --dry-run, then run it again with --yes")
		}
		if !a.confirm(fmt.Sprintf("Cancel %s now? Except for AWS, this can't be undone.", plural(len(todo), "key"))) {
			return errors.New("nothing was cancelled")
		}
	}
	// The list may be old by now: the app's page stays open, and a question waits.
	f, err := a.load()
	if err != nil {
		return err
	}
	stamps := map[string]string{}
	for _, it := range todo {
		stamps[it.Name] = it.Stamp
	}
	for _, s := range p.multi("stamp") {
		if n, v, ok := strings.Cut(s, "="); ok {
			stamps[n] = v
		}
	}
	a.kr = nil
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	results := make([]checks.Result, len(todo))
	same := make([]int, len(todo)) // an AWS key is two tokens, and is cancelled once
	var wg sync.WaitGroup
	for i, it := range todo {
		same[i] = i
		if o := awsOther(f, f.Get(it.Name)); o != nil {
			for j := range i {
				if todo[j].Name == o.Name {
					same[i] = j
				}
			}
		}
		if same[i] != i {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			pair := []*store.Token{f.Get(it.Name)}
			if o := awsOther(f, pair[0]); o != nil {
				pair = append(pair, o)
			}
			value := ""
			for k, t := range pair {
				if t == nil || stamps[t.Name] != "" && stampOf(t) != stamps[t.Name] {
					results[i] = checks.Result{Status: "changed", Message: "it was replaced while you were looking at the list, so it was left alone"}
					return
				}
				v, err := kr.Fetch(t.Name)
				if err != nil {
					results[i] = checks.Result{Status: "error", Message: "it could not be read: " + err.Error()}
					return
				}
				// Somebody may have put the new key there already.
				if (t.From != "" || t.Store == keyring.OnePasswordName) && t.LastPrint != "" && !f.Seen(t, v) {
					a.noteFetched(t.Name, v)
					results[i] = checks.Result{Status: "changed", Message: "there is a new key in " + storeLabel(t.Store) + " since ocluso last used it, so that was left alone. The old one is not here any more: make sure that it was cancelled"}
					return
				}
				if k == 0 {
					value = v
				}
			}
			results[i] = a.cancelKey(f, pair[0], value)
		}()
	}
	wg.Wait()
	for i, j := range same {
		results[i] = results[j]
	}
	now := a.Now().UTC()
	if err := a.update(func(f *store.File) error {
		for i, r := range results {
			if t := f.Get(todo[i].Name); t != nil && (r.Status == "cancelled" || r.Status == "invalid") {
				t.CancelledAt = &now
				t.LastCheck = &store.CheckResult{At: now, Status: "invalid", Message: r.Message, Accepted: true, Stopped: true}
			}
		}
		return nil
	}); err != nil {
		a.eprintf("ocluso: warning: the keys below were dealt with, but that could not be noted: %v\n", err)
	}
	left := 0
	for i, r := range results {
		it := todo[i]
		a.audit(audit.Entry{Event: "cancel", Via: "cli", Tokens: []string{it.Name}, Result: r.Status + ": " + r.Message})
		switch r.Status {
		case "cancelled":
			a.printf("%s %-28s %s\n", a.paint(a.Stdout, green, "cancelled "), it.Name, r.Message)
		case "invalid":
			a.printf("%s %-28s %s\n", a.paint(a.Stdout, green, "dead      "), it.Name, r.Message)
		default:
			left++
			label := "STILL LIVE"
			if r.Status == "unsure" || r.Status == "changed" {
				label = "NOT SURE  "
			}
			a.printf("%s %-28s %s\n", a.paint(a.Stdout, red, label), it.Name, r.Message)
			if it.Page != "" {
				a.printf("%-39s cancel it yourself: %s\n", "", it.Page)
			}
		}
	}
	if p.has("json") {
		type result struct {
			Name    string `json:"name"`
			Status  string `json:"status"` // cancelled | invalid | unsure | changed | refused | error
			Message string `json:"message"`
		}
		rs := make([]result, len(results))
		for i, r := range results {
			rs[i] = result{todo[i].Name, r.Status, r.Message}
		}
		return json.NewEncoder(out).Encode(map[string]any{"results": rs})
	}
	if n := left + len(hand) + len(locked); n > 0 {
		a.printf("\n%s still to cancel by hand. The list: ocluso hacked\n", plural(n, "key"))
	}
	if left > 0 {
		return exitError{exitErr, ""}
	}
	return nil
}

// cancelKey cancels one key. It only counts as cancelled if the provider
// accepted it before and rejects it afterwards: GitHub says yes to anything,
// and a key for a company's own server is "invalid" at gitlab.com.
func (a *App) cancelKey(f *store.File, t *store.Token, value string) checks.Result {
	ctx, stop := context.WithTimeout(context.Background(), 60*time.Second)
	defer stop()
	kr, err := a.keyring()
	if err != nil {
		return checks.Result{Status: "error", Message: err.Error()}
	}
	e := checks.Env{HTTP: a.HTTP, Now: a.Now, Lookup: func(n string) (string, *store.Token, error) {
		o := f.Get(n)
		if o == nil {
			o = f.ByEnv(n)
		}
		if o == nil {
			return "", nil, noToken(f, n)
		}
		v, err := kr.Fetch(o.Name)
		return v, o, err
	}}
	plain := *t
	if t.Provider != "aws" { // the user's own check could do anything; for AWS it names the other half
		plain.Check = nil
	} else if t.Check != nil {
		plain.Check = &store.CustomCheck{With: t.Check.With}
	}
	before := checks.Run(ctx, &plain, value, e)
	worked := t.LastCheck.Worked() || t.CancelledAt != nil
	unknown := checks.Result{Status: "unsure", Message: "its provider doesn't know it. It may be dead, of another kind, or for another server"}
	// Anything less than a clear no, such as a 403 from a proxy, must not keep a
	// live key from being cancelled.
	if before.Dead() && worked {
		return checks.Result{Status: "invalid", Message: "it worked before, and its provider rejects it now"}
	} else if before.Dead() {
		return unknown
	}
	r := checks.Cancel(ctx, t, value, e)
	if r.Status == "invalid" { // npm also answers 401 when it wants a one-time code
		switch now := checks.Run(ctx, &plain, value, e); {
		case now.Dead() && (worked || before.Status == "valid"):
			return r
		case now.Status == "valid":
			return checks.Result{Status: "refused", Message: "its provider refused to cancel it, and it still works. It may want a one-time code"}
		case before.Status != "valid" && !worked:
			return unknown
		default:
			return checks.Result{Status: "unsure", Message: "its provider refused to cancel it, and whether it still works could not be checked: " + now.Message}
		}
	}
	if r.Status != "cancelled" {
		return r
	}
	if before.Status != "valid" && before.Status != "invalid" {
		return checks.Result{Status: "unsure", Message: r.Message + ", but it could not be checked before: " + before.Message}
	}
	last := before
	for _, d := range cancelWait {
		time.Sleep(d)
		last = checks.Run(ctx, &plain, value, e)
		switch {
		case last.Dead():
			r.Message += ", and it no longer works"
			return r
		case last.Status != "valid" && last.Status != "invalid":
			return checks.Result{Status: "unsure", Message: r.Message + ", but that could not be checked: " + last.Message}
		}
	}
	if last.Status == "invalid" {
		return checks.Result{Status: "unsure", Message: r.Message + ", but that could not be checked: " + last.Message}
	}
	return checks.Result{Status: "error", Message: r.Message + ", but it still works. Check again in a minute: ocluso check " + t.Name}
}

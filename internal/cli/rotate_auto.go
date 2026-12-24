package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// rotatesItself says whether rotateAuto can have the provider replace a key,
// and what that needs. `ocluso providers` shows it; a test keeps the two equal.
func rotatesItself(provider string) (bool, string) {
	if provider == "gitlab" {
		return true, "access tokens (glpat-) only, while they still work; needs the api or self_rotate scope"
	}
	return false, ""
}

// rotateAuto has the provider replace the token itself. Only GitLab offers
// this with nothing but the token. GitLab revokes the old value at once, so
// everything that can fail is tried before the call, and the new value is
// stored before anything else afterwards.
func (a *App) rotateAuto(f *store.File, t *store.Token, p *args) error {
	var was string
	return a.rotateAutoWas(f, t, p, &was)
}

// rotateAutoWas is rotateAuto. Once GitLab has replaced the key, whatever
// happens to the new value here, *was is the value before, so that
// `ocluso replace` can ask GitLab whether it is really refused.
func (a *App) rotateAutoWas(f *store.File, t *store.Token, p *args, was *string) error {
	if t.Provider != "gitlab" {
		return fmt.Errorf("only GitLab tokens can rotate themselves; create a new %s token and run: ocluso rotate %s", t.Name, t.Name)
	}
	days := t.RotateEveryDays
	if days == 0 {
		days = 90
	}
	expires := a.Now().AddDate(0, 0, days)
	if p.has("expires") {
		d, err := parseExpiry(p.str("expires"), a.Now())
		if err != nil {
			return usagef("%v", err)
		}
		if d == nil {
			return usagef("a rotated GitLab token needs an expiry date")
		}
		expires = *d
	}
	day := expires.Format("2006-01-02")
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("nothing changed: re-run with --yes")
		}
		if !a.confirm(fmt.Sprintf("GitLab will replace %s now and revoke the old value everywhere it is used. New expiry: %s. Continue?", t.Name, day)) {
			return errors.New("aborted")
		}
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	read := kr.Get
	if isTouch(t) { // two prompts: one for the current value, one for the new value's lock
		read = kr.Fetch
	}
	old, err := read(t.Name)
	if err != nil {
		return err
	}
	if r := a.checkValue(f, kr, t, old, ""); r.Status != "valid" {
		return fmt.Errorf("GitLab does not accept the current value, so it can't replace itself: %s", r.Message)
	}
	// Prove that the store is writable first. With Touch ID this also has the user
	// open the new lock now: afterwards a "no" would lose the new value.
	if err := kr.Set(t.Name, old); err != nil {
		return fmt.Errorf("the store is not writable, so nothing was rotated: %w", err)
	}
	if err := a.update(func(*store.File) error { return nil }); err != nil {
		return fmt.Errorf("ocluso's settings are not writable, so nothing was rotated: %w", err)
	}
	// From here until the new value is stored, being interrupted would lose it.
	signal.Ignore(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Reset(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	base := strings.TrimRight(firstNonEmpty(t.APIURL, checks.DefaultAPI("gitlab")), "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v4/personal_access_tokens/self/rotate?"+url.Values{"expires_at": {day}}.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("PRIVATE-TOKEN", old)
	client := *a.HTTP
	client.Timeout = 0 // the context above applies
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("no answer from GitLab. Check the token: if it is no longer valid, GitLab did rotate it and you need to create a new one: ocluso check %s", t.Name)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		hint := ""
		if resp.StatusCode == 403 || resp.StatusCode == 401 {
			hint = "; the token needs the api or self_rotate scope"
		}
		return fmt.Errorf("GitLab refused to rotate %s (HTTP %d)%s", t.Name, resp.StatusCode, hint)
	}
	var out struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(raw, &out) != nil || validateValue(out.Token) != nil {
		return fmt.Errorf("GitLab rotated %s but sent no usable new value; create a new token and run: ocluso rotate %s", t.Name, t.Name)
	}
	retry := func(fn func() error) (err error) {
		for try := 1; try <= 5; try++ {
			if err = fn(); err == nil {
				return nil
			}
			time.Sleep(time.Duration(try) * 300 * time.Millisecond)
		}
		return err
	}
	*was = old
	if err := retry(func() error { return kr.Set(t.Name, out.Token) }); err != nil {
		return fmt.Errorf("GitLab rotated %s but the new value could not be stored (%v); create a new token and run: ocluso rotate %s", t.Name, err, t.Name)
	}
	now := a.Now().UTC()
	if err := retry(func() error { return a.recordRotation(t.Name, old, out.Token, nil, now, "auto") }); err != nil {
		return fmt.Errorf("GitLab rotated %s and the new value is stored, but its dates could not be saved: %w", t.Name, err)
	}
	a.updateSpare(t, out.Token)
	if t.ExpirySource == "manual" {
		d, _ := time.ParseInLocation("2006-01-02", day, time.Local)
		_ = a.update(func(f *store.File) error {
			if t := f.Get(t.Name); t != nil {
				t.ExpiresAt, t.ExpirySource = &d, "manual"
			}
			return nil
		})
	}
	a.printf("GitLab rotated %s at %s. The old value is revoked; update anything outside ocluso that used it.\n", t.Name, now.Local().Format("2006-01-02 15:04"))
	a.noteUsedIn(f, t.Name)
	a.afterRotation(t.Name, out.Token, now, !p.has("no-send"))
	_, err = a.runChecks([]string{t.Name}, false, true)
	return err
}

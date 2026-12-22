package keyring

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
)

// Some work happens without the user asking for it: a git hook, a health
// check. It may only touch stores that answer by themselves. 1Password asks
// for Touch ID, and any store added later counts as asking until it is listed
// here.

// Quiet reports whether the named store hands out values without asking.
func Quiet(store string) bool {
	if store == "macos-keychain" || store == "secret-service" {
		return true
	}
	extraMu.Lock()
	defer extraMu.Unlock()
	_, ok := extraBackends[store] // test builds only
	return ok
}

// GetWithin reads a value, but not for long. A locked keychain asks for a
// password; when the time is up, the question goes away with the program that
// asked. Use it only with Quiet stores.
func GetWithin(b Backend, name string, wait time.Duration) (string, error) {
	if err := ValidateName(name); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	var cmd *exec.Cmd
	switch k := b.(type) {
	case *Sealed:
		// The item, quickly, then the helper for what is left of the time. A
		// plain value is not sealed here: nobody waits on a background check.
		start := time.Now()
		v, err := GetWithin(k.Inner, name, wait)
		if err != nil || !IsSealed(v) {
			return v, err
		}
		left := wait - time.Since(start)
		if left <= 0 {
			return "", ErrSlow
		}
		return k.openWithin(name, v, left)
	case *macOS:
		cmd = exec.CommandContext(ctx, k.bin, "find-generic-password", "-s", k.service, "-a", name, "-w")
	case *secretService:
		bin, err := k.bin()
		if err != nil {
			return "", err
		}
		cmd = exec.CommandContext(ctx, bin, "lookup", "service", k.service, "account", name)
	default:
		type answer struct {
			v   string
			err error
		}
		c := make(chan answer, 1)
		go func() { v, err := b.Get(name); c <- answer{v, err} }()
		select {
		case r := <-c:
			return r.v, r.err
		case <-ctx.Done():
			return "", ErrSlow
		}
	}
	cmd.WaitDelay = 100 * time.Millisecond
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", ErrSlow
	}
	v := strings.TrimSuffix(string(out), "\n")
	if err != nil || v == "" {
		return "", errors.New("the keychain gave no value")
	}
	return v, nil
}

// ErrSlow means that a store did not answer in time.
var ErrSlow = errors.New("no answer from the keychain")

// Has reports whether b holds a value for name without reading it, where the
// store allows that, and without ever asking the user anything. Use it only
// with Quiet stores.
func Has(b Backend, name string, wait time.Duration) (bool, error) {
	if err := ValidateName(name); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	var out, errb bytes.Buffer
	switch k := b.(type) {
	case *Sealed:
		return Has(k.Inner, name, wait)
	case *macOS:
		// Without -w this prints the item's attributes only, which works even
		// while the keychain is locked.
		cmd := exec.CommandContext(ctx, k.bin, "find-generic-password", "-s", k.service, "-a", name)
		cmd.Stderr = &errb
		err := cmd.Run()
		var ee *exec.ExitError
		switch {
		case err == nil:
			return true, nil
		case ctx.Err() != nil:
			return false, ErrSlow
		case errors.As(err, &ee) && ee.ExitCode() == 44:
			return false, nil
		}
		return false, errors.New(firstLine(strings.TrimSpace(errb.String()), err))
	case *secretService:
		bin, err := k.bin()
		if err != nil {
			return false, err
		}
		// Unlike lookup, search never asks to unlock. Each item it finds starts
		// with a line like "[/org/freedesktop/secrets/collection/login/1]".
		cmd := exec.CommandContext(ctx, bin, "search", "service", k.service, "account", name)
		cmd.Stdout, cmd.Stderr = &out, &errb
		err = cmd.Run()
		switch {
		case strings.HasPrefix(out.String(), "[/") || strings.HasPrefix(errb.String(), "[/"):
			return true, nil
		case ctx.Err() != nil:
			return false, ErrSlow
		case err != nil && errb.Len() > 0:
			return false, errors.New("secret-tool could not reach the Secret Service")
		}
		return false, nil
	}
	_, err := b.Get(name)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

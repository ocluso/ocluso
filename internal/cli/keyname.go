package cli

import (
	"errors"
	"regexp"
	"strings"

	"github.com/ocluso/ocluso/internal/checks"
	"github.com/ocluso/ocluso/internal/keyring"
)

var alnumRun = regexp.MustCompile(`[A-Za-z0-9]{16,}`)

// looksLikeKey reports whether a name is really a pasted key. Names are written
// to settings, logs and file names, so a key must never become one. Real names
// are words joined by _ or -, so a long unbroken run gives a key away.
func looksLikeKey(name string) bool {
	known := checks.Detect(name) != ""
	for _, run := range alnumRun.FindAllString(name, -1) {
		digit := strings.ContainsAny(run, "0123456789")
		letter := strings.ContainsAny(strings.ToLower(run), "abcdefghijklmnopqrstuvwxyz")
		if known && (digit || len(run) >= 20) || len(run) >= 24 && digit && letter {
			return true
		}
	}
	return false
}

// refuseKeyName stops a key from being used as a name. It never repeats it.
// validName checks the name of a user's key. Ocluso keeps things of its own in
// the same keychain, under names that start with _ocluso.
func validName(name string) error {
	if strings.HasPrefix(strings.ToLower(name), "_ocluso") {
		return errors.New("names that start with _ocluso are ocluso's own")
	}
	return keyring.ValidateName(name)
}

func refuseKeyName(names ...string) error {
	for _, n := range names {
		if looksLikeKey(n) {
			return usagef("that looks like a key, not a name, so nothing was saved. Names are visible in settings and logs: choose one like GITHUB_TOKEN, and paste the key at the prompt. If you typed the key in a terminal, it is now in your shell history: replace it at its provider")
		}
	}
	return nil
}

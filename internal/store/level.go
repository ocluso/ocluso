package store

import (
	"fmt"
	"strings"
)

// Levels say how careful ocluso is with a key, from least to most. A key's
// Level and the Settings' Floor hold one of these names; "" is Standard. What
// each one means, and how it is kept, is decided where keys are handed out
// (package cli, levels.go): this file only names and orders them.
const (
	LevelStandard = "standard"         // shims hand it to the commands it is for
	LevelAsk      = "ask"              // Touch ID before use
	LevelNever    = "never-handed-out" // programs get a stand-in or a key that ends within the hour
	LevelSealed   = "sealed"           // the key holder in the signed app holds it, as you
	LevelVault    = "vault"            // the broker holds it, under its own macOS user
)

// Levels lists them from least to most careful.
var Levels = []string{LevelStandard, LevelAsk, LevelNever, LevelSealed, LevelVault}

// LevelRank orders level names: 0 for Standard and "". A name this version
// doesn't know ranks highest, so that a newer ocluso's level is never taken
// for a lower one.
func LevelRank(name string) int {
	if name == "" {
		return 0
	}
	for i, l := range Levels {
		if l == name {
			return i
		}
	}
	return len(Levels)
}

// ParseLevel reads a level as people type it: "Never handed out" and
// never-handed-out are the same, and so are 1 to 5.
func ParseLevel(s string) (string, error) {
	n := strings.ToLower(strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '_' || r == '-' }), "-"))
	for i, l := range Levels {
		if n == l || n == fmt.Sprint(i+1) {
			return l, nil
		}
	}
	if n == "never" {
		return LevelNever, nil
	}
	return "", fmt.Errorf("unknown level %q: choose %s", s, strings.Join(Levels, ", "))
}

// LevelTitle is a level's name for people.
func LevelTitle(name string) string {
	switch name {
	case "", LevelStandard:
		return "Standard"
	case LevelAsk:
		return "Ask"
	case LevelNever:
		return "Never handed out"
	case LevelSealed:
		return "Sealed"
	case LevelVault:
		return "Vault"
	}
	return name + " (from a newer ocluso)"
}

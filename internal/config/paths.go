// Package config resolves ocluso's on-disk locations.
//
// Nothing stored under these paths ever contains a token value: values live
// only in the OS keychain (see package keyring).
package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Home returns the user's home directory (honours $HOME so tests can sandbox).
func Home() string {
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

// Dir is ocluso's config directory: $OCLUSO_HOME, else
// $XDG_CONFIG_HOME/ocluso, else ~/.config/ocluso.
func Dir() string {
	return DirFor(func(k string) string {
		if k == "HOME" {
			return Home()
		}
		return os.Getenv(k)
	})
}

// DirFor is Dir for a given environment.
func DirFor(getenv func(string) string) string {
	if d := getenv("OCLUSO_HOME"); d != "" {
		return d
	}
	if x := getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "ocluso")
	}
	return filepath.Join(getenv("HOME"), ".config", "ocluso")
}

// LegacyDir is where the config lived before the rename to ocluso.
func LegacyDir() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "tokenward")
	}
	return filepath.Join(Home(), ".config", "tokenward")
}

// TokensFile holds token metadata (names, dates, policy). Never values.
func TokensFile() string { return filepath.Join(Dir(), "tokens.json") }

// ShimDir holds the generated command shims (tofu, gh, ...).
func ShimDir() string { return filepath.Join(Dir(), "shims") }

// ShellInit is the generated shell integration script sourced from rc files.
func ShellInit() string { return filepath.Join(Dir(), "shell", "init.sh") }

// SetupManifest records what `ocluso setup` changed so it can be undone.
func SetupManifest() string { return filepath.Join(Dir(), "setup-manifest.json") }

// BackupDir holds pre-change copies of files touched by setup.
func BackupDir() string { return filepath.Join(Dir(), "backups") }

// ChangesDir remembers what ocluso changed in files, with the keys blanked out.
func ChangesDir() string { return filepath.Join(Dir(), "changes") }

// TrustedProjects records which repositories' .ocluso.toml files the user
// has approved on this machine. Kept here, never in the repository.
func TrustedProjects() string { return filepath.Join(Dir(), "trusted-projects.json") }

// DeclinedProjects lists the folders the user didn't want to set up, one per line.
func DeclinedProjects() string { return filepath.Join(Dir(), "declined-projects") }

// ScrubFile lists variable NAMES removed from shell files by `ocluso
// cleanup` or named in `ocluso unset`, one per line. Open terminals unset them at their next prompt.
func ScrubFile() string { return filepath.Join(Dir(), "shell", "scrub") }

// ScrubHistory is the line in ScrubFile that tells open terminals to load their
// history again. It is no variable name, so hooks from before 0.15 skip it.
const ScrubHistory = "@history"

// ClipboardMarker records (without the value) until when a token is on the clipboard.
func ClipboardMarker() string { return filepath.Join(Dir(), "clipboard.json") }

// EnsureDir creates the config dir with private permissions.
func EnsureDir() error { return os.MkdirAll(Dir(), 0o700) }

// KeychainService is the keychain service name items are stored under.
func KeychainService() string {
	if s := os.Getenv("OCLUSO_SERVICE"); s != "" {
		return s
	}
	return "ocluso"
}

var zdotdirRe = regexp.MustCompile(`(?m)^\s*(?:export\s+)?ZDOTDIR=["']?([^"'\s;#]+)`)

// ZDotDir is where zsh looks for its startup files: $ZDOTDIR, which is often
// set in ~/.zshenv and so unknown to programs started from the Dock.
func ZDotDir(home string) string {
	z := os.Getenv("ZDOTDIR")
	if z == "" {
		if fi, err := os.Stat(filepath.Join(home, ".zshenv")); err == nil && fi.Mode().IsRegular() && fi.Size() < 1<<20 {
			b, _ := os.ReadFile(filepath.Join(home, ".zshenv"))
			if m := zdotdirRe.FindSubmatch(b); m != nil {
				z = strings.NewReplacer("${XDG_CONFIG_HOME:-$HOME/.config}", home+"/.config", "${HOME}", home, "$HOME", home,
					"${XDG_CONFIG_HOME}", home+"/.config", "$XDG_CONFIG_HOME", home+"/.config").Replace(string(m[1]))
				if strings.HasPrefix(z, "~/") {
					z = home + z[1:]
				}
			}
		}
	}
	if fi, err := os.Stat(z); !filepath.IsAbs(z) || err != nil || !fi.IsDir() {
		return home
	}
	return filepath.Clean(z)
}

package cli

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/shims"
)

// AI apps keep the `ocluso mcp` they started running, so after an upgrade an
// old one is still in use. The user is told once.

func versionFile() string { return filepath.Join(config.Dir(), "last-version") }

// series is 0.4 for v0.4.1: bug fixes are no reason to restart anything.
func series(v string) string {
	p := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
	if len(p) < 2 {
		return v
	}
	return p[0] + "." + p[1]
}

// noteVersion records the version a setup was made with, so that the first
// command after it doesn't speak of an update.
func noteVersion() {
	if _, err := os.Stat(versionFile()); os.IsNotExist(err) {
		_ = os.WriteFile(versionFile(), []byte(series(Version)+"\n"), 0o600)
	}
}

// healShims repairs shims that an ocluso from before an upgrade rewrote: it
// points them at its own file, which Homebrew keeps in a folder per version
// and deletes. A shim without its ocluso runs the bare command, past the keys
// and past `kube protect`.
func (a *App) healShims() {
	f, err := a.load()
	if err != nil {
		return
	}
	self, err := ownPath() // this runs unasked, so nothing from the environment counts
	if err != nil || !isProgram(self) {
		return
	}
	for _, c := range f.Commands() {
		bin := shims.Target(config.ShimDir(), c)
		if bin != "" && bin != self && (strings.Contains(bin, "/Cellar/ocluso/") || !isProgram(bin)) {
			_ = a.ownChange(f, func() error {
				_, _, err := shims.Sync(config.ShimDir(), self, f.Commands())
				return err
			})
			return
		}
	}
}

// noteUpgrade runs after a command a person typed.
func (a *App) noteUpgrade(cmd string) {
	if c := findCommand(cmd); cmd != "_home" && (c == nil || c.group == "" || c.nested || c.name == "mcp" || c.name == "completion") || !a.atTerminal() {
		return
	}
	if cmd == "uninstall" { // nothing may come back after it
		return
	}
	if cmd != "doctor" && cmd != "teardown" { // doctor changes nothing
		a.healShims()
		a.healSSH()
	}
	b, err := os.ReadFile(versionFile())
	if err == nil && strings.TrimSpace(string(b)) == series(Version) {
		return
	}
	_, serr := os.Stat(config.SetupManifest())
	if _, derr := os.Stat(config.Dir()); derr != nil || os.WriteFile(versionFile(), []byte(series(Version)+"\n"), 0o600) != nil {
		return
	}
	if installedBroker() != nil {
		a.eprintf("\nThe broker installed on this Mac still runs the ocluso it was installed with. To give it %s: %s\n", Version, vaultFix("update"))
	}
	// Nothing recorded: either the first use, or an upgrade from before 0.4.
	if serr == nil && cmd != "setup" && cmd != "start" && cmd != "teardown" {
		a.eprintf("\nocluso was updated to %s. Quit and reopen your AI apps, which still use the old one, and run once: ocluso setup\n", Version)
	}
}

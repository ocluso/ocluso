package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Setup's copies hold no key ocluso can recognise, cleanup clears the ones an
// older ocluso made, and teardown deletes them and says so.
func TestSetupBackupsHoldNoKeys(t *testing.T) {
	s := newSandbox(t)
	key, lone := randomToken("ghp_", 36), randomToken("gho_", 36)
	rc := s.write(".bashrc", "alias ll='ls -l'\nexport MY_TOKEN="+key+"\n")
	before := s.read(".bashrc")
	backups := filepath.Join(s.home, ".config", "ocluso", "backups")
	copies := func() []string { l, _ := filepath.Glob(filepath.Join(backups, "*", "*")); return l }

	out, errb, code := s.tw("", nil, "setup", "--yes", "--only", "shell")
	must(t, code == 0 && strings.Contains(out, "blanked out: "+backups), "setup: %s%s", out, errb)
	must(t, len(copies()) == 1, "copies: %v", copies())
	b, _ := os.ReadFile(copies()[0])
	must(t, !strings.Contains(string(b), key) && strings.Contains(string(b), "alias ll"), "the copy holds the key, or nothing")

	// As an older ocluso left it, with a key that was taken out of the file since.
	os.WriteFile(copies()[0], []byte(before+"export OLD_TOKEN="+lone+"\n"), 0o600)
	out, errb, code = s.tw("", nil, "cleanup", "--yes")
	b, _ = os.ReadFile(copies()[0])
	must(t, code == 0 && strings.Contains(out, "Backups from setup: blanked in 1 file") && strings.Contains(out, "ask     ~/.config/ocluso/backups/"), "cleanup: %s%s", out, errb)
	must(t, !strings.Contains(string(b), key) && strings.Contains(string(b), lone), "cleanup blanks what the file still has, and never the only copy unasked")
	must(t, strings.Contains(s.read(".bashrc"), key), "the file itself was changed")

	out, errb, code = s.tw("", nil, "teardown", "--yes")
	must(t, code == 0 && strings.Contains(out, "and then the copies it kept of these files") && strings.Contains(out, "Deleted 1 copy setup had kept") && !strings.Contains(out, "Still in"), "teardown: %s%s", out, errb)
	_, err := os.Stat(backups)
	must(t, s.read(".bashrc") == before && os.IsNotExist(err), "the file is not as it was, or copies are left: %v", copies())

	// The copy of a file that is gone may be all there is of it.
	s.tw("", nil, "setup", "--yes", "--only", "shell")
	os.Remove(rc)
	out, errb, code = s.tw("", nil, "teardown", "--yes")
	must(t, code == 0 && len(copies()) == 1 && strings.Contains(out, "Still in ~/.config/ocluso/backups: 1 copy"), "a file that is gone: %s%s", out, errb)
}

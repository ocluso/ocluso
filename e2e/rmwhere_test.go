package e2e

import (
	"path/filepath"
	"strings"
	"testing"
)

// The question before a key is deleted names where it is.
func TestRemoveSaysWhere(t *testing.T) {
	s := newSandbox(t)
	op := []string{"OCLUSO_OP=" + fakeOpBin, "FAKE_OP_DIR=" + filepath.Join(s.root, "op")}
	_, errb, code := s.tw(randomToken("", 40)+"a1", op, "add", "IN_OP", "--store", "1password")
	must(t, code == 0, "add: %s", errb)
	_, errb, code = s.tw(randomToken("", 40)+"a1", nil, "add", "HERE")
	must(t, code == 0, "add: %s", errb)
	out, code := s.ttyEnv(op, "y\n", "rm", "IN_OP")
	must(t, code == 0 && strings.Contains(out, "Delete IN_OP from 1Password?") && strings.Contains(out, "Deleted IN_OP from 1Password."), "1Password: %s", out)
	out, code = s.tty("y\n", "rm", "HERE")
	must(t, code == 0 && strings.Contains(out, "Delete HERE from ") && !strings.Contains(out, "1Password"), "the default: %s", out)
}

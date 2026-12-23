package cli

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fix_command and keep_out are copied into a terminal by the app: a file
// name with a space, ; or $(…) in it stays one word and runs nothing.
func TestFixCommandQuotesPaths(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"old secret", "a;touch pwned", "$(touch pwned)", "it's", "b`touch pwned`"} {
		p := filepath.Join(dir, name)
		for _, cmd := range []string{
			awsFixCommand(awsSpot{where: p}),
			"chmod 600 " + shellPath(p),
			printable("rm " + anywhere(p)),
		} {
			rest := strings.TrimPrefix(strings.TrimPrefix(cmd, "chmod 600 "), "rm ")
			c := exec.Command("/bin/sh", "-c", "set -- "+rest+"; printf '%s\\n' \"$#\" \"$1\"")
			c.Dir = dir
			out, err := c.Output()
			if err != nil || string(out) != "1\n"+p+"\n" {
				t.Errorf("%q: %q %v", cmd, out, err)
			}
		}
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "pwned")); len(m) > 0 {
		t.Error("a command in a file name ran")
	}
}

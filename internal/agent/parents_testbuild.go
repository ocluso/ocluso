//go:build testkeyring

package agent

import (
	"os"
	"strings"
)

// The end-to-end tests may themselves be started by an agent. Release builds
// have no such switch.
func ignoreParents() bool { return os.Getenv("OCLUSO_TEST_IGNORE_PARENTS") != "" }

// testWho is a made-up answer for Who: OCLUSO_TEST_WHO is "BY" or "BY:NAME",
// such as "mux:tmux" or "app:Terminal". Release builds have no such switch.
func testWho() (Behind, bool) {
	v := os.Getenv("OCLUSO_TEST_WHO")
	if v == "" {
		return Behind{}, false
	}
	by, name, _ := strings.Cut(v, ":")
	return Behind{By: by, Name: name}, true
}

package setup

import (
	"strings"
	"testing"
)

// The terminal hands the typed line to ocluso in the environment. Every user
// of the computer can read a program's arguments, and a typed line may hold a
// key (`API_KEY=… node server.js`).
func TestTypedLineIsNotAnArgument(t *testing.T) {
	init := shellInit("/x/shims")
	if !strings.Contains(init, `OCLUSO_START_LINE="$1" command ocluso _start-hint </dev/null`) {
		t.Fatal("the shell file must give the typed line in OCLUSO_START_LINE")
	}
	if strings.Contains(init, `_start-hint "$`) {
		t.Fatal("the shell file gives the typed line as an argument")
	}
}

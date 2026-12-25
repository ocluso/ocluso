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

// The script names its own text in its second line, which an open terminal
// reads at each prompt: another text, another name.
func TestScriptNamesItsText(t *testing.T) {
	a, b := shellInit("/x/shims"), shellInit("/y/shims")
	line := strings.SplitN(a, "\n", 3)[1]
	stamp := strings.TrimPrefix(line, "# script ")
	if len(stamp) != 12 || stamp == line || strings.Contains(a, "SCRIPTSTAMP") || strings.Contains(a, "INITFILE") {
		t.Fatalf("second line: %q", line)
	}
	if !strings.Contains(a, "_ocluso_stamp="+stamp+"\n") || !strings.Contains(a, "_ocluso_init=/x/shell/init.sh\n") {
		t.Fatal("the script does not say which it is, or where it is")
	}
	if strings.SplitN(b, "\n", 3)[1] == line {
		t.Fatal("another script has the same name")
	}
	if a != shellInit("/x/shims") {
		t.Fatal("the same script has two names")
	}
}

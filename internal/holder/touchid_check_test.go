//go:build darwin

package holder

import (
	"os/exec"
	"strings"
	"testing"
)

// The broker believes a person approved only when the program that says so
// is ocluso's Touch ID helper, signed by the team, with the hardened runtime.
func TestCheckTouchIDHelperRefusesOthers(t *testing.T) {
	cat := exec.Command("/bin/cat") // Apple's, signed: still not the helper
	in, _ := cat.StdinPipe()
	if err := cat.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { in.Close(); cat.Wait() }()
	if err := CheckTouchIDHelper(cat.Process.Pid, "ABCDE12345"); err == nil || !strings.Contains(err.Error(), "not ocluso's Touch ID helper") {
		t.Errorf("cat passed for the helper: %v", err)
	}
	if err := CheckTouchIDHelper(1, "ABCDE12345"); err == nil {
		t.Error("launchd passed for the helper")
	}
	if r := TouchIDHelperRequirement("ABCDE12345"); !strings.Contains(r, `identifier "dev.ocluso.touch-id"`) || !strings.Contains(r, `"ABCDE12345"`) {
		t.Errorf("requirement %s", r)
	}
	for text, runtime := range map[string]bool{
		"CodeDirectory v=20500 size=5330 flags=0x10000(runtime) hashes=156+7": true,
		"CodeDirectory v=20400 size=500 flags=0x2(adhoc) hashes=10+2":         false,
		"Identifier=x": false,
		"CodeDirectory v=20500 size=500 flags=0x10002(adhoc,runtime) hashes=1": true,
	} {
		if hardened(text) != runtime {
			t.Errorf("%q: runtime should be %v", text, runtime)
		}
	}
}

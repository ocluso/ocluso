package agent

import (
	"os"
	"testing"
)

// What the kernel says of real programs: this test, built by Go and signed ad
// hoc, is nobody's; launchd is part of macOS.
func TestSigner(t *testing.T) {
	if s := signer(os.Getpid()); s != "" {
		t.Errorf("an ad hoc program: %q", s)
	}
	if s := signer(1); s != "apple" {
		t.Errorf("launchd: %q", s)
	}
	if s := signer(1 << 30); s != "" {
		t.Errorf("a process that isn't there: %q", s)
	}
}

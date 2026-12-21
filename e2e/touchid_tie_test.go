package e2e

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A Touch ID key made by an older ocluso is tied to the signed helper when it is
// next used, without another prompt. Not while another copy of ocluso on this Mac
// couldn't open it.
func TestTouchIDTied(t *testing.T) {
	b := newTouchBox(t)
	v := randomToken("prod_", 36)
	sealed := func() string {
		p := filepath.Join(b.krDir, "ocluso-touch-id", hex.EncodeToString([]byte("PROD_KEY")))
		raw, _ := os.ReadFile(p)
		for i := range raw {
			raw[i] ^= 0x5a
		}
		return string(raw)
	}
	tie := func(name string) { os.WriteFile(filepath.Join(b.mac, "tie"), []byte(name), 0o600) }
	const tied = "ocluso-touch-id:1:b2NsdXNvLXRpZWQtMT" // base64 of "ocluso-tied-1"
	doctor := func() string { out, _ := b.do("", "doctor"); return out }

	b.do(v, "add", "PROD_KEY")
	out, code := b.do("", "edit", "PROD_KEY", "--touch-id")
	must(t, code == 0 && strings.HasPrefix(sealed(), "ocluso-touch-id:1:") && !strings.HasPrefix(sealed(), tied), "unsigned: %s", out)
	must(t, strings.Contains(doctor(), "isn't signed by its developer"), "doctor, unsigned: %s", doctor())
	before := sealed()

	// Another copy, whose helper has no secret: nothing changes, and doctor says which.
	old := filepath.Join(b.home, "old")
	os.MkdirAll(old, 0o755)
	os.WriteFile(filepath.Join(old, "ocluso"), []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(filepath.Join(old, "ocluso-touch-id"), []byte("#!/bin/sh\ncat >/dev/null\necho '{\"enclave\":true,\"person\":\"\"}'\n"), 0o755)
	b.env = append(b.env, "OCLUSO_TEST_COPIES="+filepath.Join(old, "ocluso"))
	tie("mac-1")
	must(t, b.gives("PROD_KEY", v) && sealed() == before, "tied although another copy couldn't open it")
	must(t, strings.Contains(doctor(), "old/ocluso, couldn't open"), "doctor, old copy: %s", doctor())

	// The other copy is gone. The next use ties the key, with the one prompt it asks for anyway.
	os.RemoveAll(old)
	must(t, strings.Contains(doctor(), "at the next use"), "doctor, not yet: %s", doctor())
	b.prompts()
	out, code = b.do("", "run", "-t", "PROD_KEY", "--", "true")
	must(t, code == 0 && len(b.prompts()) == 1 && strings.HasPrefix(sealed(), tied), "not tied: %s", out)
	now := sealed()
	must(t, b.gives("PROD_KEY", v) && sealed() == now, "the tied key gives another value, or was tied again")
	must(t, strings.Contains(doctor(), "only ocluso's own helper"), "doctor, tied: %s", doctor())

	// A new value, and a new key, are tied from the start.
	w := randomToken("prod_", 36)
	out, code = b.do(w, "rotate", "PROD_KEY")
	must(t, code == 0 && strings.HasPrefix(sealed(), tied) && sealed() != now && b.gives("PROD_KEY", w), "rotate: %s", out)

	// A copy that isn't signed says what is wrong, asks nothing and loses nothing.
	tie("")
	b.prompts()
	out, code = b.do("", "run", "-t", "PROD_KEY", "--", "echo", "RAN")
	must(t, code != 0 && strings.Contains(out, "still there") && !strings.Contains(out, "RAN") && len(b.prompts()) == 0, "unsigned copy: %s", out)
	tie("mac-1")
	must(t, b.gives("PROD_KEY", w), "the key was lost")
	b.assertNoLeak(v)
	b.assertNoLeak(w)
}

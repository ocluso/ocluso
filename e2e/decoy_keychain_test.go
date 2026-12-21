package e2e

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Decoys next to the keys in the keychain, with the real command and the test
// keychain: they are no keys of the user's, and come out again.
func TestDecoyInKeychain(t *testing.T) {
	s := newSandbox(t)
	stored := func() (names []string) {
		es, _ := os.ReadDir(filepath.Join(s.krDir, "ocluso"))
		for _, e := range es {
			n, _ := hex.DecodeString(e.Name())
			names = append(names, string(n))
		}
		return names
	}
	v := randomToken("prod_", 36)
	s.tw(v, nil, "add", "MY_KEY")
	out, errb, code := s.tw("", nil, "decoy", "plant", "keychain", "--yes")
	must(t, code == 0 && len(stored()) == 3, "plant: %s%s %v", out, errb, stored())
	out, _, _ = s.tw("", nil, "decoy", "list")
	must(t, strings.Count(out, "keychain item ") == 2 && strings.Contains(out, "STRIPE_LIVE_KEY_OLD") && strings.Contains(out, "none touched"), "list: %s", out)
	for _, cmd := range [][]string{{"list"}, {"doctor"}} {
		out, errb, _ = s.tw("", nil, cmd...)
		must(t, !strings.Contains(out+errb, "_OLD"), "%v names a decoy: %s%s", cmd, out, errb)
	}
	out, errb, code = s.tw("", nil, "decoy", "plant", "keychain", "--yes")
	must(t, code == 0 && strings.Contains(out, "has decoys already") && len(stored()) == 3, "again: %s%s", out, errb)

	// A key the user stores under a decoy's name is theirs and stays.
	w := randomToken("sk_live_", 40)
	out, errb, code = s.tw(w, nil, "add", "STRIPE_LIVE_KEY_OLD")
	must(t, code == 0, "add: %s%s", out, errb)
	out, errb, code = s.tw("", nil, "decoy", "remove", "--all")
	must(t, code != 0 && strings.Contains(out, "left alone") && len(stored()) == 2, "remove: %s%s %v", out, errb, stored())
	out, _, code = s.tw("", nil, "run", "-t", "STRIPE_LIVE_KEY_OLD", "--", "sh", "-c", `[ "$STRIPE_LIVE_KEY_OLD" = "`+w+`" ] && echo MATCH`)
	must(t, code == 0 && strings.Contains(out, "MATCH"), "the user's key: %s", out)
	s.assertNoLeak(v)
}

package e2e

import (
	"encoding/json"
	"testing"
)

// `add --force` over a key is a replacement, also when ocluso can't read the
// value it overwrites; writing the same value again is not.
func TestAddForceIsAReplacement(t *testing.T) {
	b := newTouchBox(t)
	b.person("yes")
	ver := func(name string) (id string, version int, replaced bool) {
		t.Helper()
		out, errb, code := b.tw("", b.env, "list", "--json")
		must(t, code == 0, "list: %s", errb)
		var l struct {
			Tokens []struct {
				Name      string  `json:"name"`
				ID        string  `json:"id"`
				Version   int     `json:"version"`
				RotatedAt *string `json:"rotated_at"`
			} `json:"tokens"`
		}
		must(t, json.Unmarshal([]byte(out), &l) == nil, "list: %s", out)
		for _, x := range l.Tokens {
			if x.Name == name {
				return x.ID, max(x.Version, 1), x.RotatedAt != nil
			}
		}
		t.Fatalf("%s not listed: %s", name, out)
		return
	}

	// An ordinary key: the old value is read, so a new one is a replacement
	// and the same one is not.
	v1, v2 := randomToken("ghp_", 36), randomToken("ghp_", 36)
	out, code := b.do(v1, "add", "PLAIN_KEY", "--stdin")
	must(t, code == 0, "add: %s", out)
	b.do(v1, "edit", "PLAIN_KEY", "--provider", "custom") // the first save that gives every key an id
	id, v, _ := ver("PLAIN_KEY")
	out, code = b.do(v1, "add", "PLAIN_KEY", "--stdin", "--force")
	must(t, code == 0, "same again: %s", out)
	if id2, v2n, done := ver("PLAIN_KEY"); id2 != id || v2n != v || done {
		t.Errorf("the same value again: %s v%d replaced %v, was %s v%d", id2, v2n, done, id, v)
	}
	out, code = b.do(v2, "add", "PLAIN_KEY", "--stdin", "--force")
	must(t, code == 0, "new value: %s", out)
	if id2, v2n, done := ver("PLAIN_KEY"); id2 != id || v2n != v+1 || !done {
		t.Errorf("a new value: %s v%d replaced %v, was %s v%d", id2, v2n, done, id, v)
	}

	// A Touch ID key: the fingerprint tells, without opening it.
	v3, v4 := randomToken("ghp_", 36), randomToken("ghp_", 36)
	out, code = b.do(v3, "add", "LOCKED_KEY", "--touch-id")
	must(t, code == 0, "add locked: %s", out)
	id, v, _ = ver("LOCKED_KEY")
	out, code = b.do(v3, "add", "LOCKED_KEY", "--stdin", "--force")
	must(t, code == 0, "locked, same again: %s", out)
	if id2, v2n, _ := ver("LOCKED_KEY"); id2 != id || v2n != v {
		t.Errorf("locked, the same value again: %s v%d, was %s v%d", id2, v2n, id, v)
	}
	out, code = b.do(v4, "add", "LOCKED_KEY", "--stdin", "--force")
	must(t, code == 0, "locked, new value: %s", out)
	if id2, v2n, done := ver("LOCKED_KEY"); id2 != id || v2n != v+1 || !done {
		t.Errorf("locked, a new value: %s v%d replaced %v, was %s v%d", id2, v2n, done, id, v)
	}
	for _, x := range []string{v1, v2, v3, v4} {
		b.assertNoLeak(x)
	}
}

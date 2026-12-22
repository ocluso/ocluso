package e2e

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Standard keys encrypted with the signed helper's secret: the item in the
// keychain (here the test keyring, standing in for it) holds bytes that open
// only through ocluso. The stand-in helper's secret is its "tie" file.

type encBox struct{ *touchBox }

func newEncBox(t *testing.T) encBox {
	b := encBox{newTouchBox(t)}
	b.env = append(b.env, "OCLUSO_TEST_SEAL=1")
	b.tie("mac-1")
	return b
}

func (b encBox) tie(name string) { os.WriteFile(filepath.Join(b.mac, "tie"), []byte(name), 0o600) }

// raw is the item as `security find-generic-password -w` would give it.
func (b encBox) raw(name string) string {
	p := filepath.Join(b.krDir, "ocluso", hex.EncodeToString([]byte(name)))
	raw, _ := os.ReadFile(p)
	for i := range raw {
		raw[i] ^= 0x5a
	}
	return string(raw)
}

func (b encBox) encrypted(name, value string) bool {
	r := b.raw(name)
	return strings.HasPrefix(r, "ocluso-enc-1:") && !strings.Contains(r, value)
}

func (b encBox) doctor() string { out, _ := b.do("", "doctor"); return out }

// otherCopy puts another ocluso on this Mac, whose helper answers status with
// reply, and returns where it is.
func (b encBox) otherCopy(reply string) string {
	old := filepath.Join(b.home, "old")
	os.MkdirAll(old, 0o755)
	os.WriteFile(filepath.Join(old, "ocluso"), []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(filepath.Join(old, "ocluso-touch-id"), []byte("#!/bin/sh\ncat >/dev/null\necho '"+reply+"'\n"), 0o755)
	b.env = append(b.env, "OCLUSO_TEST_COPIES="+filepath.Join(old, "ocluso"))
	return old
}

func TestEncryptedStandardKey(t *testing.T) {
	b := newEncBox(t)
	v := randomToken("ghp_", 36)
	out, code := b.do(v, "add", "GH_KEY")
	must(t, code == 0 && b.encrypted("GH_KEY", v), "add: %s, the keychain holds %q", out, b.raw("GH_KEY"))
	b.prompts()
	must(t, b.gives("GH_KEY", v), "run doesn't give the key")
	must(t, len(b.prompts()) == 0, "an encrypted key asked for Touch ID")
	must(t, strings.Contains(b.doctor(), "encrypted with ocluso's helper"), "doctor: %s", b.doctor())

	// Its encrypted copy, as `security` shows it, isn't taken for a key.
	out, code = b.do(b.raw("GH_KEY"), "add", "COPIED")
	must(t, code != 0 && strings.Contains(out, "encrypted copy"), "the encrypted copy stored as a key: %s", out)

	// A new value is encrypted too.
	w := randomToken("ghp_", 36)
	out, code = b.do(w, "rotate", "GH_KEY")
	must(t, code == 0 && b.encrypted("GH_KEY", w) && b.gives("GH_KEY", w), "rotate: %s", out)
	b.assertNoLeak(v)
	b.assertNoLeak(w)
}

// A key stored plain by an older ocluso is used as it is, and encrypted on
// that first use. Not while another copy of ocluso on this Mac couldn't open it.
func TestOlderPlainKeyEncryptedAtNextUse(t *testing.T) {
	b := newEncBox(t)
	v := randomToken("ghp_", 36)
	b.tie("") // stored by a copy that can't encrypt
	b.do(v, "add", "OLD_KEY")
	must(t, b.raw("OLD_KEY") == v, "stored as %q", b.raw("OLD_KEY"))
	must(t, strings.Contains(b.doctor(), "isn't signed by its developer, so it can't encrypt them"), "doctor, unsigned: %s", b.doctor())
	b.tie("mac-1")

	// Another copy, whose helper is from before encryption: nothing changes, and doctor says which.
	old := b.otherCopy(`{"enclave":true,"person":"","tie":"mac-1"}`)
	must(t, b.gives("OLD_KEY", v) && b.raw("OLD_KEY") == v, "encrypted although another copy couldn't open it")
	must(t, strings.Contains(b.doctor(), "old/ocluso, couldn't open them"), "doctor, old copy: %s", b.doctor())

	// It is gone: the next use encrypts the key, and asks nothing.
	os.RemoveAll(old)
	must(t, strings.Contains(b.doctor(), "will be encrypted at the next use"), "doctor, not yet: %s", b.doctor())
	b.prompts()
	must(t, b.gives("OLD_KEY", v) && b.encrypted("OLD_KEY", v), "not encrypted at its next use: %q", b.raw("OLD_KEY"))
	now := b.raw("OLD_KEY")
	must(t, b.gives("OLD_KEY", v) && b.raw("OLD_KEY") == now && len(b.prompts()) == 0, "encrypted again, or asked")
	b.assertNoLeak(v)
}

// A copy that can't open an encrypted key (unsigned, or from before) says so
// plainly, runs nothing and loses nothing. The encrypted bytes never pass for the key.
func TestUnsignedCopyMeetsEncryptedKey(t *testing.T) {
	b := newEncBox(t)
	v := randomToken("ghp_", 36)
	b.do(v, "add", "GH_KEY")
	must(t, b.encrypted("GH_KEY", v), "not encrypted")
	enc := b.raw("GH_KEY")
	for name, set := range map[string]func(){
		"unsigned":    func() { b.tie("") },
		"from before": func() { os.WriteFile(filepath.Join(b.mac, "noseal"), nil, 0o600) },
	} {
		set()
		out, code := b.do("", "run", "-t", "GH_KEY", "--", "sh", "-c", `echo "RAN $GH_KEY"`)
		must(t, code != 0 && strings.Contains(out, "encrypted by ocluso as its developer signed it") && strings.Contains(out, "still there"), "%s: %s", name, out)
		must(t, !strings.Contains(out, "RAN") && !strings.Contains(out, "ocluso-enc-"), "%s: ran, or showed the encrypted copy: %s", name, out)
		d := b.doctor()
		must(t, strings.Contains(d, "which this copy can't open") && strings.Contains(d, "migrate --to keychain --plain"), "%s, doctor: %s", name, d)
		must(t, b.raw("GH_KEY") == enc, "%s: the key changed", name)
		b.tie("mac-1")
		os.Remove(filepath.Join(b.mac, "noseal"))
	}
	must(t, b.gives("GH_KEY", v), "the key was lost")
	b.assertNoLeak(v)
}

// The way out, for an uninstall or a downgrade: every key plain again, and
// none encrypted from then on; then back.
func TestWayOutOfEncryption(t *testing.T) {
	b := newEncBox(t)
	v, w := randomToken("ghp_", 36), randomToken("sk_", 40)
	b.do(v, "add", "GH_KEY")
	b.do(w, "add", "AI_KEY")
	must(t, b.encrypted("GH_KEY", v) && b.encrypted("AI_KEY", w), "not encrypted")

	out, code := b.agent("migrate", "--to", "keychain", "--plain")
	must(t, code != 0 && b.encrypted("GH_KEY", v), "an agent turned it off: %s", out)
	out, code = b.agent("_value", "GH_KEY")
	must(t, code != 0 && !strings.Contains(out, v), "an agent read a value: %s", out)

	out, code = b.do("", "migrate", "--to", "keychain", "--plain")
	must(t, code == 0 && b.raw("GH_KEY") == v && b.raw("AI_KEY") == w, "--plain: %s", out)
	must(t, strings.Contains(out, "2 keys stored plain again"), "output: %s", out)

	// An older or unsigned ocluso reads them now; and nothing is encrypted again by itself.
	b.tie("")
	must(t, b.gives("GH_KEY", v), "a downgrade can't read the key")
	b.tie("mac-1")
	x := randomToken("ghp_", 36)
	b.do(x, "add", "NEW_KEY")
	must(t, b.gives("GH_KEY", v) && b.raw("GH_KEY") == v && b.raw("NEW_KEY") == x, "encrypted after --plain")
	must(t, strings.Contains(b.doctor(), "as you chose"), "doctor: %s", b.doctor())

	out, code = b.do("", "migrate", "--to", "keychain", "--encrypted")
	must(t, code == 0 && b.encrypted("GH_KEY", v) && b.encrypted("NEW_KEY", x), "--encrypted: %s", out)
	must(t, b.gives("NEW_KEY", x), "after --encrypted")
	b.assertNoLeak(v)
	b.assertNoLeak(w)
	b.assertNoLeak(x)
}

// commit-check reads every key in the background, with no helper call it
// can't afford: an encrypted key is still found in a staged file.
func TestCommitCheckFindsAnEncryptedKey(t *testing.T) {
	b := newEncBox(t)
	v := randomToken("ghp_", 36)
	b.do(v, "add", "GH_KEY")
	must(t, b.encrypted("GH_KEY", v), "not encrypted")
	r := b.newRepo("repo")
	r.env = append(r.env, b.env...)
	r.write("config.txt", "token = "+v+"\n")
	r.git("add", "config.txt")
	res := r.check()
	must(t, len(res.Hits) == 1 && res.Hits[0].Token == "GH_KEY", "commit-check missed the encrypted key: %+v", res)
	os.RemoveAll(r.dir) // the file the test wrote on purpose
	b.assertNoLeak(v)
}

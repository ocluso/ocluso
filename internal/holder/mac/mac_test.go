//go:build darwin && cgo

package mac

import (
	"bytes"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Every test here works in a throwaway keychain file under t.TempDir(). None
// touches the login keychain or the user's search list (checked below).

func searchList(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("/usr/bin/security", "list-keychains", "-d", "user").Output()
	if err != nil {
		t.Skipf("can't read the search list: %v", err)
	}
	return string(out)
}

func newKeychain(t *testing.T) (*Keychain, string) {
	t.Helper()
	NoPrompts()
	path := filepath.Join(t.TempDir(), "holder-test.keychain-db")
	k, err := Create(path, []byte("throwaway-password"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Close)
	return k, path
}

func TestKeychainRoundTrip(t *testing.T) {
	before := searchList(t)
	k, path := newKeychain(t)
	if after := searchList(t); after != before {
		t.Fatalf("creating a keychain changed the user's search list:\n%s\n->\n%s", before, after)
	}
	if got, _ := filepath.EvalSymlinks(k.Path()); got != mustReal(t, path) {
		t.Errorf("Path = %q, want %q", got, path)
	}
	val := []byte("throwaway-value-\x00-binary-ok")
	if err := k.Add("svc", "T1", "label", val); err != nil {
		t.Fatal(err)
	}
	if err := k.Add("svc", "T1", "label", val); err == nil {
		t.Error("a second Add under the same name should fail, not replace")
	}
	got, err := k.Get("svc", "T1")
	if err != nil || !bytes.Equal(got, val) {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if err := k.Add("svc", "T0", "label", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := k.Add("other-svc", "Z", "label", []byte("x")); err != nil {
		t.Fatal(err)
	}
	names, err := k.Accounts("svc")
	if err != nil || strings.Join(names, ",") != "T0,T1" {
		t.Fatalf("Accounts = %v, %v", names, err)
	}
	if err := k.Update("svc", "T1", []byte("changed")); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Get("svc", "T1"); err != nil || string(got) != "changed" {
		t.Fatalf("after Update, Get = %q, %v", got, err)
	}
	if err := k.Update("svc", "nope", []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Update of a missing item = %v", err)
	}
	if err := k.Delete("svc", "T1"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Get("svc", "T1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after Delete, Get = %v, want ErrNotFound", err)
	}
	if err := k.Delete("svc", "T1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete = %v", err)
	}
	if names, _ := k.Accounts("none"); len(names) != 0 {
		t.Errorf("Accounts of an empty service = %v", names)
	}

	// Opened again with its password, as the holder does when it starts.
	k2, err := Open(path, []byte("throwaway-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Close()
	if got, err := k2.Get("svc", "T0"); err != nil || string(got) != "x" {
		t.Fatalf("reopened Get = %q, %v", got, err)
	}
}

func buildOther(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "other")
	cmd := exec.Command("go", "build", "-o", bin, "./testdata/other")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the other program: %v\n%s", err, out)
	}
	return bin
}

// What phase 0 found, kept as a test: another program can't read an item the
// holder made. It can delete one: the keychain allows that while it is
// unlocked, which is why the holder keeps a key's value and its policy in one
// item (a planted item carries only its planter's own value).
func TestCreateRefusesLoginNames(t *testing.T) {
	before := searchList(t)
	if _, err := Create(filepath.Join(t.TempDir(), "login.keychain-db"), []byte("x")); err == nil {
		t.Fatal("created a keychain named login.keychain-db")
	}
	if searchList(t) != before {
		t.Fatal("the search list changed")
	}
}

func TestOtherProgramIsRefused(t *testing.T) {
	k, path := newKeychain(t)
	if err := k.Add("svc", "T", "label", []byte("throwaway-secret")); err != nil {
		t.Fatal(err)
	}
	if err := k.Update("svc", "T", []byte("throwaway-secret")); err != nil {
		t.Fatal(err)
	}
	other := buildOther(t)
	out, err := exec.Command(other, path, "svc", "T").Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != "-25293" && got != "-25308" {
		t.Fatalf("another program reading the item got status %s, want it refused (-25293 or -25308)", got)
	}
	// Still ours afterwards.
	if v, err := k.Get("svc", "T"); err != nil || string(v) != "throwaway-secret" {
		t.Fatalf("Get after the other program's try = %q, %v", v, err)
	}
	out, err = exec.Command(other, path, "svc", "T", "delete").Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != "0" {
		t.Logf("deleting by another program now gives %s (it used to succeed)", got)
	}
}

func TestSelf(t *testing.T) {
	team, dr, err := Self()
	if err != nil {
		t.Fatal(err)
	}
	if team != "" {
		t.Logf("test binary signed by team %s", team)
	}
	if dr == "" {
		t.Fatal("no designated requirement for the test binary")
	}
}

func listen(t *testing.T) (*net.UnixListener, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "hpeer") // short: socket paths are limited to 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln, path
}

func TestPeerSatisfies(t *testing.T) {
	_, dr, err := Self()
	if err != nil {
		t.Fatal(err)
	}
	ln, path := listen(t)

	// This process at both ends: its own designated requirement passes,
	// ocluso's team rule for a made-up team does not.
	go func() {
		c, err := net.Dial("unix", path)
		if err == nil {
			defer c.Close()
			c.Read(make([]byte, 1))
		}
	}()
	c, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pid, err := PeerSatisfies(c, dr)
	if err != nil {
		t.Fatalf("own requirement: %v", err)
	}
	if pid != os.Getpid() {
		t.Errorf("pid = %d, want %d", pid, os.Getpid())
	}
	if _, err := PeerSatisfies(c, Callers("ABCDE12345")); err == nil {
		t.Error("an ad hoc test binary passed ocluso's team rule")
	}
	if _, err := PeerSatisfies(c, "this is not a requirement"); err == nil {
		t.Error("a requirement that doesn't parse passed")
	}

	// Another program: Apple's nc meets "anchor apple", not our own rule.
	nc, err := exec.LookPath("nc")
	if err != nil {
		t.Skip("no nc")
	}
	cmd := exec.Command(nc, "-U", path)
	in, _ := cmd.StdinPipe() // held open so nc stays connected
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Process.Kill(); cmd.Wait() }()
	c2, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if pid, err := PeerSatisfies(c2, "anchor apple"); err != nil || pid != cmd.Process.Pid {
		t.Errorf("nc against anchor apple: pid %d (want %d), %v", pid, cmd.Process.Pid, err)
	}
	if _, err := PeerSatisfies(c2, dr); err == nil {
		t.Error("nc passed the test binary's own requirement")
	}
}

func TestHome(t *testing.T) {
	h, err := Home()
	if err != nil || h == "" || !filepath.IsAbs(h) {
		t.Fatalf("Home = %q, %v", h, err)
	}
}

func mustReal(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

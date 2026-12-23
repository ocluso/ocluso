package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/config"
)

func TestOpenTo(t *testing.T) {
	for _, c := range []struct {
		file os.FileMode
		dirs []os.FileMode
		want bool
	}{
		{0o644, []os.FileMode{0o755, 0o750, 0o755}, true}, // a Mac: home is open to staff
		{0o640, []os.FileMode{0o755, 0o750, 0o755}, true},
		{0o604, []os.FileMode{0o755, 0o750, 0o755}, false}, // everyone may read it, but not get into home
		{0o644, []os.FileMode{0o700, 0o755}, false},
		{0o600, []os.FileMode{0o755, 0o755}, false},
		{0o604, []os.FileMode{0o711, 0o755}, true},
	} {
		if got := openTo(c.file, c.dirs, true); got != c.want {
			t.Errorf("%o %o: %v", c.file, c.dirs, got)
		}
	}
}

// Folders above home are the system's: a home under a closed folder, as in a
// test, still counts as open to others when home and the file are.
func TestOthersCanReadStopsAtHome(t *testing.T) {
	top := t.TempDir()
	home := filepath.Join(top, "home")
	os.MkdirAll(filepath.Join(home, ".aws"), 0o755)
	os.Chmod(top, 0o700)
	os.Chmod(home, 0o755)
	f := filepath.Join(home, ".aws", "copy")
	os.WriteFile(f, []byte("x"), 0o644)
	if !othersCanReadIn(home, f) {
		t.Error("open file in an open home")
	}
	os.Chmod(home, 0o700)
	if othersCanReadIn(home, f) {
		t.Error("closed home")
	}
	os.Chmod(home, 0o755)
	os.Chmod(f, 0o600)
	if othersCanReadIn(home, f) {
		t.Error("closed file")
	}
}

// Only the exact entry `tailscale configure kubeconfig` writes.
func TestTailscaleAuth(t *testing.T) {
	for _, c := range []struct {
		name string
		m    map[string]any
		want bool
	}{
		{"tailscale-auth", map[string]any{"token": "unused"}, true},
		{"tailscale-auth", map[string]any{"token": "a-real-token-0123456789"}, false},
		{"tailscale-auth", map[string]any{"token": "unused", "client-key-data": "x"}, false},
		{"admin", map[string]any{"token": "unused"}, false},
	} {
		u := &kubeUser{User: c.name}
		u.classify(c.m, false)
		if got := u.Status == "no_key" && len(u.plain) == 0; got != c.want {
			t.Errorf("%s %v: %s %s", c.name, c.m, u.Status, u.Reason)
		}
	}
}

// Copies in ~/.kube are found; kubectl's caches and other files are not.
func TestOtherKubeFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("OCLUSO_HOME", "")
	if config.Home() != home {
		t.Skip("config.Home doesn't follow HOME here")
	}
	conf := "apiVersion: v1\nkind: Config\nusers:\n- name: a\n  user:\n    token: abcdefgh-0123\n- name: b\n  user:\n    token: abcdefgh-4567\n"
	for name, text := range map[string]string{
		"config":                   conf,
		"config.bak":               conf,
		"configs/old.yaml":         conf,
		"config.lock":              conf,
		"cache/discovery/x/c.json": conf,
		"http-cache/x":             conf,
		"notes.txt":                "users: me\n",
		"ca.crt":                   "-----BEGIN CERTIFICATE-----\n",
	} {
		p := filepath.Join(home, ".kube", name)
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(text), 0o600)
	}
	used := []*kubeFile{{real: realPath(filepath.Join(home, ".kube", "config"))}}
	a := &App{}
	var got []string
	for _, o := range a.kubeOthers(used, false) {
		got = append(got, tilde(o.File))
		if o.Logins != 2 || o.OthersCanRead {
			t.Errorf("%s: %+v", o.File, o)
		}
	}
	if len(got) != 2 || got[0] != "~/.kube/config.bak" || got[1] != "~/.kube/configs/old.yaml" {
		t.Errorf("found %v", got)
	}
}

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ocluso/ocluso/internal/config"
)

// sshUse says what is known about who uses an SSH key file, to help decide
// between keeping it and throwing it away. ssh doesn't note when it uses a key.
type sshUse struct {
	Hosts []string `json:"hosts,omitempty"` // in ssh's settings, as written there
	Auto  bool     `json:"auto,omitempty"`  // ssh tries a file of this name by itself
	Tool  string   `json:"tool,omitempty"`  // the program that made it, which may need the file itself
	Loose bool     `json:"loose,omitempty"` // ssh refuses it: others may read the file
	Named []string `json:"named,omitempty"` // other settings files that name it
}

var sshDefaults = []string{"id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk", "id_dsa"}

func usesOf(path string, texts []sshText) (u sshUse) {
	base := filepath.Base(path)
	u.Auto = contains(sshDefaults, base) && realPath(filepath.Dir(path)) == realPath(filepath.Join(config.Home(), ".ssh"))
	switch {
	case base == "codespaces.jetbrains":
		u.Tool = "JetBrains"
	case strings.HasPrefix(base, "codespaces."):
		u.Tool = "gh"
	case base == "google_compute_engine":
		u.Tool = "gcloud"
	}
	if fi, err := os.Stat(path); err == nil {
		u.Loose = fi.Mode().Perm()&0o077 != 0
	}
	for _, t := range texts {
		hosts := []string{"every host"}
		for _, l := range strings.Split(t.text, "\n") {
			key, value := sshField(l)
			switch key {
			case "host":
				hosts = nil
				for _, h := range strings.Fields(value) {
					if h = strings.Trim(h, `"`); h == "*" {
						h = "every host"
					}
					if !strings.HasPrefix(h, "!") {
						hosts = append(hosts, printable(h))
					}
				}
			case "match":
				hosts = []string{"a Match rule"}
			case "identityfile":
				file := untilde(strings.ReplaceAll(value, "%d", config.Home()))
				if realPath(strings.TrimSuffix(file, ".pub")) != realPath(path) {
					continue
				}
				for _, h := range hosts {
					if !contains(u.Hosts, h) {
						u.Hosts = append(u.Hosts, h)
					}
				}
			}
		}
	}
	for _, f := range mentions([]string{path, path + ".pub"}) {
		if !slices.ContainsFunc(texts, func(t sshText) bool { return t.path == f }) {
			u.Named = append(u.Named, tilde(f))
		}
	}
	return u
}

// with adds what is known about an identical copy of the file.
func (u sshUse) with(c sshUse) sshUse {
	for _, h := range c.Hosts {
		if !contains(u.Hosts, h) {
			u.Hosts = append(u.Hosts, h)
		}
	}
	for _, n := range c.Named {
		if !contains(u.Named, n) {
			u.Named = append(u.Named, n)
		}
	}
	u.Auto, u.Tool = u.Auto || c.Auto, firstNonEmpty(u.Tool, c.Tool)
	return u
}

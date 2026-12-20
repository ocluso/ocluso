package broker

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Open connects to the broker at the unix socket path and asks it to open a
// gateway for req. On success it returns the reply and an io.Closer that keeps
// the gateway open; close it to end the session. The real key never reaches
// the caller: the reply carries only the loopback address and, for HTTP, a
// stand-in.
func Open(path string, req Request) (Reply, io.Closer, error) {
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return Reply{}, nil, err
	}
	// A broker that never answers must not hang the caller.
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		c.Close()
		return Reply{}, nil, err
	}
	var rep Reply
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		c.Close()
		return Reply{}, nil, err
	}
	if rep.Error != "" {
		c.Close()
		return rep, nil, errors.New(rep.Error)
	}
	c.SetDeadline(time.Time{})
	return rep, c, nil
}

// GHConfigDir is the folder gh reads its settings from, as gh finds it.
func GHConfigDir(getenv func(string) string) string {
	if d := getenv("GH_CONFIG_DIR"); d != "" {
		return d
	}
	if d := getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "gh")
	}
	if h := getenv("HOME"); h != "" {
		return filepath.Join(h, ".config", "gh")
	}
	return ""
}

// GHEnv makes gh talk through a gh gateway (a Reply with Scheme "gh") for one
// run. gh reads http_unix_socket only from its config folder, so the run gets
// a folder of its own, dir: the user's config.yml from userDir (aliases and
// settings kept) with the socket added, and an empty hosts.yml, so that no
// login stored for gh is used. The stand-in goes in GH_TOKEN. Extensions live
// in gh's data folder, not here, and keep working.
//
// The caller removes dir when the run ends, and takes GITHUB_TOKEN and
// GH_ENTERPRISE_TOKEN out of gh's environment: gh prefers GH_TOKEN, but
// children it starts may not.
func GHEnv(socket, standIn, userDir, dir string) (map[string]string, error) {
	if strings.ContainsAny(socket, "\"\\\n\r") || !filepath.IsAbs(socket) {
		return nil, errors.New("the gateway's socket path can't be written into gh's settings")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var cfg []string
	if userDir != "" {
		if b, err := os.ReadFile(filepath.Join(userDir, "config.yml")); err == nil {
			for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
				if !strings.HasPrefix(line, "http_unix_socket:") {
					cfg = append(cfg, line)
				}
			}
		}
	}
	cfg = append(cfg, `http_unix_socket: "`+socket+`"`)
	if err := os.WriteFile(filepath.Join(dir, "config.yml"), []byte(strings.Join(cfg, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "hosts.yml"), nil, 0o600); err != nil {
		return nil, err
	}
	return map[string]string{
		"GH_CONFIG_DIR": dir,
		"GH_TOKEN":      standIn,
		// gh send-telemetry starts gh again by its own path and would try TLS
		// down the socket (RULES.md phase 0, D).
		"GH_TELEMETRY": "0",
	}, nil
}

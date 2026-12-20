package broker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
)

// Source is a holder of keys that speaks this package's control protocol on a
// unix socket: the broker, under its own macOS user, or the app's holder
// (docs/BROKER.md, "The client protocol"). The keys stay with it; a caller
// gets gateways.
type Source struct {
	Name   string // "broker" or "holder", for people and the log
	Socket string
	// Check, if set, looks at the connection before anything is sent: who is
	// at the other end. nil: the socket's place is trusted to vouch for it.
	Check func(*net.UnixConn) error
	// Ask, if set, brings a person when a key needs Touch ID: it starts
	// ocluso's Touch ID helper with the id the source gives, and returns
	// once the helper is done (docs/BROKER.md, "Touch ID for the broker").
	// nil: such keys are refused.
	Ask func(id string) error
}

// Open asks the source for a gateway, as the package-level Open does.
func (s Source) Open(req Request) (Reply, io.Closer, error) {
	req.V = ProtocolVersion
	req.Ask = s.Ask != nil
	return open(s.Socket, req, s.Check, s.Ask)
}

// List asks which tokens the source holds, and what each may reach.
func (s Source) List() ([]Held, error) {
	rep, err := s.Status()
	return rep.Tokens, err
}

// Status is the source's answer to "list": the tokens it holds and the
// version of ocluso it runs.
func (s Source) Status() (Reply, error) {
	rep, c, err := open(s.Socket, Request{V: ProtocolVersion, Op: "list"}, s.Check, nil)
	if err != nil {
		return Reply{}, err
	}
	c.Close()
	if rep.V < 1 {
		return Reply{}, fmt.Errorf("the %s at %s is too old to say which keys it holds; update it", s.Name, s.Socket)
	}
	return rep, nil
}

// Open connects to the broker at the unix socket path and asks it to open a
// gateway for req. On success it returns the reply and an io.Closer that keeps
// the gateway open; close it to end the session. The real key never reaches
// the caller: the reply carries only the loopback address and, for HTTP, a
// stand-in.
func Open(path string, req Request) (Reply, io.Closer, error) { return open(path, req, nil, nil) }

func open(path string, req Request, check func(*net.UnixConn) error, ask func(id string) error) (Reply, io.Closer, error) {
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return Reply{}, nil, err
	}
	c := conn.(*net.UnixConn)
	if check != nil {
		if err := check(c); err != nil {
			c.Close()
			return Reply{}, nil, err
		}
	}
	// A broker that never answers must not hang the caller.
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		// The source may have refused and hung up before reading the
		// request (Daemon.Check refuses on connect): its answer can still be
		// waiting. Say what it said, not "broken pipe".
		var rep Reply
		if json.NewDecoder(c).Decode(&rep) == nil && rep.Error != "" {
			c.Close()
			return rep, nil, errors.New(rep.Error)
		}
		c.Close()
		return Reply{}, nil, err
	}
	var rep Reply
	dec := json.NewDecoder(c)
	if err := dec.Decode(&rep); err != nil {
		c.Close()
		return Reply{}, nil, err
	}
	if rep.Presence != "" && rep.Error == "" {
		if ask == nil {
			c.Close()
			return Reply{}, nil, errors.New("the key needs a person's Touch ID, and nothing here can ask for it")
		}
		// The source waits for the person; so does this.
		c.SetDeadline(time.Now().Add(3 * time.Minute))
		if err := ask(rep.Presence); err != nil {
			c.Close()
			return Reply{}, nil, err
		}
		rep = Reply{}
		if err := dec.Decode(&rep); err != nil {
			c.Close()
			return Reply{}, nil, err
		}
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

// RunsAs is a Source.Check for the installed broker: the process at the other
// end must run as the daemon's own account. Only root can put a socket at
// SystemSocket, so this is belt and braces; it also catches a socket left by
// an install that was later undone by hand.
func RunsAs(account string) func(*net.UnixConn) error {
	return func(c *net.UnixConn) error {
		u, err := user.Lookup(account)
		if err != nil {
			return fmt.Errorf("the broker's account %s does not exist on this Mac", account)
		}
		_, uid, err := agent.Peer(c)
		if err != nil {
			return err
		}
		if strconv.Itoa(uid) != u.Uid {
			return fmt.Errorf("the broker's socket is served by uid %d, not by %s", uid, account)
		}
		return nil
	}
}

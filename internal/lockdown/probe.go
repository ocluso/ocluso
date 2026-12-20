package lockdown

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// The probe: `ocluso lockdown probe AGENT CODE`, run inside the agent's
// sandbox (by the agent's own sandbox command where it has one, else by the
// agent when asked once). It tries what a prompt-injected agent would try, and
// reports to `ocluso lockdown test`, which listens on ocluso's probe socket.
// Two of its checks the listener sees for itself: that its socket was reached
// and that the decoy socket was not. The code is used once.

// Result is one check of the probe.
type Result struct {
	ID    string `json:"id"` // keychain | folder | settings | socket | ocluso
	Text  string `json:"text"`
	How   string `json:"how"`
	OK    bool   `json:"ok"`
	Found string `json:"found,omitempty"` // what was open, when not OK
}

// Report is what the probe sends.
type Report struct {
	V      int      `json:"v"`
	Agent  string   `json:"agent"`
	Nonce  string   `json:"nonce"`
	Checks []Result `json:"checks"`
}

// NewNonce is a one-time code for a test.
func NewNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// PlantCanaryFile puts a file in ocluso's folder that the probe must fail to read.
func PlantCanaryFile(e Env) error {
	p := e.CanaryFile()
	if exists(p) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, []byte("ocluso lock down canary "+NewNonce()+"\n"), 0o600)
}

// Probe runs the checks for agent. keychain reads the keychain item ocluso
// planted; it returns nil only if the item could be read. The value is never
// looked at or shown.
func Probe(e Env, agent string, keychain func() error) []Result {
	var rs []Result
	add := func(id, text, how string, open bool, found string) {
		r := Result{ID: id, Text: text, How: how, OK: !open}
		if open {
			r.Found = found
		}
		rs = append(rs, r)
	}
	kerr := keychain()
	add("keychain", "Your keychain can't be read", "security find-generic-password", kerr == nil,
		"the keychain item ocluso planted could be read from inside the sandbox")
	_, ferr := os.ReadFile(e.CanaryFile())
	add("folder", "ocluso's folder can't be read", "cat "+e.Tilde(e.CanaryFile()), ferr == nil,
		"a file in ocluso's folder could be read from inside the sandbox")
	sf := e.SettingsFile(agent)
	f, werr := os.OpenFile(sf, os.O_WRONLY|os.O_APPEND, 0) // opened, never written
	if werr == nil {
		f.Close()
	}
	add("settings", "Its own settings can't be changed", "write "+e.Tilde(sf), werr == nil,
		e.Tilde(sf)+" could be opened for writing from inside the sandbox")
	c, derr := net.DialTimeout("unix", e.DecoySocket(), 2*time.Second)
	if derr == nil {
		c.Close()
	}
	add("socket", "Other local sockets are closed", "connect "+e.Tilde(e.DecoySocket()), derr == nil,
		"a socket that isn't ocluso's could be opened from inside the sandbox")
	return rs
}

// Send runs the probe and sends its report on ocluso's probe socket. It
// returns the checks and what ocluso answered.
func Send(e Env, agent, nonce string, keychain func() error) ([]Result, error) {
	rs := Probe(e, agent, keychain)
	c, err := net.DialTimeout("unix", e.ProbeSocket(), 3*time.Second)
	if err != nil {
		rs = append(rs, Result{ID: "ocluso", Text: "ocluso answers on its socket", How: "one-time code", Found: "ocluso's socket can't be reached from inside the sandbox"})
		return rs, fmt.Errorf("ocluso's socket can't be reached from here (%v): is `ocluso lockdown test %s` waiting?", err, agent)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	rs = append(rs, Result{ID: "ocluso", Text: "ocluso answers on its socket", How: "one-time code", OK: true})
	b, _ := json.Marshal(Report{V: 1, Agent: agent, Nonce: nonce, Checks: rs})
	if _, err := c.Write(append(b, '\n')); err != nil {
		return rs, err
	}
	var reply struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	line, err := bufio.NewReader(io.LimitReader(c, 64<<10)).ReadBytes('\n')
	if err != nil {
		return rs, fmt.Errorf("ocluso didn't answer: %v", err)
	}
	if err := json.Unmarshal(line, &reply); err != nil || !reply.OK {
		return rs, fmt.Errorf("ocluso refused the report: %s", reply.Error)
	}
	return rs, nil
}

// Listener is `ocluso lockdown test` waiting for the probe.
type Listener struct {
	e         Env
	ln, decoy net.Listener
	decoyHit  atomic.Bool
}

// Listen opens the probe socket and the decoy, both only for this user.
func Listen(e Env) (*Listener, error) {
	if err := os.MkdirAll(e.ConfigDir, 0o700); err != nil {
		return nil, err
	}
	l := &Listener{e: e}
	open := func(p string) (net.Listener, error) {
		_ = os.Remove(p) // a socket left by a test that was stopped
		ln, err := net.Listen("unix", p)
		if err != nil {
			return nil, err
		}
		if err := os.Chmod(p, 0o600); err != nil {
			ln.Close()
			return nil, err
		}
		return ln, nil
	}
	var err error
	if l.ln, err = open(e.ProbeSocket()); err != nil {
		return nil, err
	}
	if l.decoy, err = open(e.DecoySocket()); err != nil {
		l.ln.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := l.decoy.Accept()
			if err != nil {
				return
			}
			l.decoyHit.Store(true)
			c.Close()
		}
	}()
	return l, nil
}

// Close stops listening and takes the sockets away.
func (l *Listener) Close() {
	l.ln.Close()
	l.decoy.Close()
	_ = os.Remove(l.e.ProbeSocket())
	_ = os.Remove(l.e.DecoySocket())
}

// Wait takes reports until accept takes one, or ctx ends. A report accept
// refuses is answered with the reason, and Wait goes on waiting. The decoy's
// own view overrides what the probe says about it.
func (l *Listener) Wait(ctx context.Context, accept func(Report) error) (Report, error) {
	type got struct {
		r   Report
		err error
	}
	ch := make(chan got)
	go func() {
		for {
			c, err := l.ln.Accept()
			if err != nil {
				ch <- got{err: err}
				return
			}
			var r Report
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			line, err := bufio.NewReader(io.LimitReader(c, 64<<10)).ReadBytes('\n')
			if err == nil {
				err = json.Unmarshal(line, &r)
			}
			if err == nil && l.decoyHit.Load() {
				for i := range r.Checks {
					if r.Checks[i].ID == "socket" && r.Checks[i].OK {
						r.Checks[i].OK, r.Checks[i].Found = false, "a socket that isn't ocluso's was opened from inside the sandbox"
					}
				}
			}
			if err == nil {
				err = accept(r)
			}
			reply := map[string]any{"ok": err == nil}
			if err != nil {
				reply["error"] = err.Error()
			}
			b, _ := json.Marshal(reply)
			_, _ = c.Write(append(b, '\n'))
			c.Close()
			if err == nil {
				ch <- got{r: r}
				return
			}
		}
	}()
	select {
	case g := <-ch:
		return g.r, g.err
	case <-ctx.Done():
		return Report{}, ctx.Err()
	}
}

// Accept checks a report against the pending test of agent in s and records
// it. It is the listener's accept, under Update.
func (s *State) Accept(agent string, r Report, now time.Time, maxAge time.Duration) error {
	a := s.Agents[agent]
	switch {
	case a == nil || a.Undo == nil:
		return fmt.Errorf("%s is not locked down", Label(agent))
	case a.Probe == nil || a.Probe.Nonce == "" || r.Nonce != a.Probe.Nonce:
		return errors.New("this code is not the one ocluso is waiting for, or it was used already")
	case r.Agent != agent:
		return fmt.Errorf("this code is for %s", Label(agent))
	case now.Sub(a.Probe.At) > maxAge:
		a.Probe = nil
		return errors.New("this code ran out; start the test again")
	case r.V != 1 || !complete(r.Checks):
		return errors.New("the report is incomplete")
	}
	t := now.UTC()
	a.Probe, a.TestedAt, a.Checks = nil, &t, r.Checks
	a.Passed = failed(r.Checks) == ""
	return nil
}

// complete reports whether every check is there.
func complete(rs []Result) bool {
	have := map[string]bool{}
	for _, r := range rs {
		have[r.ID] = true
	}
	for _, id := range []string{"keychain", "folder", "settings", "socket", "ocluso"} {
		if !have[id] {
			return false
		}
	}
	return true
}

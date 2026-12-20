// Package broker is a persistent, authenticated holder of credentials that
// performs HTTP and git requests on a caller's behalf, so a token value never
// enters the caller's process. It is step 2 of docs/THREAT_MODEL.md's stronger
// setup; the design is docs/BROKER.md.
//
// The control channel is a unix socket whose peer is checked (the owner's
// uid), and each authorised session opens a loopback gateway pinned to one
// allowlisted host for one token: internal/standin for HTTP, a Basic-auth
// proxy for git. What the broker adds over a per-command stand-in is the
// per-token host allowlist (an approved token can reach only its allowlisted
// hosts, never curl attacker.example), the agent-vs-human gate, and a
// daemon-written audit trail.
//
// Run as the same user as its callers (New with owner == os.Getuid()), the
// stand-in and the loopback address are still readable by another process
// running as that user. Run as its own user (`ocluso broker install`), the
// values are out of reach of the keychain and process-memory reads too.
package broker

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/standin"
)

// Request is one JSON line a caller sends on the control socket.
type Request struct {
	Op    string `json:"op"`    // "http", "git" or "gh"
	Token string `json:"token"` // a stored token name
	Host  string `json:"host"`  // the host it wants to reach, with an optional :port
}

// Reply is the daemon's one-line answer. On success Error is empty and the
// gateway stays open until the caller closes the connection.
//
// For "http" the caller points its tool at BaseURL and sends StandIn in Header
// (as "Bearer <stand-in>" when Scheme is "bearer", alone when it is
// "header"). The gateway swaps the stand-in for the real value and forwards
// only to the allowlisted host.
//
// For "git" Scheme is "git" and BaseURL is what git's url.<base>.insteadOf
// takes; Header names the address it stands in for.
//
// For "gh" Scheme is "gh", Socket is the unix socket gh's http_unix_socket
// setting takes, and StandIn is the token gh is given (GH_TOKEN). Host is the
// API host the session was opened for; the token's other allowed hosts work
// through the same socket.
type Reply struct {
	BaseURL string `json:"base_url,omitempty"`
	Socket  string `json:"socket,omitempty"`
	StandIn string `json:"standin,omitempty"`
	Header  string `json:"header,omitempty"`
	Scheme  string `json:"scheme,omitempty"`
	Error   string `json:"error,omitempty"`
}

// maxSessions is how many gateways may be open at once. Each is a listener
// and a goroutine; without a ceiling one caller could exhaust both.
const maxSessions = 64

// unverified is the actor of a caller the daemon can't look at: see blind.
const unverified = "unverified"

// Daemon serves the control socket.
type Daemon struct {
	keys   keyring.Backend
	policy *Policy
	owner  int // the uid allowed to connect

	// blind: the daemon runs as another user than its callers, so the system
	// shows it neither their environment nor their command line, which is
	// most of what tells an agent from a person. A caller that is not seen to
	// be an agent is then unverified, not human.
	blind bool

	// May is asked as well as the policy file, for every session: what the key's
	// own settings and the company's policy say. nil: nothing more to ask.
	May func(actor, token string) error

	// audit and now are injectable for tests, and Log sets the first.
	audit func(audit.Entry)
	now   func() time.Time
	// ghUpstream and ghTransport point the gh gateway at a test server.
	ghUpstream  func(host string) *url.URL
	ghTransport *http.Transport

	sessions chan struct{}

	mu     sync.Mutex
	ln     net.Listener
	dir    string // where gh sockets go: the control socket's folder
	closed bool
}

// New makes a daemon. owner is the uid permitted to connect: os.Getuid() for a
// daemon that runs as its callers, the person's uid for one that runs as its
// own user.
func New(keys keyring.Backend, p *Policy, owner int) *Daemon {
	return &Daemon{
		keys:     keys,
		policy:   p,
		owner:    owner,
		blind:    owner != os.Getuid(),
		audit:    func(e audit.Entry) { audit.Log(e) },
		now:      time.Now,
		sessions: make(chan struct{}, maxSessions),
	}
}

// Log replaces what happens to the daemon's log entries.
func (d *Daemon) Log(f func(audit.Entry)) { d.audit = f }

// Serve listens on the unix socket at path until the listener is closed. A
// stale socket from a crashed daemon is removed, a live one is refused, and
// anything else at that path is left alone.
//
// The socket is 0600 when the daemon runs as its callers. When it runs as its
// own user the owner could not connect to that, so it is 0666 and the peer
// check in handle alone decides who gets an answer.
func (d *Daemon) Serve(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if c, err := net.DialTimeout("unix", path, 200*time.Millisecond); err == nil {
		c.Close()
		return fmt.Errorf("a broker is already listening at %s", path)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("%s exists and is not a socket; not replacing it", path)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.dir = filepath.Dir(path)
	d.mu.Unlock()
	mode := os.FileMode(0o600)
	if d.blind {
		mode = 0o666
	}
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		return err
	}
	return d.serve(ln)
}

func (d *Daemon) serve(ln net.Listener) error {
	d.mu.Lock()
	if d.closed { // Close came first
		d.mu.Unlock()
		return ln.Close()
	}
	d.ln = ln
	d.mu.Unlock()
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go d.handle(c.(*net.UnixConn))
	}
}

// Close stops the listener, also one that Serve has yet to open. Open sessions
// end when their callers disconnect.
func (d *Daemon) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.ln != nil {
		return d.ln.Close()
	}
	return nil
}

// Authorize applies the policy. It returns the matched policy and an empty
// string when the caller may proceed, or a reason to refuse. actor is "human",
// an agent name, or "unverified". Exposed for testing the decision without a
// socket.
func (d *Daemon) Authorize(actor, token, host string) (TokenPolicy, string) {
	tp, ok := d.policy.allow(token, host)
	if !ok {
		return tp, fmt.Sprintf("token %q is not allowed to reach %s", token, host)
	}
	if actor != "human" && !tp.AgentAllowed {
		if actor == unverified {
			return tp, fmt.Sprintf("token %q is for people only, and a broker that runs as another user can't tell a person from an agent. To use it here, set agent_allowed for it in the broker policy", token)
		}
		return tp, fmt.Sprintf("token %q is off-limits to agents (%s)", token, actor)
	}
	return tp, ""
}

// actorOf names who is at the other end, as far as the daemon can see.
func (d *Daemon) actorOf(pid int) string {
	if name, _ := agent.Of(pid); name != "" {
		return name
	}
	if d.blind {
		return unverified
	}
	return "human"
}

func (d *Daemon) handle(c *net.UnixConn) {
	defer c.Close()

	pid, uid, err := agent.Peer(c)
	if err != nil || uid != d.owner {
		writeReply(c, Reply{Error: "not allowed"})
		return
	}
	actor := d.actorOf(pid)

	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var req Request
	if err := json.NewDecoder(io.LimitReader(c, 1<<16)).Decode(&req); err != nil {
		writeReply(c, Reply{Error: "bad request"})
		return
	}
	c.SetReadDeadline(time.Time{})

	if req.Op != "http" && req.Op != "git" && req.Op != "gh" {
		writeReply(c, Reply{Error: fmt.Sprintf("unknown op %.20q", req.Op)})
		return
	}
	// Before anything of the caller's goes into the audit log.
	if keyring.ValidateName(req.Token) != nil {
		writeReply(c, Reply{Error: "bad token name"})
		return
	}
	host, err := cleanHost(req.Host)
	if err != nil {
		writeReply(c, Reply{Error: err.Error()})
		return
	}
	// Who asked, not who started the daemon.
	exe, _ := agent.Program(pid)
	asks := audit.Entry{Actor: actor, Via: "broker", Tokens: []string{req.Token}, PID: pid, Cwd: "/", Command: req.Op + " -> " + host, Parent: fmt.Sprintf("%s[%d]", filepath.Base(exe), pid)}
	if exe == "" {
		asks.Parent = fmt.Sprintf("[%d]", pid)
	}
	if actor != "human" {
		asks.Session = audit.SessionFrom(func(k string) string { return agent.EnvOf(pid, k) })
	}
	entry := func(event, result string) audit.Entry {
		e := asks
		e.Time, e.Event, e.Result = d.now(), event, result
		return e
	}
	// failed is for a key that was allowed and not given.
	failed := func(why string) {
		e := entry("failed", why)
		e.Extra = true
		d.audit(e)
		writeReply(c, Reply{Error: why})
	}

	logged := false
	tp, deny := d.Authorize(actor, req.Token, host)
	if deny == "" && d.May != nil {
		if err := d.May(actor, req.Token); err != nil {
			deny = err.Error()
			var l interface{ Logged() bool }
			logged = errors.As(err, &l) && l.Logged()
		}
	}
	if deny != "" {
		if !logged {
			d.audit(entry("denied", deny))
		}
		writeReply(c, Reply{Error: deny})
		return
	}

	select {
	case d.sessions <- struct{}{}:
		defer func() { <-d.sessions }()
	default:
		failed("too many broker sessions are open; close one and try again")
		return
	}

	value, err := d.keys.Get(req.Token)
	if err != nil {
		msg := fmt.Sprintf("the broker could not read %q from its keychain", req.Token)
		if errors.Is(err, keyring.ErrNotFound) {
			msg = fmt.Sprintf("no value stored for %q", req.Token)
		}
		failed(msg)
		return
	}

	refused := func(method, path, why string) {
		e := entry("denied", why)
		e.Command = req.Op + " -> " + host + ": " + method + " " + path
		d.audit(e)
	}
	sess, rep, err := d.openSession(req.Op, req.Token, host, tp, value, refused)
	if err != nil {
		failed(err.Error())
		return
	}
	defer sess.close()

	asks.ID = audit.NewID()
	given := entry("access", "")
	d.audit(given)
	writeReply(c, rep)

	// The gateway lives as long as the caller holds the control connection.
	io.Copy(io.Discard, c)

	reqs, errs, red := sess.stats()
	end := entry("end", "")
	end.DurationMS, end.Requests, end.Errors, end.Redactions = end.Time.Sub(given.Time).Milliseconds(), reqs, errs, red
	d.audit(end)
}

// gatewaySession is one open gateway, HTTP or git.
type gatewaySession interface {
	close()
	stats() (requests, errors, redactions int64)
}

// httpSession wraps a standin.Server (the stand-in-swapping HTTP gateway).
type httpSession struct{ srv *standin.Server }

func (s httpSession) close() { s.srv.Close() }
func (s httpSession) stats() (int64, int64, int64) {
	st := s.srv.Stats()
	return st.Requests, st.Errors, st.Found
}

// openSession starts the gateway for op and builds the reply the caller uses
// to point its tool at the loopback address. Every request through it is held
// to tp's methods and paths; refused is told of each one that is not let
// through.
func (d *Daemon) openSession(op, name, host string, tp TokenPolicy, value string, refused func(method, path, why string)) (gatewaySession, Reply, error) {
	allow := func(method, path string) string {
		why := tp.allowRequest(method, path)
		if why != "" && refused != nil {
			refused(method, clip(path, 200), why)
		}
		return why
	}
	switch op {
	case "http":
		prov := standin.Custom(name, host, []string{tp.header()}, "")
		srv, err := standin.Start(prov, []standin.Key{{Name: name, Value: value}}, standin.Options{Allow: allow})
		if err != nil {
			return nil, Reply{}, errors.New("could not open gateway: " + err.Error())
		}
		return httpSession{srv}, Reply{BaseURL: srv.BaseURL(), StandIn: srv.For(value), Header: tp.header(), Scheme: string(tp.scheme())}, nil
	case "git":
		tr, err := standin.Transport(nil)
		if err != nil {
			return nil, Reply{}, err
		}
		gw, err := startGitGateway(tp.gitUser(), value, &url.URL{Scheme: "https", Host: host}, tr, allow)
		if err != nil {
			return nil, Reply{}, errors.New("could not open git gateway: " + err.Error())
		}
		return gw, Reply{BaseURL: gw.baseURL(), Scheme: "git", Header: "insteadOf https://" + host + "/"}, nil
	case "gh":
		d.mu.Lock()
		dir := d.dir
		d.mu.Unlock()
		if dir == "" {
			return nil, Reply{}, errors.New("the broker has no folder for gh's socket")
		}
		mode := os.FileMode(0o600)
		if d.blind { // the caller is another user; the peer check decides
			mode = 0o666
		}
		standIn := "ocluso_gh_" + rand.Text() + rand.Text()
		gw, err := startGHGateway(dir, tp, value, standIn, ghOptions{owner: d.owner, mode: mode, allow: allow, upstream: d.ghUpstream, tr: d.ghTransport})
		if err != nil {
			return nil, Reply{}, errors.New("could not open gh gateway: " + err.Error())
		}
		return gw, Reply{Socket: gw.path, StandIn: standIn, Scheme: "gh", Header: "Authorization"}, nil
	}
	return nil, Reply{}, fmt.Errorf("unknown op %q", op)
}

// clip shortens what a caller sent before it goes into the log.
func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func writeReply(w io.Writer, r Reply) {
	b, _ := json.Marshal(r)
	w.Write(append(b, '\n'))
}

// cleanHost accepts a hostname with an optional port, nothing else: no
// scheme, path, query, or user-info that could redirect where the key goes.
func cleanHost(h string) (string, error) {
	name, port, ok := splitHost(h)
	if !ok {
		return "", errors.New("host must be a bare hostname like api.github.com, with an optional :port")
	}
	if port != "" {
		return name + ":" + port, nil
	}
	return name, nil
}

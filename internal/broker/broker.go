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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/standin"
)

// ProtocolVersion is the version of the control protocol this package speaks
// (docs/BROKER.md, "The client protocol"). A source that speaks it answers
// with it in Reply.V; one that answers with nothing is version 0, the same
// protocol without "list".
const ProtocolVersion = 2

// Request is one JSON line a caller sends on the control socket.
type Request struct {
	V     int    `json:"v,omitempty"` // the protocol version the caller speaks
	Op    string `json:"op"`          // "http", "git", "gh" or "list"
	Token string `json:"token"`       // a stored token name
	Host  string `json:"host"`        // the host it wants to reach, with an optional :port
	// Ask: the caller can bring a person. When a key needs Touch ID, it
	// starts ocluso's Touch ID helper with the id in Reply.Presence (since 2).
	Ask bool `json:"ask,omitempty"`
	// ID and OK are the Touch ID helper's: op "presence" names the request
	// it answers for, and its second line says whether the person approved.
	ID string `json:"id,omitempty"`
	OK bool   `json:"ok,omitempty"`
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
//
// For "list" Tokens is filled and the connection closes after the reply.
type Reply struct {
	V       int    `json:"v,omitempty"`
	Tokens  []Held `json:"tokens,omitempty"`
	BaseURL string `json:"base_url,omitempty"`
	Socket  string `json:"socket,omitempty"`
	StandIn string `json:"standin,omitempty"`
	Header  string `json:"header,omitempty"`
	Scheme  string `json:"scheme,omitempty"`
	Error   string `json:"error,omitempty"`
	// Version is the daemon's own ocluso version, in the answer to "list":
	// an installed broker runs a copy of ocluso that an update of ocluso
	// doesn't replace, and the person needs to know when it is older.
	Version string `json:"version,omitempty"`
	// Presence: the key needs a person's Touch ID. The connection stays open;
	// the caller starts the Touch ID helper with this id and then reads the
	// real answer, a second line. Reason is what the helper shows the person.
	Presence string `json:"presence,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// TouchID (in the answer to "list"): the daemon can ask a person for
	// Touch ID, so keys that need one can be used; NoTouchID says why not.
	TouchID   bool   `json:"touch_id,omitempty"`
	NoTouchID string `json:"no_touch_id,omitempty"`
}

// Held is one token a source holds, as "list" reports it: what its policy
// allows, and whether a value is stored for it. Never the value.
type Held struct {
	Name         string   `json:"name"`
	Hosts        []string `json:"hosts"`
	Methods      []string `json:"methods,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	AgentAllowed bool     `json:"agent_allowed,omitempty"`
	Presence     bool     `json:"require_presence,omitempty"`
	Stored       bool     `json:"stored"`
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

	// Check, if set, is asked about every connection after the uid check,
	// with the caller's pid: an error answers "not allowed". The app's holder
	// uses it to require a caller signed by ocluso's team.
	Check func(c *net.UnixConn, pid int) error

	// Lookup, if set, is where a token's policy is found, per request, in
	// place of the file's; Names lists the tokens it knows, for "list". The
	// holder keeps each key's policy next to the key, and keys come and go
	// while it runs. A policy Lookup returns is checked with ValidateToken.
	Lookup func(token string) (TokenPolicy, bool)
	Names  func() []string

	// PolicyFile, if set, is read again when it changes, before a request is
	// decided: the installed broker's policy is root's, and editing it should
	// not need the daemon restarted. A file that no longer loads leaves the
	// policy as it was, and says so on stderr.
	PolicyFile string
	polStamp   string // size and time of the file last read

	// Version is reported in the answer to "list".
	Version string

	// Presence, if set, checks that the program at the other end of c is
	// ocluso's own Touch ID helper, which may then answer for a person (op
	// "presence"): a key that needs Touch ID can be used. nil: the daemon
	// can't ask, and NoPresence says why. See askPerson.
	Presence   func(c *net.UnixConn, pid int) error
	NoPresence string
	askWait    time.Duration // how long a person has; 90 seconds when 0
	asks       map[string]*pendingAsk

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
	tp, ok := d.tokenPolicy(token, host)
	if !ok {
		return tp, fmt.Sprintf("token %q is not allowed to reach %s", token, host)
	}
	if actor != "human" && !tp.AgentAllowed {
		if actor == unverified {
			if d.Presence != nil {
				return tp, "" // a person says so with Touch ID: needsPerson
			}
			why := d.NoPresence
			if why == "" {
				why = "it has no way to ask for Touch ID"
			}
			return tp, fmt.Sprintf("token %q is for people only, and a broker that runs as another user can't tell a person from an agent: %s. To use it here anyway, set agent_allowed for it in the broker policy", token, why)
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
	if d.Check != nil {
		if err := d.Check(c, pid); err != nil {
			exe, _ := agent.Program(pid)
			d.audit(audit.Entry{Time: d.now(), Event: "denied", Actor: d.actorOf(pid), Via: "broker", PID: pid, Cwd: "/", Command: "connect", Parent: fmt.Sprintf("%s[%d]", filepath.Base(exe), pid), Result: err.Error()})
			writeReply(c, Reply{Error: "not allowed"})
			return
		}
	}
	actor := d.actorOf(pid)

	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var req Request
	dec := json.NewDecoder(io.LimitReader(c, 1<<16))
	if err := dec.Decode(&req); err != nil {
		writeReply(c, Reply{Error: "bad request"})
		return
	}
	c.SetReadDeadline(time.Time{})

	if req.Op == "presence" {
		d.answerAsk(c, dec, pid, req)
		return
	}
	if req.Op == "list" {
		writeReply(c, Reply{V: ProtocolVersion, Tokens: d.list(), Version: d.Version, TouchID: d.Presence != nil, NoTouchID: d.NoPresence})
		return
	}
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
	if deny == "" && needsPerson(actor, tp) {
		deny = d.askPerson(c, req, pid, exe, host)
		if deny == "" {
			asks.Result = "approved with Touch ID"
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
	given := entry("access", asks.Result)
	d.audit(given)
	rep.V = ProtocolVersion
	writeReply(c, rep)

	// The gateway lives as long as the caller holds the control connection.
	io.Copy(io.Discard, c)

	reqs, errs, red := sess.stats()
	end := entry("end", "")
	end.DurationMS, end.Requests, end.Errors, end.Redactions = end.Time.Sub(given.Time).Milliseconds(), reqs, errs, red
	d.audit(end)
}

// ReadPolicyNow notes the state of PolicyFile, so that a change from here on
// is read again. Call it right after New with the policy read from the file.
func (d *Daemon) ReadPolicyNow() { d.currentPolicy() }

// currentPolicy is the policy, read again first if PolicyFile changed.
func (d *Daemon) currentPolicy() *Policy {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.PolicyFile == "" {
		return d.policy
	}
	stamp := ""
	if fi, err := os.Stat(d.PolicyFile); err == nil {
		stamp = fmt.Sprint(fi.Size(), fi.ModTime().UnixNano())
	}
	if d.polStamp == "" {
		d.polStamp = stamp // what New was given was read from it
		return d.policy
	}
	if stamp == d.polStamp {
		return d.policy
	}
	p, err := Load(d.PolicyFile)
	if err != nil {
		d.polStamp = stamp // said once, until the file changes again
		fmt.Fprintf(os.Stderr, "broker: %v; keeping the policy read before\n", err)
		return d.policy
	}
	d.policy, d.polStamp = p, stamp
	for _, w := range p.Warnings() {
		fmt.Fprintf(os.Stderr, "broker policy: warning: %s\n", w)
	}
	return d.policy
}

// tokenPolicy finds token's policy, from Lookup or the file, and whether it
// lets token reach host.
func (d *Daemon) tokenPolicy(token, host string) (TokenPolicy, bool) {
	if d.Lookup == nil {
		return d.currentPolicy().allow(token, host)
	}
	tp, ok := d.Lookup(token)
	if !ok || ValidateToken(token, tp) != nil {
		return TokenPolicy{}, false
	}
	return tp, hostAllowed(tp, host)
}

// list is what "list" answers: the tokens in the policy, sorted, and whether
// the keychain has a value for each. Values are looked up, not read out.
func (d *Daemon) list() []Held {
	var out []Held
	tokens := d.currentPolicy().Tokens
	if d.Lookup != nil {
		tokens = map[string]TokenPolicy{}
		if d.Names != nil {
			for _, n := range d.Names() {
				if tp, ok := d.Lookup(n); ok {
					tokens[n] = tp
				}
			}
		}
	}
	for name, tp := range tokens {
		_, err := d.keys.Get(name)
		out = append(out, Held{Name: name, Hosts: tp.Hosts, Methods: tp.Methods, Paths: tp.Paths, AgentAllowed: tp.AgentAllowed, Presence: tp.RequirePresence, Stored: err == nil})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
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

// Local opens a gateway in this process, for a key read here: the same
// gateways as the daemon's, held to tp, for "Never handed out" where no broker
// holds the key. The caller gets the reply and closes the gateway when its
// command ends. gh's socket goes in a new folder only this user can open.
func Local(op, name, host string, tp TokenPolicy, value string) (Reply, io.Closer, error) {
	host, err := cleanHost(host)
	if err != nil {
		return Reply{}, nil, err
	}
	if !hostAllowed(tp, host) {
		return Reply{}, nil, fmt.Errorf("%s is not allowed to reach %s", name, host)
	}
	d := New(nil, &Policy{}, os.Getuid())
	if op == "gh" {
		dir, err := shortTempDir("ocluso-gh-")
		if err != nil {
			return Reply{}, nil, err
		}
		d.dir = dir
	}
	sess, rep, err := d.openSession(op, name, host, tp, value, nil)
	if err != nil {
		if d.dir != "" {
			os.RemoveAll(d.dir)
		}
		return Reply{}, nil, err
	}
	rep.V = ProtocolVersion
	return rep, closeFunc(func() error {
		sess.close()
		if d.dir != "" {
			os.RemoveAll(d.dir)
		}
		return nil
	}), nil
}

// shortTempDir makes a folder only this user can open, with a path short
// enough for a unix socket in it (104 bytes on macOS, whose $TMPDIR is long).
func shortTempDir(prefix string) (string, error) {
	if dir := os.TempDir(); len(dir) < 40 { // and "/ocluso-gh-NNNNNNNNNN/gh-<26>.sock" after it
		return os.MkdirTemp(dir, prefix)
	}
	return os.MkdirTemp("/tmp", prefix)
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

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

// A key needs a person's Touch ID when its policy says so, and when it is for
// people only and the daemon can't see who asks (it runs as another user).
func needsPerson(actor string, tp TokenPolicy) bool {
	return tp.RequirePresence || (actor == unverified && !tp.AgentAllowed)
}

// pendingAsk is a request waiting for a person.
type pendingAsk struct {
	reason string
	answer chan bool // the helper's answer; room for one
	taken  bool      // a helper has it: no second one may answer
}

// maxAsks is how many requests may wait for Touch ID at once.
const maxAsks = 8

// askPerson gets a person's Touch ID for req, or says why not. The daemon
// can't show a prompt in the person's session, and can't take the word of
// the program that asked: anything running as the person could say "yes".
// So it tells the caller an id and waits. The caller starts ocluso's Touch ID
// helper with it, the helper connects here itself (answerAsk), the daemon
// checks its signature and gives it the words to show, and the helper says
// whether the person approved. Neither the words nor the answer come from
// the caller.
func (d *Daemon) askPerson(c *net.UnixConn, req Request, pid int, exe, host string) string {
	if d.Presence == nil {
		why := d.NoPresence
		if why == "" {
			why = "this broker has no way to ask for it"
		}
		return fmt.Sprintf("token %q needs a person's Touch ID, and %s", req.Token, why)
	}
	if !req.Ask {
		return fmt.Sprintf("token %q needs a person's Touch ID, and the program that asked can't bring one (an older ocluso?)", req.Token)
	}
	prog := "a program"
	if exe != "" {
		prog = filepath.Base(exe)
	}
	b := make([]byte, 16)
	rand.Read(b)
	id := hex.EncodeToString(b)
	p := &pendingAsk{reason: clip(fmt.Sprintf("let %s (process %d) use %s for %s", prog, pid, req.Token, host), 200), answer: make(chan bool, 1)}
	d.mu.Lock()
	if d.asks == nil {
		d.asks = map[string]*pendingAsk{}
	}
	if len(d.asks) >= maxAsks {
		d.mu.Unlock()
		return "too many requests are waiting for Touch ID; try again in a minute"
	}
	d.asks[id] = p
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.asks, id)
		d.mu.Unlock()
	}()
	writeReply(c, Reply{V: ProtocolVersion, Presence: id})
	wait := d.wait()
	select {
	case ok := <-p.answer:
		if !ok {
			return fmt.Sprintf("token %q was not approved with Touch ID", req.Token)
		}
		return ""
	case <-time.After(wait):
		return fmt.Sprintf("token %q needs a person's Touch ID, and none came within %d seconds", req.Token, int(wait.Seconds()))
	}
}

func (d *Daemon) wait() time.Duration {
	if d.askWait > 0 {
		return d.askWait
	}
	return 90 * time.Second
}

// answerAsk takes the Touch ID helper's answer for a request that waits in
// askPerson: first the helper's signature is checked, then it gets the words
// to show, then it says yes or no. One answer per request.
func (d *Daemon) answerAsk(c *net.UnixConn, dec *json.Decoder, pid int, req Request) {
	if d.Presence == nil {
		writeReply(c, Reply{Error: "this broker takes no Touch ID answers"})
		return
	}
	if err := d.Presence(c, pid); err != nil {
		exe, _ := agent.Program(pid)
		d.audit(audit.Entry{Time: d.now(), Event: "denied", Actor: d.actorOf(pid), Via: "broker", PID: pid, Cwd: "/", Command: "presence", Parent: fmt.Sprintf("%s[%d]", filepath.Base(exe), pid), Result: "answered for a person, and is not ocluso's Touch ID helper: " + err.Error()})
		writeReply(c, Reply{Error: "not allowed"})
		return
	}
	d.mu.Lock()
	p := d.asks[req.ID]
	if p != nil && p.taken {
		p = nil
	}
	if p != nil {
		p.taken = true
	}
	d.mu.Unlock()
	if p == nil {
		writeReply(c, Reply{Error: "no request is waiting under that id"})
		return
	}
	writeReply(c, Reply{V: ProtocolVersion, Reason: p.reason})
	c.SetReadDeadline(time.Now().Add(d.wait() + 10*time.Second))
	var ans Request
	ok := dec.Decode(&ans) == nil && ans.Op == "presence" && ans.ID == req.ID && ans.OK
	p.answer <- ok
	writeReply(c, Reply{V: ProtocolVersion})
}

package holder

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ErrNotFound: the holder keeps no key by that name.
var ErrNotFound = errors.New("the key holder keeps no key by that name")

// Store is where the holder keeps items: its own keychain in the real holder
// (cmd/ocluso-holder), a map in tests.
type Store interface {
	Get(name string) (Item, error) // ErrNotFound when missing
	Add(name string, it Item) error
	Update(name string, it Item) error
	Delete(name string) error
	Names() ([]string, error)
}

// Server answers on holder.sock. Every field but Store has a safe default
// for tests only where noted; the real holder sets them all.
type Server struct {
	Store Store

	// Check is the caller check, run first on every connection: same user,
	// and ocluso's signature when the holder has a team. It returns the
	// caller's pid. Required.
	Check func(c *net.UnixConn) (pid int, err error)

	// Actor names the AI agent behind pid, "" for a person. Moving keys and
	// changing what they may do are for people only; this is a check on top
	// of Touch ID, which is the real gate.
	Actor func(pid int) string

	// Confirm asks the person at the Mac (Touch ID), naming what for.
	Confirm func(pid int, q Question) error

	// Export writes a value into the login keychain where ocluso's CLI keeps
	// keys: how "back" returns a key without the value crossing the socket.
	Export func(name, value string) error

	// Try sends a test request with a key that is not in yet and returns the
	// HTTP status. nil: broker.Try, through the holder's own kind of gateway.
	Try func(name string, tp broker.TokenPolicy, value, url string) (int, error)

	// Log records what happened, for ocluso's log.
	Log func(audit.Entry)

	// Changed is told after keys or their policies change, so the gateway
	// can follow.
	Changed func()

	// Info fills "status".
	Info Status

	mu sync.Mutex // one change at a time
	ln net.Listener

	// raw is held while a person is asked about a key itself, so that requests
	// can't stack up windows. It guards declined: when the person last said no
	// to an agent.
	raw      sync.Mutex
	declined time.Time
	now      func() time.Time // for tests
}

// agentPause is how long agents get no key itself after a "no", so that they
// can't ask until the person gives in. As ocluso's own for Touch ID keys, but
// kept here, where no other program can reach it.
const agentPause = 2 * time.Minute

// Listen makes the socket at path, mode 0600 in a 0700 folder, replacing a
// stale one but never a live holder or a file that is not a socket.
func Listen(path string) (*net.UnixListener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if c, err := net.DialTimeout("unix", path, 200*time.Millisecond); err == nil {
		c.Close()
		return nil, fmt.Errorf("a key holder is already listening at %s", path)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket; not replacing it", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Serve answers on ln until it is closed.
func (s *Server) Serve(ln *net.UnixListener) error {
	if s.Check == nil {
		return errors.New("holder: no caller check")
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handle(c)
	}
}

// Close stops listening.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.ln.Close()
	}
	return nil
}

func write(c io.Writer, r Reply) {
	b, _ := json.Marshal(r)
	c.Write(append(b, '\n'))
}

func (s *Server) log(e audit.Entry) {
	if s.Log != nil {
		e.Time = time.Now()
		e.Via = "holder"
		s.Log(e)
	}
}

func (s *Server) handle(c *net.UnixConn) {
	defer c.Close()
	pid, err := s.Check(c)
	if err != nil {
		s.log(audit.Entry{Event: "denied", Actor: "unverified", PID: pid, Command: "holder", Result: "holder: " + err.Error(), Extra: true})
		write(c, Reply{Error: "not allowed: the key holder answers only ocluso"})
		return
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var req Request
	dec := json.NewDecoder(io.LimitReader(c, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		write(c, Reply{Error: badRequest})
		return
	}
	c.SetReadDeadline(time.Time{})
	if req.Name != "" && keyring.ValidateName(req.Name) != nil {
		write(c, Reply{Error: "bad key name"})
		return
	}
	actor := ""
	if s.Actor != nil {
		actor = s.Actor(pid)
	}
	rep := s.do(pid, actor, req)
	write(c, rep)
}

// tools is a list of tools as it is stored: sorted, each once, nil when empty.
func tools(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	if out = slices.Compact(out); len(out) == 0 {
		return nil
	}
	return out
}

// shown is a caller's text for a prompt: on one line, without characters that
// don't print or that would end quotes around it, and cut, which it tells.
func shown(text string, most int) (_ string, cut bool) {
	text = strings.Map(func(r rune) rune {
		switch {
		case r == '“' || r == '”':
			return '"'
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, text)
	r := []rune(strings.Join(strings.Fields(text), " "))
	if len(r) > most {
		r, cut = append(r[:most], '…'), true
	}
	return string(r), cut
}

// The longest command and path a prompt shows.
const mostCommand, mostPath = 400, 300

// shownPath is a caller's full path for a prompt. It is never cut or cleaned
// silently, or another path could look like the usual one: what doesn't print
// is spelled out, and a longer path is refused.
func shownPath(what, path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("the request doesn't say the full path of the %s", what)
	}
	var b strings.Builder
	for _, r := range path {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "\\u{%x}", r)
		}
	}
	if utf8.RuneCountInString(b.String()) > mostPath {
		return "", fmt.Errorf("the path of the %s is too long to show, so nobody could check it", what)
	}
	return b.String(), nil
}

func who(actor string) string {
	if actor == "" {
		return "human"
	}
	return actor
}

func (s *Server) do(pid int, actor string, req Request) Reply {
	entry := func(event, result string) audit.Entry {
		e := audit.Entry{Event: event, Actor: who(actor), PID: pid, Command: "holder " + req.Op, Result: result}
		if req.Name != "" {
			e.Tokens = []string{req.Name}
		}
		if req.Op == "raw" {
			if c, _ := shown(req.Command, mostCommand); c != "" {
				e.Command = c
			}
			if f, err := shownPath("folder", req.Folder); err == nil {
				e.Cwd = f
			}
		}
		return e
	}
	refuse := func(why string) Reply {
		s.log(entry("denied", "holder: "+why))
		return Reply{Error: why}
	}
	// people only: moving keys and changing what they may do.
	peopleOnly := func() *Reply {
		if actor != "" {
			verb := map[string]string{"put": "move", "back": "move", "policy": "change", "remove": "remove"}[req.Op]
			r := refuse(fmt.Sprintf("%s can't %s keys in the key holder: that is for people only", actor, verb))
			return &r
		}
		return nil
	}
	confirm := func(what string) *Reply {
		if s.Confirm == nil {
			r := refuse("Touch ID isn't available to the key holder")
			return &r
		}
		if err := s.Confirm(pid, Question{What: what, Actor: actor}); err != nil {
			r := refuse(err.Error())
			return &r
		}
		return nil
	}

	switch req.Op {
	case "status":
		st := s.Info
		names, _ := s.Store.Names()
		st.Keys = len(names)
		return Reply{Status: &st}

	case "list":
		names, err := s.Store.Names()
		if err != nil {
			return Reply{Error: err.Error()}
		}
		keys := []KeyInfo{}
		for _, n := range names {
			ki := KeyInfo{Name: n}
			it, err := s.Store.Get(n)
			if err != nil {
				ki.Error = err.Error()
			} else {
				ki.Kind, ki.Policy, ki.Touch, ki.Raw, ki.Added = it.Kind, it.Policy, it.Touch, it.Raw, it.Added
				if it.Kind == KindSSH {
					ki.Pub, _ = publicLine(it.Value, n)
				}
			}
			keys = append(keys, ki)
		}
		return Reply{Keys: keys}

	case "put":
		if r := peopleOnly(); r != nil {
			return *r
		}
		it := Item{Kind: req.Kind, Value: req.Value, Added: time.Now().UTC()}
		if req.Policy != nil {
			it.Policy = *req.Policy
		}
		if req.Touch != nil {
			it.Touch = *req.Touch
		}
		if req.Raw != nil {
			it.Raw = tools(*req.Raw)
		}
		if err := it.Check(req.Name); err != nil {
			return Reply{Error: fmt.Sprintf("%s: %v", req.Name, err)}
		}
		// Before the key goes in, so that a failed test leaves nothing behind,
		// and before Touch ID, so that nobody approves for nothing.
		var tested *Tested
		into := "into the key holder"
		if req.Test != "" {
			if it.Kind != KindToken {
				return Reply{Error: "only a token can be tested with a request, not an SSH key"}
			}
			tested = s.try(req.Name, it, req.Test)
			if !tested.OK {
				e := entry("failed", "holder: not taken in: "+tested.logLine()+": "+tested.Error)
				e.Extra = true
				s.log(e)
				return Reply{Test: tested, Error: fmt.Sprintf("the test request failed, so %s was not moved: %s", req.Name, tested.Error)}
			}
			into += "; tested first: " + tested.logLine()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		_, err := s.Store.Get(req.Name)
		switch {
		case err == nil:
			// Replacing a held key could swap in someone else's.
			if r := confirm(fmt.Sprintf("replace %s in the key holder", req.Name)); r != nil {
				r.Test = tested
				return *r
			}
			err = s.Store.Update(req.Name, it)
		case errors.Is(err, ErrNotFound):
			err = s.Store.Add(req.Name, it)
		}
		if err != nil {
			return Reply{Error: err.Error(), Test: tested}
		}
		s.log(entry("edit", into)) // not "add": ocluso had it already
		s.changed()
		return Reply{Test: tested}

	case "policy":
		if r := peopleOnly(); r != nil {
			return *r
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		it, err := s.Store.Get(req.Name)
		if err != nil {
			return Reply{Error: err.Error()}
		}
		other := req.Touch != nil && *req.Touch != it.Touch
		if req.Policy != nil {
			other = other || !reflect.DeepEqual(it.Policy, *req.Policy)
			it.Policy = *req.Policy
		}
		if req.Touch != nil {
			it.Touch = *req.Touch
		}
		had := it.Raw
		if req.Raw != nil {
			it.Raw = tools(*req.Raw)
		}
		if err := it.Check(req.Name); err != nil {
			return Reply{Error: fmt.Sprintf("%s: %v", req.Name, err)}
		}
		what := fmt.Sprintf("change what %s may do in the key holder", req.Name)
		if more := slices.DeleteFunc(slices.Clone(it.Raw), func(t string) bool { return slices.Contains(had, t) }); len(more) > 0 {
			what = fmt.Sprintf("let %s have %s itself, not only its use. You are asked each time", strings.Join(more, " and "), req.Name)
			if other {
				what += ". Also change what else it may do in the key holder"
			}
		}
		if r := confirm(what); r != nil {
			return *r
		}
		if err := s.Store.Update(req.Name, it); err != nil {
			return Reply{Error: err.Error()}
		}
		s.log(entry("edit", "key holder policy"))
		s.changed()
		return Reply{}

	case "back", "remove":
		if r := peopleOnly(); r != nil {
			return *r
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		it, err := s.Store.Get(req.Name)
		if err != nil {
			return Reply{Error: err.Error()}
		}
		what := fmt.Sprintf("move %s out of the key holder, back to your login keychain, where other programs can read it", req.Name)
		if req.Op == "remove" {
			what = fmt.Sprintf("delete %s from the key holder for good", req.Name)
		}
		if r := confirm(what); r != nil {
			return *r
		}
		if req.Op == "back" {
			if it.Kind != KindToken {
				return Reply{Error: "only tokens go back to the login keychain; an SSH key can only be removed"}
			}
			if s.Export == nil {
				return Reply{Error: "the key holder can't write to the login keychain"}
			}
			// The holder writes it; the value never crosses the socket.
			if err := s.Export(req.Name, it.Value); err != nil {
				return Reply{Error: "could not put it back in the login keychain, so it stays in the key holder: " + err.Error()}
			}
		}
		if err := s.Store.Delete(req.Name); err != nil {
			return Reply{Error: err.Error()}
		}
		res := "deleted from the key holder"
		if req.Op == "back" {
			res = "moved back to the login keychain"
		}
		event := "remove"
		if req.Op == "back" {
			event = "edit"
		}
		s.log(entry(event, res))
		s.changed()
		return Reply{}

	case "raw":
		it, err := s.Store.Get(req.Name)
		if err != nil {
			return Reply{Error: err.Error()}
		}
		if it.Kind != KindToken {
			return refuse("an SSH key is never handed out, to any tool")
		}
		if !slices.Contains(it.Raw, req.Tool) {
			return refuse(fmt.Sprintf("%s may not be given to %.40q itself: the person has not allowed that tool", req.Name, req.Tool))
		}
		if actor != "" && !it.Policy.AgentAllowed {
			return refuse(fmt.Sprintf("%s is off-limits to agents (%s)", req.Name, actor))
		}
		q := Question{Key: req.Name, Tool: req.Tool}
		if q.Program, err = shownPath("program", req.Program); err != nil {
			return refuse(err.Error())
		}
		if filepath.Base(req.Program) != req.Tool {
			return refuse(fmt.Sprintf("the program is not called %s", req.Tool))
		}
		if q.Folder, err = shownPath("folder", req.Folder); err != nil {
			return refuse(err.Error())
		}
		q.Actor, _ = shown(actor, 40)
		q.Command, q.Cut = shown(req.Command, mostCommand)
		q.Cut = q.Cut || req.Cut
		if q.Command == "" {
			return refuse("the request doesn't say the command")
		}
		q.What = fmt.Sprintf("give %s itself to %s, the program %s", q.Key, q.Tool, q.Program)
		if !s.raw.TryLock() {
			return refuse("another request for a key itself is waiting for the person's answer; try again after it")
		}
		defer s.raw.Unlock()
		if actor != "" && !s.declined.IsZero() && s.clock().Sub(s.declined) < agentPause {
			return refuse(req.Name + " needs Touch ID, and the user declined a moment ago. Don't retry; ask them first")
		}
		if s.Confirm == nil {
			return refuse("Touch ID isn't available to the key holder")
		}
		if err := s.Confirm(pid, q); err != nil {
			r := refuse(err.Error())
			// Anything but "nobody could be asked" counts as a no.
			var nobody keyring.ErrNotRead
			if r.Declined = !errors.As(err, &nobody); r.Declined && actor != "" {
				s.declined = s.clock()
			}
			return r
		}
		// Not "access": ocluso logs the use itself, and one use counts once.
		s.log(entry("unlock", fmt.Sprintf("the key itself, to %s (%s), approved with Touch ID", q.Tool, q.Program)))
		return Reply{Value: it.Value}

	case "ssh-pub":
		it, err := s.Store.Get(req.Name)
		if err != nil {
			return Reply{Error: err.Error()}
		}
		if it.Kind != KindSSH {
			return Reply{Error: req.Name + " is not an SSH key"}
		}
		pub, err := publicLine(it.Value, req.Name)
		if err != nil {
			return Reply{Error: err.Error()}
		}
		return Reply{Pub: pub}

	case "ssh-sign":
		it, err := s.Store.Get(req.Name)
		if err != nil {
			return Reply{Error: err.Error()}
		}
		if it.Kind != KindSSH {
			return Reply{Error: req.Name + " is not an SSH key"}
		}
		if actor != "" && !it.Policy.AgentAllowed {
			return refuse(fmt.Sprintf("%s is off-limits to agents (%s)", req.Name, actor))
		}
		if it.Touch {
			if r := confirm(fmt.Sprintf("sign with %s", req.Name)); r != nil {
				return *r
			}
		}
		sig, err := sign(it.Value, req.Data, sshagent.SignatureFlags(req.Flags))
		if err != nil {
			s.log(entry("failed", "holder: "+err.Error()))
			return Reply{Error: err.Error()}
		}
		// Not "access": ocluso's SSH agent logs the use itself.
		signed := "signed"
		if it.Touch {
			signed += ", approved with Touch ID"
		}
		s.log(entry("sign", signed))
		return Reply{Sig: &Signature{Format: sig.Format, Blob: sig.Blob, Rest: sig.Rest}}
	}
	return Reply{Error: fmt.Sprintf("unknown op %.20q", req.Op)}
}

// try sends the test request. Only a 2xx answer says that the host took the
// key: a 404 can be how a host hides what a key may not see, and a redirect
// says nothing about the key.
func (s *Server) try(name string, it Item, address string) *Tested {
	f := s.Try
	if f == nil {
		f = broker.Try
	}
	t := &Tested{Method: "GET", URL: address}
	var err error
	t.Status, err = f(name, it.Policy, it.Value, address)
	switch {
	case err != nil:
		t.Status, t.Error = 0, err.Error()
	case t.Status >= 200 && t.Status < 300:
		t.OK = true
	case t.Status == 401 || t.Status == 403:
		t.Error = fmt.Sprintf("the host refused the key (HTTP %d)", t.Status)
	case t.Status >= 300 && t.Status < 400:
		t.Error = fmt.Sprintf("the host sent the request elsewhere (HTTP %d); test an address that answers itself", t.Status)
	default:
		t.Error = fmt.Sprintf("the host answered HTTP %d", t.Status)
	}
	return t
}

// logLine is the request for ocluso's log: the host and path only. The rest of
// an address can hold a password or anything else.
func (t *Tested) logLine() string {
	at := "an address that can't be used"
	if u, err := url.Parse(t.URL); err == nil && u.Host != "" {
		at = u.Host + u.EscapedPath()
		if len(at) > 200 {
			at = at[:200] + "…"
		}
	}
	if t.Status == 0 {
		return t.Method + " " + at
	}
	return fmt.Sprintf("%s %s: HTTP %d", t.Method, at, t.Status)
}

func (s *Server) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// GatewayEntry is an entry of the holder's gateway (broker.Daemon) for
// ocluso's log. The command that opened the gateway has an "access" of its own
// there, so this one must not count as another use.
func GatewayEntry(e audit.Entry) audit.Entry {
	e.Via = "holder"
	if e.Event == "access" {
		e.Event = "gateway"
	}
	return e
}

func (s *Server) changed() {
	if s.Changed != nil {
		s.Changed()
	}
}

func publicLine(pemKey, name string) (string, error) {
	signer, err := ssh.ParsePrivateKey([]byte(pemKey))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " " + name, nil
}

// sign signs data as an SSH agent would, honouring the RSA SHA-2 flags.
func sign(pemKey string, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	signer, err := ssh.ParsePrivateKey([]byte(pemKey))
	if err != nil {
		return nil, err
	}
	alg := ""
	switch {
	case flags&sshagent.SignatureFlagRsaSha512 != 0:
		alg = ssh.KeyAlgoRSASHA512
	case flags&sshagent.SignatureFlagRsaSha256 != 0:
		alg = ssh.KeyAlgoRSASHA256
	}
	if alg != "" && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		as, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, errors.New("this key can't sign with " + alg)
		}
		return as.SignWithAlgorithm(rand.Reader, data, alg)
	}
	return signer.Sign(rand.Reader, data)
}

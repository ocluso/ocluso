package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	keyholder "github.com/DeeAjayi/ocluso/internal/holder"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/policy"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/unlock"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ocluso's SSH agent. ssh asks it to sign; the key itself never leaves this
// process. It is started by the first ssh that needs it (`_ssh-ready`, from
// ~/.ssh/config) and ends by itself when nobody asks for a while.
//
// Who is asking is found out in two ways. `_ssh-ready` runs inside the ssh that
// will connect, with its variables, and tells the agent about it. And the agent
// looks at the programs that started that ssh. Either can say "an AI agent";
// neither can take that back.

const (
	sshIdle     = 30 * time.Minute
	extReady    = "ready@ocluso"
	extStop     = "stop@ocluso"
	sshMaxFacts = 500
)

// sshFacts is what `_ssh-ready` knows about the ssh it runs in.
type sshFacts struct {
	PID      int    `json:"pid"`
	Agent    string `json:"agent,omitempty"`
	Session  string `json:"session,omitempty"`
	Dir      string `json:"dir,omitempty"`
	Upstream string `json:"upstream,omitempty"` // its SSH_AUTH_SOCK
	// Files are the key files this ssh is set up to use. Only keys that came
	// from them are offered, so that ssh signs in as it did before.
	Files []string `json:"files,omitempty"`
	// Remote: this ssh was started in an SSH session, as far as `_ssh-ready`
	// sees from inside it.
	Remote  *agent.Where `json:"remote,omitempty"`
	Version string       `json:"version"`
	at      time.Time
}

// cmdSSHReady runs inside every ssh. It is quick, silent, and fails if ocluso
// has nothing to add.
func (a *App) cmdSSHReady(in []string) int {
	if os.Getenv(sshProbing) != "" {
		return 1
	}
	f, err := a.load()
	if err != nil {
		return 1
	}
	any := false
	for _, t := range f.Tokens {
		any = any || t.SSH()
	}
	if !any {
		return 1
	}
	facts := sshFacts{PID: agent.Ancestor(os.Getppid(), "ssh"), Upstream: os.Getenv("SSH_AUTH_SOCK"), Version: sshVersion()}
	facts.Dir, _ = os.Getwd()
	if len(in) == 1 { // not from ssh, but from git's signing program
		facts.PID, _ = strconv.Atoi(in[0])
	} else if facts.PID > 0 {
		facts.Files = sshFiles(facts.PID)
	}
	if a.Agent {
		facts.Agent, facts.Session = a.AgentName, audit.SessionID()
	}
	if w := a.where(); w.SSH {
		facts.Remote = &w
	}
	msg, _ := json.Marshal(facts)
	for try := 0; try < 2; try++ {
		out, err := callSSHAgent(extReady, msg)
		if err == nil && bytes.Equal(out, []byte("ok")) {
			a.sshNote(f, facts)
			return 0
		}
		if err == nil { // another version of ocluso
			stopSSHAgent()
		}
		if startSSHAgent() != nil {
			return 1
		}
	}
	return 1
}

// sshProbing marks an ssh that only says what it would do.
const sshProbing = "OCLUSO_SSH_PROBE"

// sshFiles asks the same ssh, with the same arguments, which key files it
// would use. nil: not known.
func sshFiles(pid int) (out []string) {
	exe, argv := agent.Program(pid)
	if len(argv) < 2 || !filepath.IsAbs(exe) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, append([]string{"-G"}, argv[1:]...)...)
	cmd.Env = append(os.Environ(), sshProbing+"=1")
	b, err := cmd.Output()
	if err != nil {
		return nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "identityfile "); ok {
			if v = untilde(strings.Trim(v, `"`)); strings.Contains(v, "%") {
				return nil
			}
			if abs, err := filepath.Abs(v); err == nil {
				out = append(out, abs)
			}
		}
	}
	return out
}

// sshVersion changes when the program does, also between two builds.
func sshVersion() string {
	if p, err := os.Executable(); err == nil {
		if fi, err := os.Stat(p); err == nil {
			return fmt.Sprint(Version, " ", fi.ModTime().UnixNano())
		}
	}
	return Version
}

func callSSHAgent(ext string, msg []byte) ([]byte, error) {
	c, err := net.DialTimeout("unix", sshSocket(), time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	return sshagent.NewClient(c).Extension(ext, msg)
}

func stopSSHAgent() { _, _ = callSSHAgent(extStop, nil) }

func startSSHAgent() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := startDetached(self, "_ssh-agent", sshSocket()); err != nil {
		return errors.New("ocluso's SSH agent did not start")
	}
	return nil
}

// startDetached starts `ocluso sub` on its own and waits until it listens on
// sock.
func startDetached(self, sub, sock string) error {
	cmd := exec.Command(self, sub)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	// It works for everybody, not for whoever started it: none of that
	// command's keys, and none of its choices of programs. Its proxy only if a
	// person has to be asked for approvals.
	pol, _ := policy.Current()
	for _, kv := range cleanEnv(os.Environ()) {
		k, _, _ := strings.Cut(kv, "=")
		drop := k == "PATH" || k == "PWD" || k == "CI" || k == approveByEnv || strings.HasSuffix(strings.ToLower(k), "_proxy") && len(pol.Approve) == 0
		for _, m := range agent.Markers {
			drop = drop || m.Env == k
		}
		if !drop {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); testEnv(k) { // never in a release
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	for range 60 {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return errors.New("it did not start")
}

type sshServer struct {
	a     *App
	mu    sync.Mutex
	facts map[int]sshFacts
	last  time.Time
	busy  int
	stop  chan struct{}
	once  sync.Once
}

func (a *App) cmdSSHAgent() error {
	if err := config.EnsureDir(); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(config.Dir(), "ssh.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	// One at a time. The one before may still be on its way out.
	for try := 0; syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; try++ {
		if try == 40 {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	os.Remove(sshSocket())
	old := syscall.Umask(0o077)
	l, err := net.Listen("unix", sshSocket())
	syscall.Umask(old)
	if err != nil {
		return err
	}
	defer l.Close()
	// It came from somebody's ssh, but works for everybody: each program that
	// connects says how it came in, not this process's own start.
	a.came = &agent.Where{}
	s := &sshServer{a: a, facts: map[int]sshFacts{}, last: time.Now(), stop: make(chan struct{})}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-s.stop:
				l.Close()
				return
			case <-t.C:
				s.mu.Lock()
				idle := s.busy == 0 && time.Since(s.last) > sshIdle
				s.mu.Unlock()
				if idle {
					l.Close()
					return
				}
			}
		}
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			return nil
		}
		go s.serve(c.(*net.UnixConn))
	}
}

func (s *sshServer) serve(c *net.UnixConn) {
	defer c.Close()
	pid, uid, err := agent.Peer(c)
	if err != nil || uid != os.Getuid() {
		return
	}
	s.mu.Lock()
	s.busy++
	facts, told := s.facts[pid]
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.busy--; s.last = time.Now(); s.mu.Unlock() }()
	x := &sshSession{s: s, pid: pid, facts: facts, told: told}
	x.name, x.argv = agent.Of(pid)
	if facts.Agent != "" && x.name == "" {
		x.name = facts.Agent
	}
	// Either can say "in an SSH session": the programs behind the one that
	// connected (an ssh typed there, or sshd itself for a forwarded agent),
	// or what `_ssh-ready` saw from inside that ssh.
	x.where = agent.RemoteOf(pid)
	if r := facts.Remote; r != nil && r.SSH {
		if !x.where.SSH {
			x.where = *r
		} else if x.where.Addr == "" {
			x.where.Addr = r.Addr
		}
	}
	defer x.close()
	_ = sshagent.ServeAgent(x, c)
}

// sshSession is one program's connection.
type sshSession struct {
	s        *sshServer
	pid      int
	facts    sshFacts
	told     bool   // facts are known
	name     string // the AI agent behind it, or ""
	argv     []string
	up       sshagent.ExtendedAgent
	upConn   net.Conn
	withheld []string // keys this agent may not use
	given    approvals
	signed   bool
	refused  bool        // it asked for one of those
	where    agent.Where // how it came in
}

// app is the App that acts for whoever is asking.
func (x *sshSession) app() *App {
	a := *x.s.a
	a.kr, a.Stdin, a.Stdout, a.Stderr = nil, nil, io.Discard, io.Discard
	a.Agent, a.AgentName, a.parent, a.byParent = x.name != "", x.name, nil, false
	a.askFor, a.askDir = x.command(), firstNonEmpty(x.facts.Dir, "/")
	a.session = audit.PlainID(x.facts.Session) // for a pause of this conversation
	// macOS hides the variables of its own ssh, so what `_ssh-ready` said counts.
	a.asker = func() (string, string) {
		if x.name != "" {
			return unlock.Agent(x.name, audit.PlainID(x.facts.Session), x.pid)
		}
		return unlock.Who(x.pid)
	}
	a.use = keyUse{program: "ssh", via: "ssh", entry: x.entry, given: &x.given}
	w := x.where
	a.came = &w
	return &a
}

func (x *sshSession) command() string {
	if len(x.argv) == 0 {
		return "ssh"
	}
	return strings.Join(append([]string{filepath.Base(x.argv[0])}, x.argv[1:]...), " ")
}

func (x *sshSession) entry(e audit.Entry) audit.Entry {
	e.Actor, e.Via, e.Command, e.PID, e.Cwd = firstNonEmpty(x.name, "human"), "ssh", x.command(), x.pid, firstNonEmpty(x.facts.Dir, "/")
	e.Parent, e.Session = fmt.Sprintf("%s[%d]", "ssh", x.pid), x.facts.Session
	if x.where.SSH {
		e.Remote = remoteText(x.where)
	}
	return e
}

func (x *sshSession) close() {
	if x.upConn != nil {
		x.upConn.Close()
	}
	// Every ssh sees the whole list, so only say so if it got nothing at all.
	if len(x.withheld) > 0 && (!x.signed || x.refused) {
		x.s.a.audit(x.entry(audit.Entry{Event: "denied", Tokens: x.withheld, Result: "off-limits to agents", Extra: x.signed}))
	}
}

// keys are the SSH keys ocluso holds and this program may use.
func (x *sshSession) keys() (out []*store.Token, err error) {
	a := x.app()
	f, err := a.load()
	if err != nil {
		return nil, err
	}
	if err := policyBroken(); err != nil {
		return nil, err
	}
	x.withheld = nil
	for _, t := range f.Tokens {
		if !t.SSH() || t.Incomplete() {
			continue
		}
		if a.barred(t) != "" {
			x.withheld = append(x.withheld, t.Name)
			continue
		}
		out = append(out, t)
	}
	return out, nil
}

// offered reports whether this ssh is set up to use t.
func (x *sshSession) offered(t *store.Token) bool {
	if x.facts.Files == nil {
		return true
	}
	for _, f := range x.facts.Files {
		if f == t.KeyFile.From || realPath(f) == t.KeyFile.From {
			return true
		}
		for _, p := range []string{f, f + ".pub"} { // the public half is in its place
			if b, err := os.ReadFile(p); err == nil && len(b) < 64<<10 && strings.Contains(string(b), strings.Fields(t.KeyFile.Pub)[1]) {
				return true
			}
		}
	}
	return false
}

// bare is a key without the certificate around it.
func bare(blob []byte) string {
	k, err := ssh.ParsePublicKey(blob)
	if c, ok := k.(*ssh.Certificate); err == nil && ok {
		return string(c.Key.Marshal())
	}
	return string(blob)
}

// isWithheld reports whether blob, or the key inside it, is off-limits here.
// The other agent may have it too, and must not be a way round that.
func (x *sshSession) isWithheld(blob []byte) bool {
	f, err := x.s.a.load()
	if err != nil {
		return true
	}
	for _, n := range x.withheld {
		if t := f.Get(n); t.SSH() {
			if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.KeyFile.Pub)); err == nil && string(pub.Marshal()) == bare(blob) {
				return true
			}
		}
	}
	return false
}

// upstream is the agent ssh would have asked without ocluso.
func (x *sshSession) upstream() sshagent.ExtendedAgent {
	if x.up != nil {
		return x.up
	}
	// Exactly the one this ssh would have: none if its SSH_AUTH_SOCK is unset.
	p := firstNonEmpty(readSSHNotes().Upstream, x.facts.Upstream)
	if !x.told || p == "" || p == "none" || p == sshSocket() {
		return nil
	}
	c, err := net.DialTimeout("unix", p, time.Second)
	if err != nil {
		return nil
	}
	x.upConn, x.up = c, sshagent.NewClient(c)
	return x.up
}

func (x *sshSession) List() ([]*sshagent.Key, error) {
	var out []*sshagent.Key
	mine := map[string]bool{}
	ts, err := x.keys()
	if err != nil {
		ts = nil // the others still work
	}
	for _, t := range ts {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.KeyFile.Pub))
		if err != nil {
			continue
		}
		mine[string(pub.Marshal())] = true
		if !x.offered(t) {
			continue
		}
		out = append(out, &sshagent.Key{Format: pub.Type(), Blob: pub.Marshal(), Comment: t.Name + " (ocluso)"})
	}
	if up := x.upstream(); up != nil {
		if more, err := up.List(); err == nil {
			for _, k := range more {
				if !mine[string(k.Blob)] && !x.isWithheld(k.Blob) {
					out = append(out, k)
				}
			}
		}
	}
	return out, nil
}

func (x *sshSession) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return x.SignWithFlags(key, data, 0)
}

func (x *sshSession) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	want := key.Marshal()
	ts, err := x.keys()
	if err != nil {
		return nil, err
	}
	for _, t := range ts {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.KeyFile.Pub))
		if err != nil || string(pub.Marshal()) != bare(want) {
			continue
		}
		if bytes.Equal(pub.Marshal(), want) {
			return x.sign(t, data, flags)
		}
		// A certificate for it, which the other agent has: no way round either.
		if err := x.allow(x.app(), t); err != nil {
			return nil, err
		}
	}
	if x.isWithheld(want) {
		x.refused = true
		return nil, errors.New("this key is off-limits to AI agents")
	}
	if up := x.upstream(); up != nil {
		x.signed = true
		return up.SignWithFlags(key, data, flags)
	}
	return nil, errors.New("no such key")
}

// allow asks a person, if the company's rule says so, until that ssh ends.
func (x *sshSession) allow(a *App, t *store.Token) error {
	if err := a.remoteGate(t.Name); err != nil { // also for keys the key holder signs with
		return err
	}
	if !a.needsApproval(t.Name) {
		return nil // if the rules can't be read, reading the key says so
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if time.Sleep(time.Second); syscall.Kill(x.pid, 0) == syscall.ESRCH {
				cancel()
			}
		}
	}()
	a.use.ctx, a.use.by = ctx, time.Now().Add(approveSSH)
	return a.allow(t.Name)
}

func (x *sshSession) sign(t *store.Token, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	a := x.app()
	failed := func(err error) {
		x.s.a.audit(x.entry(audit.Entry{Event: "failed", Tokens: []string{t.Name}, Result: why(err), Extra: true}))
	}
	if err := logRequired(); err != nil {
		failed(err)
		return nil, err
	}
	var k fileBox
	err := x.allow(a, t)
	if err == nil && t.Store == holderStore {
		return x.holderSign(t, data, flags)
	}
	if err == nil {
		k, err = a.openBox(t, t.KeyFile.Box)
	}
	if err != nil {
		if a.wasRead(t.Name) { // otherwise the user said no, and that is logged
			failed(err)
		}
		// Whoever started this process may have had less access than others (a
		// sandbox, a remote login). The next ssh starts a new one.
		var no notApproved
		if !isTouch(t) && !errors.As(err, &no) || no.away {
			x.s.once.Do(func() { close(x.s.stop) })
		}
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(k.Sign)
	clear(k.Sign)
	clear(k.File)
	if err != nil {
		failed(err)
		return nil, err
	}
	algo := ""
	if signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		switch {
		case flags&sshagent.SignatureFlagRsaSha512 != 0:
			algo = ssh.KeyAlgoRSASHA512
		case flags&sshagent.SignatureFlagRsaSha256 != 0:
			algo = ssh.KeyAlgoRSASHA256
		}
	}
	x.signed = true
	x.s.a.audit(x.entry(audit.Entry{Event: "access", Tokens: []string{t.Name},
		Keys: []audit.Key{{Name: t.Name, Provider: "ssh", ID: ssh.FingerprintSHA256(signer.PublicKey())}}})) // as in sshd's log
	if as, ok := signer.(ssh.AlgorithmSigner); ok && algo != "" {
		return as.SignWithAlgorithm(rand.Reader, data, algo)
	}
	return signer.Sign(rand.Reader, data)
}

// holderSign has the key holder sign: the private key stays there.
func (x *sshSession) holderSign(t *store.Token, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	rep, err := holderClient().Call(keyholder.Request{Op: "ssh-sign", Name: t.Name, Data: data, Flags: uint32(flags)})
	if err != nil {
		x.s.a.audit(x.entry(audit.Entry{Event: "failed", Tokens: []string{t.Name}, Result: why(err), Extra: true}))
		return nil, err
	}
	x.signed = true
	ak := audit.Key{Name: t.Name, Provider: "ssh"}
	if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.KeyFile.Pub)); err == nil {
		ak.ID = ssh.FingerprintSHA256(pub)
	}
	x.s.a.audit(x.entry(audit.Entry{Event: "access", Tokens: []string{t.Name}, Keys: []audit.Key{ak}, Result: "signed in the key holder"}))
	return &ssh.Signature{Format: rep.Sig.Format, Blob: rep.Sig.Blob, Rest: rep.Sig.Rest}, nil
}

// Extension serves ocluso's own two messages and passes the rest on.
func (x *sshSession) Extension(kind string, msg []byte) ([]byte, error) {
	// With ssh -A a server can send messages here too. Its peer is ssh.
	if kind == extStop || kind == extReady {
		if exe, _ := agent.Program(x.pid); filepath.Base(exe) != "ocluso" {
			return nil, sshagent.ErrExtensionUnsupported
		}
	}
	switch kind {
	case extStop:
		x.s.once.Do(func() { close(x.s.stop) })
		return []byte("ok"), nil
	case extReady:
		var f sshFacts
		if err := json.Unmarshal(msg, &f); err != nil {
			return nil, err
		}
		if f.Version != sshVersion() {
			return []byte("old"), nil
		}
		f.at = time.Now()
		x.s.mu.Lock()
		defer x.s.mu.Unlock()
		for pid, o := range x.s.facts {
			if len(x.s.facts) > sshMaxFacts && time.Since(o.at) > time.Minute || syscall.Kill(pid, 0) == syscall.ESRCH {
				delete(x.s.facts, pid)
			}
		}
		if f.PID > 0 {
			x.s.facts[f.PID] = f
		}
		return []byte("ok"), nil
	}
	if up := x.upstream(); up != nil {
		return up.Extension(kind, msg)
	}
	return nil, sshagent.ErrExtensionUnsupported
}

// Adding and removing keys (ssh-add, AddKeysToAgent) is for the other agent.
var errNotHere = errors.New("ocluso takes keys with: ocluso keep FILE")

func (x *sshSession) Add(k sshagent.AddedKey) error {
	if up := x.upstream(); up != nil {
		return up.Add(k)
	}
	return errNotHere
}
func (x *sshSession) Remove(k ssh.PublicKey) error {
	if up := x.upstream(); up != nil {
		return up.Remove(k)
	}
	return errNotHere
}
func (x *sshSession) RemoveAll() error               { return errNotHere }
func (x *sshSession) Lock([]byte) error              { return errNotHere }
func (x *sshSession) Unlock([]byte) error            { return errNotHere }
func (x *sshSession) Signers() ([]ssh.Signer, error) { return nil, errNotHere }

// dropFromAgents takes a key that ocluso now holds out of the agents that were
// asked before. false: one of them still has it.
func dropFromAgents(pub string) bool {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		return true
	}
	clean := true
	for _, p := range []string{os.Getenv("SSH_AUTH_SOCK"), readSSHNotes().Upstream} {
		if p == "" || p == "none" || p == sshSocket() {
			continue
		}
		c, err := net.DialTimeout("unix", p, time.Second)
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		up := sshagent.NewClient(c)
		for try := 0; try < 2; try++ {
			l, err := up.List()
			if err != nil {
				break
			}
			for _, x := range l {
				if bare(x.Blob) == string(k.Marshal()) {
					if try == 0 {
						_ = up.Remove(x)
					} else {
						clean = false
					}
				}
			}
		}
		c.Close()
	}
	return clean
}

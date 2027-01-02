package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/broker"
	keyholder "github.com/ocluso/ocluso/internal/holder"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/redact"
	"github.com/ocluso/ocluso/internal/standin"
	"github.com/ocluso/ocluso/internal/store"
	"github.com/ocluso/ocluso/internal/touchid"
)

// Where a key comes from when a command needs it (docs/BROKER.md, "Key
// sources"). The keychain gives the value itself, as ocluso always has. The
// broker, under its own macOS user, and later the app's holder, a signed
// program running as you, never do: they hold the key and open gateways that
// add it to a command's requests. Both speak the protocol in
// internal/broker/client.go, so one more source is one more socket.

// brokerStore is a key's Store once its value has moved to the installed
// broker: ocluso keeps its settings and never sees the value again.
// holderStore is the same for the app's holder.
const (
	brokerStore = "broker"
	holderStore = "holder"
)

// levelSealed is the holder's level: between Never handed out and Vault.
// Vault is the broker's alone, so a key at Sealed never goes to the broker,
// and a key at Vault never to the holder: a company floor of Vault is not met
// by the holder.
const levelSealed = store.LevelSealed

// holderSource is the app's holder as a KeySource, set by the code that knows
// where the holder is (internal/holder, through cmd_holder.go). nil: this
// build has no holder. A socketSource on its gateway socket, with a Check that
// verifies the holder's signature, is all it takes; or any type with the
// KeySource methods.
var holderSource func() KeySource

// KeySource is where a key's value is.
type KeySource interface {
	// Name is how people and the log name it: keychain, broker or holder.
	Name() string
	// Raw is the value itself, for a tool that can only work with it. Only
	// the keychain gives one; the others return errNoRaw.
	Raw(t *store.Token) (string, error)
	// Holds says what the source lets t reach, if it can open gateways for t.
	Holds(t *store.Token) (broker.Held, bool)
	// Gateway opens a gateway of op ("http", "git" or "gh") to host for t.
	// The value stays with the source.
	Gateway(t *store.Token, op, host string) (broker.Reply, io.Closer, error)
}

var errNoRaw = errors.New("it never hands the key itself out")

// keychainSource is the user's own stores, through the router.
type keychainSource struct{ kr *keyring.Router }

func (keychainSource) Name() string                         { return "keychain" }
func (k keychainSource) Raw(t *store.Token) (string, error) { return k.kr.Fetch(t.Name) }

// Holds is what an in-process gateway may reach for t: what the user's own
// broker.json says about it, else GitHub's hosts for a key for github.com.
func (keychainSource) Holds(t *store.Token) (broker.Held, bool) {
	if p, err := broker.Load(brokerPolicyFile()); err == nil {
		if tp, ok := p.Tokens[t.Name]; ok {
			return broker.Held{Name: t.Name, Hosts: tp.Hosts, Methods: tp.Methods, Paths: tp.Paths, AgentAllowed: tp.AgentAllowed, Stored: true}, true
		}
	}
	if t.Provider == "github" && t.APIURL == "" && t.Login == "" {
		return broker.Held{Name: t.Name, Hosts: githubHosts, Stored: true}, true
	}
	return broker.Held{}, false
}

// Gateway reads the value here and opens the gateway in this process, for as
// long as the command runs.
func (k keychainSource) Gateway(t *store.Token, op, host string) (broker.Reply, io.Closer, error) {
	h, ok := k.Holds(t)
	if !ok {
		return broker.Reply{}, nil, fmt.Errorf("no gateway is set up for %s", t.Name)
	}
	v, err := k.kr.Fetch(t.Name)
	if err != nil {
		return broker.Reply{}, nil, err
	}
	return broker.Local(op, t.Name, host, broker.TokenPolicy{Hosts: h.Hosts, Methods: h.Methods, Paths: h.Paths}, v)
}

// socketSource is a holder of keys on a unix socket: the broker or the holder.
type socketSource struct {
	src  broker.Source
	held map[string]broker.Held // what "list" said, asked once
	err  error
}

func (s *socketSource) Name() string                     { return s.src.Name }
func (s *socketSource) Raw(*store.Token) (string, error) { return "", errNoRaw }

func (s *socketSource) Holds(t *store.Token) (broker.Held, bool) {
	if s.held == nil && s.err == nil {
		list, err := s.src.List()
		s.held, s.err = map[string]broker.Held{}, err
		for _, h := range list {
			s.held[h.Name] = h
		}
	}
	h, ok := s.held[t.Name]
	return h, ok && h.Stored
}

func (s *socketSource) Gateway(t *store.Token, op, host string) (broker.Reply, io.Closer, error) {
	return s.src.Open(broker.Request{Op: op, Token: t.Name, Host: host})
}

// installedBroker is the broker that runs as its own user, if there is one.
// Tests point it at a broker of their own.
var installedBroker = func() *socketSource {
	if fi, err := os.Lstat(broker.SystemSocket); err != nil || fi.Mode()&os.ModeSocket == 0 {
		return nil
	}
	return &socketSource{src: broker.Source{Name: "broker", Socket: broker.SystemSocket, Check: broker.RunsAs(brokerAccount),
		Ask: func(id string) error { return touchid.BrokerPresence(broker.SystemSocket, id) }}}
}

// brokerAccount is the daemon's account, as `broker install` makes it.
const brokerAccount = "_ocluso"

// sourceFor says where t's value comes from: the holder or the broker once it
// moved there; the holder while t is at Sealed and the holder has it; the
// broker while t is at Vault and the installed broker has it; else the
// keychain.
func (a *App) sourceFor(f *store.File, t *store.Token, kr *keyring.Router) KeySource {
	if t.Store == holderStore {
		if holderSource != nil {
			if s := holderSource(); s != nil {
				return s
			}
		}
		return noSource{"holder"}
	}
	level, _ := keyLevel(f, t)
	if level == levelSealed && holderSource != nil { // while a copy is still here
		if s := holderSource(); s != nil {
			if _, ok := s.Holds(t); ok {
				return s
			}
		}
	}
	if t.Store == brokerStore || rank(level) >= rankVault {
		if a.broker == nil {
			a.broker = installedBroker()
		}
		if a.broker != nil {
			if _, ok := a.broker.Holds(t); ok || t.Store == brokerStore {
				return a.broker
			}
		}
	}
	return keychainSource{kr}
}

// gatewayPlan is what to open for t when cmd runs: nil if cmd needs the raw
// key (no gateway can serve it), or h does not let t reach what cmd talks to.
type gateOp struct{ op, host string }

func gatewayPlan(t *store.Token, cmd string, h broker.Held) []gateOp {
	can := func(host string) bool {
		for _, p := range h.Hosts {
			if strings.EqualFold(p, host) {
				return true
			}
		}
		return false
	}
	switch {
	case cmd == "gh":
		if !can("api.github.com") {
			return nil
		}
		plan := []gateOp{{"gh", "api.github.com"}}
		if can("github.com") { // gh's own git, through `gh auth git-credential`
			plan = append(plan, gateOp{"git", "github.com"})
		}
		return plan
	case cmd == "git":
		var plan []gateOp
		for _, host := range h.Hosts {
			if strings.HasPrefix(host, "*.") || strings.Contains(host, ":") || strings.HasPrefix(host, "api.") || strings.HasPrefix(host, "uploads.") {
				continue
			}
			plan = append(plan, gateOp{"git", strings.ToLower(host)})
			if len(plan) == 4 {
				break
			}
		}
		return plan
	}
	if p := standin.Find(t.Provider); p != nil && t.BaseURL == "" {
		if host := p.Address().Host; can(host) {
			return []gateOp{{"http", host}}
		}
	}
	return nil
}

// throughGateway serves t to cmd through a gateway instead of handing it the
// value, where t's source or level calls for it:
//
//   - its source is the broker (or the holder): always; a tool that needs the
//     raw key is refused, unless the person allowed it for this key: at Vault
//     while a copy is still here (it is read here, with Touch ID, as at Ask),
//     in the holder for the tools they named (holderRaw);
//   - it is at Never handed out with no stand-in or 1-hour key of its own,
//     and a gateway can serve this tool: in this process, instead of falling
//     back to Ask.
//
// done is false when t should be read as before.
func (a *App) throughGateway(f *store.File, t *store.Token, cmd string, aliases map[string]string, kr *keyring.Router, r *resolved) (done bool, fail error) {
	src := a.sourceFor(f, t, kr)
	if _, none := src.(noSource); none {
		return false, nil // its store refuses it, and says why (holderBackend)
	}
	level, _ := keyLevel(f, t)
	m, _ := keyMech(t)
	h, held := src.Holds(t)
	vars := t.EnvFor(cmd)
	for e, n := range aliases {
		if n == t.Name || f.ByEnv(n) == t {
			vars = append(vars, e)
		}
	}
	var plan []gateOp
	if held {
		plan = gatewayPlan(t, cmd, h)
	}
	if src.Name() != "keychain" && a.Agent && held && !h.AgentAllowed {
		defer func() {
			if fail != nil { // its holder keeps it from agents
				fail = withheldErr{fail}
			}
		}()
	}
	switch {
	case src.Name() != "keychain":
		if !held {
			return true, fmt.Errorf("%s is kept by the %s, which does not have it or is not running", t.Name, src.Name())
		}
		if len(plan) == 0 && src.Name() == "holder" {
			v, ok, err := a.holderRaw(t, cmd)
			if err != nil {
				return true, err
			}
			if ok {
				for _, e := range vars {
					r.env[e] = v
				}
				r.add([]string{t.Name}, []redact.Secret{{Name: t.Name, Value: v}})
				return true, nil
			}
		}
		if len(plan) == 0 {
			if t.VaultRaw && t.Store != brokerStore {
				return false, nil
			}
			a.logRawRefused(t, cmd, r)
			return true, withheldErr{rawRefused(t, cmd, src.Name())}
		}
		if err := a.allow(t.Name); err != nil { // the keychain path asks this as it reads
			return true, err
		}
	case rank(level) >= rankNever && rank(m) < rankNever && len(plan) > 0:
	default:
		return false, nil
	}
	env := map[string]string{}
	var gitN int
	for _, g := range plan {
		rep, c, err := src.Gateway(t, g.op, g.host)
		if err != nil {
			return true, fmt.Errorf("%s: the %s did not open a gateway to %s: %w", t.Name, src.Name(), g.host, err)
		}
		r.keys.closeAfter(c)
		switch g.op {
		case "gh":
			dir, err := os.MkdirTemp("", "ocluso-gh-")
			if err != nil {
				return true, err
			}
			r.keys.closeAfter(closeFunc(func() error { return os.RemoveAll(dir) }))
			ghEnv, err := broker.GHEnv(rep.Socket, rep.StandIn, broker.GHConfigDir(os.Getenv), dir)
			if err != nil {
				return true, err
			}
			for k, v := range ghEnv {
				env[k] = v
			}
			for _, e := range vars {
				env[e] = rep.StandIn
			}
		case "git":
			for k, v := range gitInsteadOf(rep, gitN, os.Getenv) {
				env[k] = v
			}
			gitN++
		case "http":
			p := standin.Find(t.Provider)
			for _, v := range append([]string{p.BaseVar}, p.Older...) {
				env[v] = strings.TrimRight(rep.BaseURL, "/") + p.Path
			}
			for _, e := range vars {
				env[e] = rep.StandIn
			}
		}
	}
	for k, v := range env {
		r.env[k] = v
	}
	r.gated = append(r.gated, t.Name)
	return true, nil
}

// gitInsteadOf points git at a git gateway with GIT_CONFIG_COUNT, after any
// entries the environment has already: git reads url.<base>.insteadOf from
// there as from its config files, for this command and the git it starts.
func gitInsteadOf(rep broker.Reply, n int, getenv func(string) string) map[string]string {
	start, _ := strconv.Atoi(getenv("GIT_CONFIG_COUNT"))
	if start < 0 {
		start = 0
	}
	i := start + n
	from := strings.TrimPrefix(rep.Header, "insteadOf ")
	return map[string]string{
		"GIT_CONFIG_COUNT":                    strconv.Itoa(i + 1),
		"GIT_CONFIG_KEY_" + strconv.Itoa(i):   "url." + rep.BaseURL + ".insteadOf",
		"GIT_CONFIG_VALUE_" + strconv.Itoa(i): from,
	}
}

// keptFromAgent reports whether this is an agent, and t's holder keeps it from
// agents.
func (a *App) keptFromAgent(f *store.File, t *store.Token, kr *keyring.Router) bool {
	if !a.Agent {
		return false
	}
	h, held := a.sourceFor(f, t, kr).Holds(t)
	return held && !h.AgentAllowed
}

// logRawRefused logs that cmd was refused t because it needs the key itself,
// once for one command. The app counts these by the result, tool first.
func (a *App) logRawRefused(t *store.Token, cmd string, r *resolved) {
	if cmd == "" || slices.Contains(r.rawRefused, t.Name) {
		return
	}
	r.rawRefused = append(r.rawRefused, t.Name)
	e := audit.Entry{Event: "denied", Via: firstNonEmpty(a.use.via, "cli"), Tokens: []string{t.Name}, Command: a.asked(), Cwd: a.askDir, Result: filepath.Base(cmd) + needsKeyItself}
	if a.use.entry != nil {
		e = a.use.entry(e)
	}
	a.audit(e)
}

const needsKeyItself = " needs the key itself"

// rawRefused is the answer for a tool that needs the key itself, at Vault.
func rawRefused(t *store.Token, cmd, src string) error {
	tool := filepath.Base(cmd)
	if tool == "" {
		tool = "this command"
	}
	if t.Store == holderStore {
		let := ""
		if keyholder.CheckRawTool(tool) == nil && cmd != "" {
			let = fmt.Sprintf(", let %s have the key itself with Touch ID each time (the person runs: ocluso holder policy %s --raw %s)", tool, t.Name, tool)
		}
		return fmt.Errorf("%s was not given to %s: the holder keeps it, and %s can only work with the key itself. Use a tool the holder can serve (gh, git, an AI SDK)%s, or put the key back in the keychain: ocluso holder back %s", t.Name, tool, tool, let, t.Name)
	}
	if t.Store == brokerStore {
		return fmt.Errorf("%s was not given to %s: the %s holds it and never hands the key itself out, and %s can only work with the key. Use a tool the broker can serve (gh, git, an AI SDK). A key that moved to the broker comes back to this Mac only with ocluso broker uninstall", t.Name, tool, src, tool)
	}
	return fmt.Errorf("%s was not given to %s: it is at Vault, where tools that need the key itself are refused. To allow it, with Touch ID, the person runs: ocluso broker raw %s on", t.Name, tool, t.Name)
}

// noSource is a source this build or this Mac doesn't have: it holds nothing,
// so its keys are refused with a reason rather than read from elsewhere.
type noSource struct{ name string }

func (n noSource) Name() string                         { return n.name }
func (noSource) Raw(*store.Token) (string, error)       { return "", errNoRaw }
func (noSource) Holds(*store.Token) (broker.Held, bool) { return broker.Held{}, false }
func (n noSource) Gateway(*store.Token, string, string) (broker.Reply, io.Closer, error) {
	return broker.Reply{}, nil, fmt.Errorf("the %s is not running", n.name)
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

// heldByBroker is the store of a key that moved to the broker: nothing here
// can read it, and saying so beats "not found".
type heldByBroker struct{}

func (heldByBroker) Get(name string) (string, error) {
	return "", keyring.ErrNotRead{Store: "the broker", Why: name + " is held by the broker, under its own macOS user; ocluso never reads it back. Commands reach it through the broker's gateways"}
}
func (b heldByBroker) Set(name, _ string) error { _, err := b.Get(name); return err }
func (b heldByBroker) Delete(name string) error { _, err := b.Get(name); return err }
func (heldByBroker) Description() string        { return "the broker" }

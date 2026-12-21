package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/config"
	keyholder "github.com/DeeAjayi/ocluso/internal/holder"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/store"
	"golang.org/x/term"
)

func holderSocket() string {
	if s := testHolderSocket(); s != "" {
		return s
	}
	return keyholder.SocketPath(config.Home())
}

// holderClient talks to the holder after checking that it is ocluso's holder
// (keyholder.CheckServer): a value goes in only to the real one.
func holderClient() keyholder.Client {
	return keyholder.Client{Path: holderSocket(), Check: keyholder.CheckServer}
}

// The holder's gateway socket, next to holder.sock, as a KeySource: keys with
// Store "holder" reach commands through it (keysource.go).
func init() {
	holderSource = func() KeySource {
		p := filepath.Join(filepath.Dir(holderSocket()), "gateway.sock")
		if fi, err := os.Lstat(p); err != nil || fi.Mode()&os.ModeSocket == 0 {
			return nil
		}
		return &socketSource{src: broker.Source{Name: "holder", Socket: p, Check: keyholder.CheckServer}}
	}
}

// holderBackend stands for the key holder in the keyring router. It never
// gives a value: that is the point of the holder. A tool the person allowed to
// have one gets it from holderRaw.
type holderBackend struct{}

func (holderBackend) Get(name string) (string, error) {
	return "", keyring.ErrNotRead{Store: "the key holder", Why: name + " is in ocluso's key holder, which doesn't hand it out here. " +
		"Commands reach it through the holder's gateway. To give commands the key itself again: ocluso holder back " + name}
}

func (holderBackend) Set(name, _ string) error {
	return fmt.Errorf("%s is in the key holder; a new value goes in with: ocluso holder move %s", name, name)
}

// Delete deletes it in the holder, which asks for Touch ID.
func (holderBackend) Delete(name string) error {
	_, err := holderClient().Call(keyholder.Request{Op: "remove", Name: name})
	return err
}

func (holderBackend) Description() string { return "ocluso's key holder" }

// cmdHolder:
//
//	ocluso holder [status] [--json]
//	ocluso holder list [--json]
//	ocluso holder move NAME [--host HOST]... [--method METHOD]... [--path PATH]... [--header NAME] [--git-user USER] [--agents] [--touch-id] [--raw TOOL]... [--test URL] [--json]
//	ocluso holder back NAME
//	ocluso holder policy NAME [--host HOST]... [--method METHOD]...|--any-method [--path PATH]...|--any-path [--header NAME] [--git-user USER] [--agents|--no-agents] [--touch-id|--no-touch-id] [--raw TOOL]...|--no-raw
var holderSpecs = []spec{{"json", "", kBool}, {"host", "", kMulti}, {"method", "", kMulti}, {"any-method", "", kBool}, {"path", "", kMulti}, {"any-path", "", kBool},
	{"header", "", kString}, {"git-user", "", kString}, {"agents", "", kBool}, {"no-agents", "", kBool}, {"touch-id", "", kBool}, {"no-touch-id", "", kBool},
	{"raw", "", kMulti}, {"no-raw", "", kBool}, {"test", "", kString}}

// holderChanges are the options that say what a key may do.
var holderChanges = []string{"host", "method", "any-method", "path", "any-path", "header", "git-user", "agents", "no-agents", "touch-id", "no-touch-id", "raw", "no-raw"}

func (a *App) cmdHolder(in []string) error {
	sub := "status"
	if len(in) > 0 && !strings.HasPrefix(in[0], "-") {
		sub, in = in[0], in[1:]
	}
	p, err := parse(in, holderSpecs, false)
	if err != nil {
		return err
	}
	changes := slices.ContainsFunc(holderChanges, p.has)
	for o, off := range map[string]string{"method": "any-method", "path": "any-path", "raw": "no-raw"} {
		if p.has(o) && len(p.multi(o)) == 0 { // --path , would be a limit that isn't there
			return usagef("--%s needs a value", o)
		}
		if p.has(o) && p.has(off) {
			return usagef("--%s and --%s can't be combined", o, off)
		}
	}
	switch sub {
	case "status", "list":
		if len(p.pos) > 0 || changes || p.has("test") {
			return usagef("holder %s takes only --json", sub)
		}
	case "move", "policy", "back":
		if len(p.pos) != 1 {
			return usagef("holder %s NAME", sub)
		}
		if sub != "move" && (p.has("json") || p.has("test")) || sub == "back" && changes {
			return usagef("holder %s NAME takes no such option", sub)
		}
	default:
		return usagef("holder: unknown subcommand %q (status, list, move, back, policy)", sub)
	}
	if runtime.GOOS != "darwin" && testHolderSocket() == "" {
		return errors.New("the key holder lives in the Mac app; on this system use the broker: ocluso broker")
	}
	switch sub {
	case "move", "policy":
		if err := a.refuseAgent("moving keys into the key holder"); err != nil {
			return err
		}
		if sub == "move" {
			return a.holderMove(p.pos[0], p)
		}
		return a.holderPolicy(p.pos[0], p)
	case "back":
		if err := a.refuseAgent("moving keys out of the key holder"); err != nil {
			return err
		}
		return a.holderBack(p.pos[0])
	}
	return a.holderShow(sub, p.has("json"))
}

func (a *App) holderShow(what string, asJSON bool) error {
	rep, err := holderClient().Call(keyholder.Request{Op: what})
	if err != nil {
		return err
	}
	if asJSON {
		if what == "status" {
			return json.NewEncoder(a.Stdout).Encode(rep.Status)
		}
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"keys": rep.Keys})
	}
	if what == "status" {
		s := rep.Status
		a.printf("The key holder is running (%s).\n  Keys: %d\n  Callers: %s\n  Keychain: %s\n", s.Version, s.Keys, s.Checks, s.Keychain)
		if s.Team == "" {
			a.printf("  This holder is not Developer ID signed: keys in it are tied to this one build.\n")
		}
		return nil
	}
	if len(rep.Keys) == 0 {
		a.printf("The key holder keeps no keys. Move one in: ocluso holder move NAME --host HOST\n")
		return nil
	}
	for _, k := range rep.Keys {
		switch {
		case k.Error != "":
			a.printf("%-28s can't be read: %s\n", k.Name, k.Error)
		case k.Kind == keyholder.KindSSH:
			a.printf("%-28s SSH key%s\n", k.Name, map[bool]string{true: ", Touch ID each signature"}[k.Touch])
		default:
			agents := "people only"
			if k.Policy.AgentAllowed {
				agents = "agents too"
			}
			limits := ""
			if len(k.Policy.Methods) > 0 {
				limits += "; only " + strings.Join(k.Policy.Methods, ", ")
			}
			if len(k.Policy.Paths) > 0 {
				limits += "; only under " + strings.Join(k.Policy.Paths, ", ")
			}
			if len(k.Raw) > 0 {
				agents += "; " + strings.Join(k.Raw, ", ") + " can have the key itself, with Touch ID each time"
			}
			a.printf("%-28s %s%s; %s\n", k.Name, strings.Join(k.Policy.Hosts, ", "), limits, agents)
		}
	}
	return nil
}

// policyFrom applies the options to tp.
func policyFrom(tp broker.TokenPolicy, p *args) (broker.TokenPolicy, *bool) {
	if hosts := p.multi("host"); len(hosts) > 0 {
		tp.Hosts = hosts
	}
	switch methods := p.multi("method"); {
	case len(methods) > 0:
		tp.Methods = methods
	case p.has("any-method"):
		tp.Methods = nil
	}
	switch paths := p.multi("path"); {
	case len(paths) > 0:
		tp.Paths = paths
	case p.has("any-path"):
		tp.Paths = nil
	}
	if h := p.str("header"); h != "" {
		tp.Scheme, tp.Header = broker.HeaderScheme, h
	}
	if u := p.str("git-user"); u != "" {
		tp.GitUser = u
	}
	switch {
	case p.has("agents"):
		tp.AgentAllowed = true
	case p.has("no-agents"):
		tp.AgentAllowed = false
	}
	var touch *bool
	switch {
	case p.has("touch-id"):
		on := true
		touch = &on
	case p.has("no-touch-id"):
		off := false
		touch = &off
	}
	return tp, touch
}

// holderMoved is `holder move --json`.
type holderMoved struct {
	Name  string            `json:"name"`
	Moved bool              `json:"moved"`           // this command moved it: into the holder, and out of where it was
	Held  bool              `json:"held"`            // the holder has it now. Without moved: it had it before, or a copy is left behind (see error)
	Hosts []string          `json:"hosts,omitempty"` // where it may go
	Raw   []string          `json:"raw,omitempty"`   // tools that may have the key itself, with Touch ID each time
	Test  *keyholder.Tested `json:"test,omitempty"`  // with --test, once the holder was asked
	Error string            `json:"error,omitempty"` // why it was not moved
}

// rawFrom is what the options say about tools that need the key itself: nil,
// nothing.
func rawFrom(p *args) *[]string {
	switch {
	case p.has("raw"):
		tools := p.multi("raw")
		return &tools
	case p.has("no-raw"):
		return &[]string{}
	}
	return nil
}

func (a *App) holderMove(name string, p *args) error {
	m := holderMoved{Name: name}
	err := a.holderMoveIn(&m, p)
	if !p.has("json") {
		return err
	}
	if err != nil {
		m.Error = err.Error()
	}
	if jerr := json.NewEncoder(a.Stdout).Encode(m); jerr != nil {
		return jerr
	}
	return err
}

func (a *App) holderMoveIn(m *holderMoved, p *args) error {
	name := m.Name
	say := a.printf
	if p.has("json") {
		say = func(string, ...any) {}
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(name)
	if t == nil {
		return noToken(f, name)
	}
	if p.has("test") && p.str("test") == "" {
		return usagef("--test needs an address: --test https://api.example.com/me")
	}
	switch {
	case t.Store == holderStore:
		m.Held = true
		if p.has("test") {
			return fmt.Errorf("%s is in the key holder already, so nothing was tested", name)
		}
		say("%s is in the key holder already. To change where it may go: ocluso holder policy %s --host HOST\n", name, name)
		return nil
	case t.From != "":
		return fmt.Errorf("%s is kept in %s, and ocluso has only a reference to it. Add the key itself first: ocluso add %s", name, storeLabel(t.Store), name)
	case isTouch(t):
		return fmt.Errorf("%s is kept behind Touch ID. Move it back to the keychain first (ocluso edit %s --no-touch-id), then into the holder", name, name)
	}
	tp, touch := policyFrom(broker.TokenPolicy{}, p)
	req := keyholder.Request{Op: "put", Name: name, Kind: keyholder.KindToken, Policy: &tp, Touch: touch, Raw: rawFrom(p), Test: p.str("test")}
	if t.SSH() {
		if len(tp.Hosts) > 0 || len(tp.Methods) > 0 || len(tp.Paths) > 0 || tp.Header != "" || tp.GitUser != "" {
			return usagef("an SSH key takes no --host, --method, --path, --header or --git-user: ssh and git ask ocluso's SSH agent, which asks the holder to sign")
		}
		if p.has("raw") {
			return usagef("an SSH key is never handed out, so it takes no --raw")
		}
		if p.has("test") {
			return usagef("--test sends a request, so it is for tokens, not for an SSH key")
		}
		k, err := a.openBox(t, t.KeyFile.Box)
		if err != nil {
			return err
		}
		req.Kind, req.Value = keyholder.KindSSH, string(k.Sign)
		clear(k.Sign)
		clear(k.File)
	} else {
		if len(tp.Hosts) == 0 {
			return usagef("say where %s may be sent: ocluso holder move %s --host api.example.com (repeat --host for more)", name, name)
		}
		kr, err := a.keyring()
		if err != nil {
			return err
		}
		if req.Value, err = kr.Fetch(name); err != nil {
			return err
		}
	}
	rep, err := holderClient().Call(req)
	m.Test = rep.Test
	if err != nil {
		if rep.Test != nil && !rep.Test.OK {
			return fmt.Errorf("%s. It is still in %s", printable(err.Error()), storeLabel(t.RealStore()))
		}
		return err
	}
	req.Value = ""
	if !holderClient().Has(name) {
		return fmt.Errorf("the key holder took %s but doesn't list it; it is still in %s", name, storeLabel(t.RealStore()))
	}
	m.Held, m.Hosts, m.Raw = true, tp.Hosts, p.multi("raw")
	// Out of the old place, or it was copied, not moved.
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	if err := kr.Delete(name); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("%s is in the key holder now, but the old copy in %s is still there (%v): run this again to finish", name, storeLabel(t.RealStore()), err)
	}
	if t.KeyFile != nil && t.KeyFile.Box != "" {
		os.Remove(boxPath(t.KeyFile.Box))
	}
	if err := a.update(func(f *store.File) error {
		if t := f.Get(name); t != nil {
			t.Store = holderStore
		}
		a.syncShims(f)
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{name}, Result: "moved into the key holder"})
	m.Moved = true
	if m.Test != nil {
		say("Tested: %s %s answered HTTP %d.\n", m.Test.Method, m.Test.URL, m.Test.Status)
	}
	if t.SSH() {
		say("Moved %s into the key holder. ocluso's SSH agent signs with it there; the key file is gone from this Mac's disk.\n", name)
	} else {
		say("Moved %s into the key holder. It may go to %s only. Other programs can't read it from the keychain any more.\n", name, strings.Join(tp.Hosts, ", "))
		if len(m.Raw) > 0 {
			say("%s can have the key itself, with Touch ID each time. That is weaker than Sealed, and its level says so.\n", strings.Join(m.Raw, ", "))
		}
	}
	return nil
}

// heldRaw is, for each key in the holder, the tools that may have the key
// itself.
func heldRaw() (map[string][]string, error) {
	rep, err := holderClient().Call(keyholder.Request{Op: "list"})
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, k := range rep.Keys {
		if len(k.Raw) > 0 {
			out[k.Name] = k.Raw
		}
	}
	return out, nil
}

// holderRaw asks the holder for t itself, for cmd: a tool the person allowed
// for this key (holder policy --raw). The holder asks for Touch ID, each time.
// ok is false if cmd is not such a tool.
func (a *App) holderRaw(t *store.Token, cmd string) (value string, ok bool, _ error) {
	tool := filepath.Base(cmd)
	if cmd == "" {
		return "", false, nil
	}
	raw, err := heldRaw()
	if err != nil {
		return "", false, fmt.Errorf("%w. (The key holder could not be asked whether %s may have it: %v)", rawRefused(t, cmd, "holder"), tool, err)
	}
	if !contains(raw[t.Name], tool) {
		return "", false, nil
	}
	if a.declinedNow() {
		return "", true, fmt.Errorf("%s was not used: it needs Touch ID, and the user declined a moment ago. Don't retry; ask them first", t.Name)
	}
	if err := a.allow(t.Name); err != nil {
		return "", true, err
	}
	if a.starts == "" || filepath.Base(a.starts) != tool {
		return "", true, fmt.Errorf("%s was not given to %s: ocluso can't tell which program would get it. Run it with ocluso run, or by its name", t.Name, tool)
	}
	line, _, cut := a.promptParts(340)
	if f, isFile := a.Stderr.(*os.File); isFile && term.IsTerminal(int(f.Fd())) {
		a.eprintf("ocluso: waiting for Touch ID or your password (%s, for %s)…\n", t.Name, tool)
	}
	rep, err := holderClient().Call(keyholder.Request{Op: "raw", Name: t.Name, Tool: tool, Program: a.starts, Command: line, Folder: a.workDir(), Cut: cut})
	if err != nil {
		if rep.Declined {
			a.noteDeclined()
		}
		return "", true, fmt.Errorf("%s was not given to %s: %w", t.Name, tool, err)
	}
	if rep.Value == "" {
		return "", true, fmt.Errorf("%s was not given to %s: the key holder gave no key", t.Name, tool)
	}
	a.pin = a.starts // what the person saw is what gets it, whatever PATH finds by then
	return rep.Value, true, nil
}

func (a *App) holderPolicy(name string, p *args) error {
	rep, err := holderClient().Call(keyholder.Request{Op: "list"})
	if err != nil {
		return err
	}
	for _, k := range rep.Keys {
		if k.Name != name {
			continue
		}
		tp, touch := policyFrom(k.Policy, p)
		if _, err := holderClient().Call(keyholder.Request{Op: "policy", Name: name, Policy: &tp, Touch: touch, Raw: rawFrom(p)}); err != nil {
			return err
		}
		a.printf("Changed what %s may do in the key holder.\n", name)
		return nil
	}
	return fmt.Errorf("the key holder keeps no key called %s", name)
}

func (a *App) holderBack(name string) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(name)
	if t == nil {
		return noToken(f, name)
	}
	if t.Store != holderStore {
		return fmt.Errorf("%s is not in the key holder", name)
	}
	if t.SSH() {
		return fmt.Errorf("an SSH key stays in the key holder: its file is gone. To stop using it: ocluso remove %s", name)
	}
	// The holder writes where ocluso keeps keys by default.
	if config.KeychainService() != "ocluso" {
		return errors.New("the key holder puts keys back under the keychain service \"ocluso\"; unset OCLUSO_SERVICE first")
	}
	if keyring.PlatformDefault() != "macos-keychain" && testHolderSocket() == "" {
		return errors.New("the key holder puts keys back in the macOS keychain; unset OCLUSO_KEYRING first")
	}
	if _, err := holderClient().Call(keyholder.Request{Op: "back", Name: name}); err != nil {
		return err
	}
	if err := a.update(func(f *store.File) error {
		if t := f.Get(name); t != nil {
			t.Store = "" // the login keychain, where the holder wrote it
		}
		a.syncShims(f)
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{name}, Result: "moved back from the key holder"})
	a.printf("Moved %s back to your login keychain. Shims hand it to commands again, and other programs can read it there.\n", name)
	return nil
}

//go:build darwin && cgo

// Command ocluso-holder is ocluso's key holder: it ships inside Ocluso.app,
// signed with hardened runtime, and keeps keys in a keychain file whose items
// trust only it. See internal/holder and docs/HOLDER.md.
//
// It has no command that prints, copies or hands out a value. Any program can
// start this binary, so everything it does is behind the caller check, and
// what it does with a key is limited by the key's own policy, which only
// Touch ID can change.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/decoy"
	"github.com/DeeAjayi/ocluso/internal/holder"
	"github.com/DeeAjayi/ocluso/internal/holder/mac"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

var version = "dev"

// The item in the login keychain that keeps the holder keychain's password.
// The holder creates it, so it trusts the holder alone.
const (
	pwService = "ocluso-holder-keychain"
	pwAccount = "password"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ocluso-holder:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("ocluso-holder", flag.ContinueOnError)
	// For tests: a throwaway folder and keychains. Pointing the holder at
	// other files gives it other files' keys, never a way to the real ones'.
	dir := fs.String("dir", "", "the holder's folder (default ~/Library/Application Support/ocluso-holder)")
	login := fs.String("login", "", "the keychain that keeps the holder keychain's password (default: the login keychain)")
	exportTo := fs.String("export-keychain", "", "for tests: where \"back\" writes, as PATH:PASSWORD-FILE (default: the login keychain, as ocluso keeps keys)")
	showVersion := fs.Bool("version", false, "print the version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println("ocluso-holder", version)
		return nil
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected %q: the holder takes no commands", fs.Arg(0))
	}
	mac.NoPrompts()

	home, err := mac.Home()
	if err != nil {
		return err
	}
	audit.SetPath(logFile(home, *dir, os.Getenv))
	if *dir == "" {
		*dir = holder.Dir(home)
	}
	if *login == "" {
		*login = filepath.Join(home, "Library", "Keychains", "login.keychain-db")
	}
	team, _, err := mac.Self()
	if err != nil {
		return fmt.Errorf("can't read its own signature: %w", err)
	}

	kc, err := openKeychain(filepath.Join(*dir, "holder.keychain-db"), *login)
	if err != nil {
		return err
	}
	defer kc.Close()
	store := &keychainStore{kc: kc}

	export, err := exporter(*exportTo)
	if err != nil {
		return err
	}

	check := func(c *net.UnixConn) (int, error) {
		pid, uid, err := agent.Peer(c)
		if err != nil {
			return pid, err
		}
		if uid != os.Getuid() {
			return pid, fmt.Errorf("another user (%d)", uid)
		}
		if team == "" {
			return pid, nil // ad hoc: no team to compare with, as the Touch ID helper
		}
		return mac.PeerSatisfies(c, mac.Callers(team))
	}
	checks := "same user, and ocluso's CLI or app signed by team " + team
	if team == "" {
		checks = "same user only: this holder is not Developer ID signed, so it can't check signatures"
	}

	gw := &gateway{store: store, path: filepath.Join(*dir, "gateway.sock"), check: check}
	srv := &holder.Server{
		Store:   store,
		Check:   check,
		Actor:   func(pid int) string { name, _ := agent.Of(pid); return name },
		Confirm: confirm,
		Export:  export,
		Log:     logEntry,
		Info: holder.Status{
			Version:  version,
			Team:     team,
			Checks:   checks,
			Keychain: kc.Path(),
			Gateway:  gw.path,
		},
	}
	ln, err := holder.Listen(filepath.Join(*dir, "holder.sock"))
	if err != nil {
		return err
	}
	gw.start()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-sigs; gw.stop(); srv.Close() }()
	fmt.Fprintf(os.Stderr, "ocluso-holder %s: %s; %s\n", version, kc.Path(), checks)
	return srv.Serve(ln)
}

// logFile is ocluso's log, where the holder writes too: the one the app that
// starts it uses. A holder with a folder of its own (tests) keeps out of the
// user's log unless $OCLUSO_HOME names another.
func logFile(home, dir string, getenv func(string) string) string {
	if dir != "" && getenv("OCLUSO_HOME") == "" {
		return filepath.Join(dir, "audit.log")
	}
	return filepath.Join(config.DirFor(func(k string) string {
		if k == "HOME" {
			return home
		}
		return getenv(k)
	}), "audit.log")
}

// logEntry writes to ocluso's log, saying who asked, not who started the holder.
func logEntry(e audit.Entry) {
	if e.Cwd == "" {
		e.Cwd = "/"
	}
	if e.Parent == "" && e.PID > 0 {
		exe, _ := agent.Program(e.PID)
		e.Parent = fmt.Sprintf("[%d]", e.PID)
		if exe != "" {
			e.Parent = filepath.Base(exe) + e.Parent
		}
	}
	if e.Session == "" && e.Actor != "human" && e.PID > 0 {
		e.Session = audit.SessionFrom(func(k string) string { return agent.EnvOf(e.PID, k) })
	}
	if m := decoy.Known(); !m.Empty() { // as the CLI: a decoy in the log would tell which values are decoys
		e.Command, e.Result = m.Mask(e.Command), m.Mask(e.Result)
	}
	audit.Log(e)
}

// openKeychain opens the holder's keychain, making it and its password the
// first time. The password is 32 random bytes kept in an item of the login
// keychain that only the holder may read: with it and a copy of the file,
// anyone could read every key offline.
func openKeychain(path, loginPath string) (*mac.Keychain, error) {
	login, err := mac.Open(loginPath, nil)
	if err != nil {
		return nil, err
	}
	defer login.Close()
	pw, err := login.Get(pwService, pwAccount)
	switch {
	case errors.Is(err, mac.ErrNotFound):
		if _, serr := os.Stat(path); serr == nil {
			return nil, fmt.Errorf("%s is there but its password is not in %s; move the file away to start again (its keys are lost)", path, loginPath)
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		pw = []byte(hex.EncodeToString(raw))
		if err := login.Add(pwService, pwAccount, "ocluso key holder", pw); err != nil {
			return nil, fmt.Errorf("could not keep the holder keychain's password: %w", err)
		}
	case err != nil:
		return nil, fmt.Errorf("can't read the holder keychain's password (%w). If this holder was rebuilt without ocluso's signature, it is not the program that made it", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return mac.Create(path, pw)
	}
	return mac.Open(path, pw)
}

// keychainStore keeps holder items in the holder's keychain.
type keychainStore struct{ kc *mac.Keychain }

func (s *keychainStore) Get(name string) (holder.Item, error) {
	b, err := s.kc.Get(holder.Service, name)
	if errors.Is(err, mac.ErrNotFound) {
		return holder.Item{}, holder.ErrNotFound
	}
	if err != nil {
		return holder.Item{}, err
	}
	return holder.DecodeItem(b)
}

func (s *keychainStore) Add(name string, it holder.Item) error {
	b, err := it.Encode()
	if err != nil {
		return err
	}
	return s.kc.Add(holder.Service, name, "ocluso holder: "+name, b)
}

func (s *keychainStore) Update(name string, it holder.Item) error {
	b, err := it.Encode()
	if err != nil {
		return err
	}
	err = s.kc.Update(holder.Service, name, b)
	if errors.Is(err, mac.ErrNotFound) {
		return holder.ErrNotFound
	}
	return err
}

func (s *keychainStore) Delete(name string) error {
	err := s.kc.Delete(holder.Service, name)
	if errors.Is(err, mac.ErrNotFound) {
		return holder.ErrNotFound
	}
	return err
}

func (s *keychainStore) Names() ([]string, error) { return s.kc.Accounts(holder.Service) }

// exporter is where "back" writes: the login keychain, through
// /usr/bin/security with the value on stdin, exactly as ocluso's CLI stores
// keys (internal/keyring), so the CLI finds it there afterwards.
func exporter(spec string) (func(name, value string) error, error) {
	var b keyring.Backend
	var err error
	if spec == "" {
		b, err = keyring.OpenNamed("macos-keychain", "ocluso", "")
	} else {
		path, pwFile, ok := strings.Cut(spec, ":")
		if !ok {
			return nil, errors.New("--export-keychain takes PATH:PASSWORD-FILE")
		}
		pw, rerr := os.ReadFile(pwFile)
		if rerr != nil {
			return nil, rerr
		}
		b, err = keyring.OpenDaemonKeychain("ocluso", path, strings.TrimSpace(string(pw)))
	}
	if err != nil {
		return nil, err
	}
	return func(name, value string) error {
		if _, err := b.Get(name); err == nil {
			return fmt.Errorf("the login keychain already has a key called %s; remove or rename it first", name)
		}
		return b.Set(name, value)
	}, nil
}

// confirm asks in ocluso's Touch ID window. The helper answers the holder
// only when both are signed by the same team.
func confirm(pid int, q holder.Question) error {
	exe, _ := agent.Program(pid)
	a := askOf(exe, q)
	if a.From = pid; pid <= 0 {
		a.From = -1 // unknown: no app is shown, rather than the holder's own
	}
	_, _, _, err := (&touchid.Backend{}).OpenAll(nil, "key holder", q.What, a)
	return err
}

// askOf is what the window says. exe is the program that asked the holder.
func askOf(exe string, q holder.Question) *touchid.Ask {
	who := "A program"
	if exe != "" {
		who = filepath.Base(exe)
	}
	if q.Key == "" {
		return &touchid.Ask{Who: who, Title: who + " wants to " + q.What}
	}
	if q.Actor != "" {
		name := agent.Labels[q.Actor]
		if name == "" {
			name = "An AI agent calling itself “" + q.Actor + "”"
		}
		if who != "ocluso" { // only a holder without a Team ID lets another program get here
			name += ", through " + who + ","
		}
		who = name
	}
	return &touchid.Ask{Who: who, Keys: []string{q.Key}, Itself: true, Program: q.Tool, Path: q.Program, Command: q.Command, Folder: q.Folder, Cut: q.Cut}
}

// gateway serves internal/broker's protocol for the tokens in the holder:
// one broker.Daemon that finds each token's policy in the holder's keychain
// per request (Lookup), and checks callers as holder.sock does (Check).
type gateway struct {
	store *keychainStore
	path  string
	check func(*net.UnixConn) (int, error)
	d     *broker.Daemon
}

func (g *gateway) start() {
	d := broker.New(tokens{g.store}, &broker.Policy{Tokens: map[string]broker.TokenPolicy{}}, os.Getuid())
	d.Lookup = func(name string) (broker.TokenPolicy, bool) {
		it, err := g.store.Get(name)
		if err != nil || it.Kind != holder.KindToken {
			return broker.TokenPolicy{}, false
		}
		return it.Policy, true
	}
	d.Names = func() []string { n, _ := g.store.Names(); return n }
	d.Check = func(c *net.UnixConn, _ int) error { _, err := g.check(c); return err }
	d.Log(func(e audit.Entry) { logEntry(holder.GatewayEntry(e)) })
	g.d = d
	go func() {
		if err := d.Serve(g.path); err != nil {
			fmt.Fprintln(os.Stderr, "ocluso-holder: gateway:", err)
		}
	}()
}

func (g *gateway) stop() {
	if g.d != nil {
		g.d.Close()
	}
}

// tokens gives the broker's daemon the values of held tokens, and nothing
// else: it can't store or delete.
type tokens struct{ s *keychainStore }

func (t tokens) Get(name string) (string, error) {
	it, err := t.s.Get(name)
	if errors.Is(err, holder.ErrNotFound) || (err == nil && it.Kind != holder.KindToken) {
		return "", keyring.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return it.Value, nil
}
func (tokens) Set(string, string) error { return errors.New("the gateway doesn't store keys") }
func (tokens) Delete(string) error      { return errors.New("the gateway doesn't delete keys") }
func (tokens) Description() string      { return "ocluso key holder" }

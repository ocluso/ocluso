package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/term"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/config"
	keyholder "github.com/DeeAjayi/ocluso/internal/holder"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/policy"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// cmdBroker is the credential broker (see docs/BROKER.md): a daemon that holds
// values and performs HTTP and git requests on a caller's behalf, pinned to a
// per-token host allowlist, so the value never enters the caller's process.
//
//   - serve runs the daemon. By default it uses the login keychain and runs as
//     you; with --keychain and --owner it runs as a separate user.
//   - http and git open a gateway and keep it open until Ctrl-C.
//   - install/uninstall/migrate print reviewable scripts for the separate-user
//     setup. ocluso never performs the privileged steps itself: creating a
//     user, a keychain and a LaunchDaemon are changes the person makes.
//
// Human-only on the command line; agents talk to the socket directly.
func (a *App) cmdBroker(in []string) error {
	if err := a.refuseOrLoosen(len(in) > 0 && (in[0] == "raw" || in[0] == "uninstall"), "broker"); err != nil {
		return err
	}
	if len(in) == 0 {
		return usagef("broker status | serve | check [FILE] | http TOKEN HOST | git TOKEN HOST | gh TOKEN [HOST] | raw NAME on|off | install | update | uninstall | migrate")
	}
	sub, rest := in[0], in[1:]
	switch sub {
	case "serve":
		return a.brokerServe(rest)
	case "check":
		return a.brokerCheck(rest)
	case "raw":
		return a.brokerRaw(rest)
	case "http", "git", "gh":
		return a.brokerOpen(sub, rest)
	case "status":
		return a.brokerStatus(rest)
	case "install", "update", "uninstall", "migrate":
		return a.brokerInstall(sub, rest)
	case "setup":
		return a.brokerSetup(rest)
	case "export":
		return a.brokerExport(rest)
	case "teardown":
		return a.brokerTeardown(rest)
	case "handover":
		return a.brokerHandover(rest)
	case "restore":
		return a.brokerRestore(rest)
	default:
		return usagef("broker: unknown subcommand %q (status, serve, check, http, git, gh, raw, install, update, uninstall, migrate)", sub)
	}
}

func brokerSocket() string     { return filepath.Join(config.Dir(), "broker.sock") }
func brokerPolicyFile() string { return filepath.Join(config.Dir(), "broker.json") }

// brokerClientSocket is where http and git look for the daemon: the installed
// one if there is one, else the one this user runs. Only root can put a socket
// at the installed address, so a program running as the user can't stand in
// for it.
func brokerClientSocket() string {
	if fi, err := os.Lstat(broker.SystemSocket); err == nil && fi.Mode()&os.ModeSocket != 0 {
		return broker.SystemSocket
	}
	return brokerSocket()
}

// notedKeys tells the trail which keys the broker reads.
type notedKeys struct {
	keyring.Backend
	a *App
}

func (k notedKeys) Get(name string) (string, error) {
	v, err := k.Backend.Get(name)
	k.a.noteRead(name, v, true, err)
	return v, err
}

func (a *App) brokerServe(in []string) error {
	path, policyFile := brokerSocket(), brokerPolicyFile()
	owner := os.Getuid()
	var keychain, pwFile string
	for i := 0; i < len(in); i++ {
		switch in[i] {
		case "--socket":
			if i++; i >= len(in) {
				return usagef("--socket needs a path")
			}
			path = in[i]
		case "--policy":
			if i++; i >= len(in) {
				return usagef("--policy needs a path")
			}
			policyFile = in[i]
		case "--owner":
			if i++; i >= len(in) {
				return usagef("--owner needs a uid")
			}
			n, err := strconv.Atoi(in[i])
			if err != nil || n < 0 {
				return usagef("--owner: %q is not a uid", in[i])
			}
			owner = n
		case "--keychain":
			if i++; i >= len(in) {
				return usagef("--keychain needs a path")
			}
			keychain = in[i]
		case "--keychain-password-file":
			if i++; i >= len(in) {
				return usagef("--keychain-password-file needs a path")
			}
			pwFile = in[i]
		default:
			return usagef("broker serve [--socket PATH] [--policy FILE] [--owner UID] [--keychain PATH --keychain-password-file PATH]")
		}
	}
	if (keychain == "") != (pwFile == "") {
		return usagef("--keychain and --keychain-password-file go together")
	}

	kr, err := a.brokerKeyring(keychain, pwFile)
	if err != nil {
		return err
	}
	pol, err := broker.Load(policyFile)
	if err != nil {
		return err
	}
	for _, w := range pol.Warnings() {
		a.eprintf("broker policy: warning: %s\n", w)
	}
	// The daemon's own session is not its callers', and neither is its account.
	os.Unsetenv("CLAUDE_CODE_SESSION_ID")
	os.Unsetenv("CODEX_THREAD_ID")
	actingFor = owner
	if keychain != "" { // the user's list of keys is out of sight
		brokerHas = func(n string) bool { _, ok := pol.Tokens[n]; return ok }
	}
	a.noWindows = true
	d := broker.New(notedKeys{kr, a}, pol, owner)
	d.PolicyFile = policyFile
	d.Version = Version
	// Touch ID for keys that need a person: only from ocluso's own helper,
	// signed by this ocluso's team. Unsigned, there is nothing to compare.
	if team := keyholder.OwnTeam(); team != "" {
		d.Presence = func(_ *net.UnixConn, pid int) error { return keyholder.CheckTouchIDHelper(pid, team) }
	} else {
		d.NoPresence = "this ocluso is not signed with a Team ID (built from source, or signed ad hoc), so it can't tell ocluso's Touch ID helper from another program"
	}
	d.ReadPolicyNow()
	d.Log(func(e audit.Entry) {
		b := *a // sessions run at the same time
		b.addKeys(&e)
		audit.Log(e) // also to the log's receiver, if the daemon can see one
	})
	d.May = func(actor, token string) error {
		return a.brokerMay(actor, token, keychain != "", owner != os.Getuid())
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); d.Close() }()
	a.eprintf("broker listening at %s (owner uid %d, %d token(s) in policy %s)\n", path, owner, len(pol.Tokens), policyFile)
	if owner != os.Getuid() {
		if d.Presence != nil {
			a.eprintf("running as another user than uid %d: callers can't be told apart from agents, so tokens without agent_allowed need a person's Touch ID\n", owner)
		} else {
			a.eprintf("running as another user than uid %d: callers can't be told apart from agents, so only tokens with agent_allowed can be used (%s)\n", owner, d.NoPresence)
		}
	}
	return d.Serve(path)
}

// brokerCheck reads a policy as the broker would, and says what it would
// refuse and what reaches shared hosting. With no file: the installed broker's
// policy if there is one, else the one in your config folder. Exit 1 if the
// broker would not start with it.
func (a *App) brokerCheck(in []string) error {
	file := brokerPolicyFile()
	if _, err := os.Stat(broker.SystemPolicy); err == nil {
		file = broker.SystemPolicy
	}
	switch {
	case len(in) == 1 && !strings.HasPrefix(in[0], "-"):
		file = in[0]
	case len(in) > 0:
		return usagef("broker check [FILE]")
	}
	if _, err := os.Stat(file); err != nil {
		return fmt.Errorf("no broker policy at %s", file)
	}
	pol, err := broker.Load(file)
	if err != nil {
		return err
	}
	for _, w := range pol.Warnings() {
		a.printf("warning: %s\n", w)
	}
	a.printf("%s: %d token(s), the broker would start with it\n", file, len(pol.Tokens))
	return nil
}

// inLoginKeychain reports whether t's value is in the platform keychain
// that ocluso writes to by default: what the migrate script can read.
func inLoginKeychain(t *store.Token) bool {
	s := t.RealStore()
	return t.From == "" && (s == "" || s == keyring.PlatformDefault())
}

// notMovable says why the migrate script can't move t to the broker, or nil.
func notMovable(t *store.Token) error {
	n := t.Name
	switch {
	case t.Store == brokerStore:
		return fmt.Errorf("%s is with the broker already", n)
	case !inLoginKeychain(t):
		if t.From == "" {
			return fmt.Errorf("%s is not kept in your login keychain (it is in %s), so this script can't move it. Move it there first: ocluso migrate --to keychain %s", n, storeLabel(t.Store), n)
		}
		return fmt.Errorf("%s is not kept in your login keychain (it is in %s), so this script can't move it", n, storeLabel(t.Store))
	case t.Login != "" || t.ShortLived || t.AWSProfile != "" || t.KeyFile != nil || t.Kube != nil:
		return fmt.Errorf("%s is a login, a key file or makes short-lived keys, which the broker can't use", n)
	}
	return nil
}

// brokerHandover is the migrate script's last step for one key: once the
// installed broker says it holds NAME, the copy in the login keychain is
// removed and ocluso notes that the broker has it. From then on no program
// running as the user can read it, and commands reach it only through the
// broker. Human-only, like every broker command.
func (a *App) brokerHandover(in []string) error {
	if len(in) != 1 || strings.HasPrefix(in[0], "-") {
		return usagef("broker handover KEY")
	}
	name := in[0]
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(name)
	switch {
	case t == nil:
		return noToken(f, name)
	case t.Store == brokerStore:
		a.printf("%s is with the broker already.\n", name)
		return nil
	case !inLoginKeychain(t):
		return fmt.Errorf("%s is not in your login keychain, so there is nothing here to remove", name)
	}
	src := installedBroker()
	if src == nil {
		return errors.New("no broker is installed on this Mac (its socket is not at " + broker.SystemSocket + "); nothing was removed")
	}
	if _, err := src.src.List(); err != nil {
		return fmt.Errorf("the broker did not answer (%v); nothing was removed", err)
	}
	if _, ok := src.Holds(t); !ok {
		return fmt.Errorf("the broker doesn't hold %s, or its policy doesn't name it; your copy was kept", name)
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	b, err := kr.For(name)
	if err != nil {
		return err
	}
	if err := b.Delete(name); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("could not remove %s from your login keychain: %w", name, err)
	}
	before, _ := keyLevel(f, t)
	if err := a.update(func(f *store.File) error {
		x := f.Get(name)
		if x == nil {
			return noToken(f, name)
		}
		x.Store, x.VaultRaw = brokerStore, false
		if rank(x.Level) < rankVault {
			x.Level = store.LevelVault
		}
		a.syncShims(f)
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{name}, Command: cmdline(), Result: "moved to the broker; level " + before + " -> vault"})
	a.printf("%s is with the broker now, at Vault: removed from your login keychain.\n", name)
	return nil
}

// brokerRestore is the uninstall's step for one key: it reads the value on
// stdin, as it comes from the daemon's keychain, and puts it in the login
// keychain. Any key the daemon held can come back, also one ocluso has lost
// track of, and no value is ever replaced by another. Human-only.
func (a *App) brokerRestore(in []string) error {
	if len(in) != 1 || strings.HasPrefix(in[0], "-") {
		return usagef("broker restore KEY < value")
	}
	if a.stdinTTY() {
		return errors.New("broker restore reads the value from the uninstall script, not from a terminal; to put a key in by hand: ocluso add NAME")
	}
	name := in[0]
	if err := keyring.ValidateName(name); err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(a.Stdin, 1<<20))
	if err != nil {
		return err
	}
	value := strings.TrimSuffix(string(b), "\n")
	if value == "" {
		return fmt.Errorf("no value arrived for %s; nothing was changed", name)
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	if t := f.Get(name); t != nil && t.Store == brokerStore {
		return a.restoreMoved(kr, t, value)
	}
	// ocluso doesn't have it at the broker: its list was lost or is older, or
	// the key was copied there and never handed over. The login keychain can
	// hold a value ocluso doesn't list, so it is asked about every name, and a
	// name is used only if there is nothing under it or this very value.
	for as, n := name, 1; ; n++ {
		done, err := a.restoreAs(kr, name, as, value)
		if done || err != nil {
			return err
		}
		as = name + "_FROM_VAULT"
		if n > 1 {
			as += "_" + strconv.Itoa(n)
		}
	}
}

// restoreAs keeps value, name's in the Vault, under the name as. done is false,
// and nothing has changed, if as is taken by something else. If the keychain
// can't say what it holds, that is an error and nothing is written.
func (a *App) restoreAs(kr *keyring.Router, name, as, value string) (done bool, _ error) {
	if err := keyring.ValidateName(as); err != nil {
		return false, err
	}
	f, err := a.load()
	if err != nil {
		return false, err
	}
	listed := f.Get(as)
	if listed != nil && !inLoginKeychain(listed) {
		return false, nil
	}
	if listed == nil {
		kr.Assign(as, "")
	}
	// look says whether as is free, or holds this value already.
	look := func() (free, same bool, _ error) {
		have, err := kr.Get(as)
		switch {
		case errors.Is(err, keyring.ErrNotFound):
			return true, false, nil
		case err != nil:
			return false, false, fmt.Errorf("could not see whether your login keychain has another %s, so nothing was written: %w", as, err)
		}
		return false, have == value, nil
	}
	free, same, err := look()
	if err != nil || !free && !same {
		return false, err
	}
	if listed != nil && same {
		a.printf("%s is in your login keychain already, with the same value.\n", as)
		return true, nil
	}
	if listed == nil {
		// The name is taken on the list first, so that nobody else puts a value
		// there meanwhile. What the key was for isn't known any more: no agent
		// gets it until the person says so.
		taken := false
		if err := a.update(func(f *store.File) error {
			if taken = f.Get(as) != nil; !taken {
				f.Put(&store.Token{Name: as, Env: []string{store.DefaultEnvName(as)}, CreatedAt: a.Now().UTC(), AgentDenied: true, Note: "brought back from the Vault"})
			}
			return nil
		}); err != nil {
			return false, err
		}
		if taken { // added meanwhile: look at it afresh
			return a.restoreAs(kr, name, as, value)
		}
		giveUp := func() {
			_ = a.update(func(f *store.File) error { f.Remove(as); return nil })
		}
		if free, same, err = look(); err != nil || !free && !same {
			giveUp()
			return false, err
		}
		if !same {
			if err := kr.Set(as, value); err != nil {
				giveUp()
				return false, fmt.Errorf("could not put %s in your login keychain: %w", as, err)
			}
		}
	} else if err := kr.Set(as, value); err != nil { // listed, and its value was gone: this is it
		return false, fmt.Errorf("could not put %s back in your login keychain: %w", as, err)
	}
	a.audit(audit.Entry{Event: "add", Via: "cli", Tokens: []string{as}, Command: cmdline(), Result: "brought back from the broker; ocluso no longer had it there"})
	switch {
	case as != name:
		a.printf("There is another value for %s here, so the Vault's is kept as %s, off-limits to AI agents.\n", name, as)
	case listed != nil:
		a.printf("%s is back in your login keychain.\n", as)
	default:
		a.printf("%s is back in your login keychain. ocluso had lost track of it, so it is off-limits to AI agents until you change that: ocluso edit %s\n", as, as)
	}
	return true, nil
}

func (a *App) restoreMoved(kr *keyring.Router, t *store.Token, value string) error {
	name := t.Name
	kr.Assign(name, "")
	if err := kr.Set(name, value); err != nil {
		kr.Assign(name, brokerStore)
		return fmt.Errorf("could not put %s back in your login keychain: %w", name, err)
	}
	if err := a.update(func(f *store.File) error {
		x := f.Get(name)
		if x == nil {
			return noToken(f, name)
		}
		x.Store = ""
		a.syncShims(f)
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{name}, Command: cmdline(), Result: "brought back from the broker"})
	a.printf("%s is back in your login keychain. Its level is still %s: ocluso level %s\n", name, store.LevelTitle(t.Level), name)
	return nil
}

// brokerRaw says whether tools that need the key itself may have NAME while
// it is at Vault (SECURITY_LEVELS.md, decision 4): refused unless allowed per
// key. Allowing it lowers what those tools get to Ask, so it takes Touch ID,
// and the key page marks the key weaker. It works only while a copy of the
// key is still here: one that moved to the broker is never handed out.
func (a *App) brokerRaw(in []string) error {
	if len(in) != 2 || (in[1] != "on" && in[1] != "off") {
		return usagef("broker raw NAME on|off")
	}
	name, on := in[0], in[1] == "on"
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(name)
	if t == nil {
		return noToken(f, name)
	}
	if t.VaultRaw == on {
		a.printf("%s: tools that need the key itself are %s at Vault already.\n", name, map[bool]string{true: "allowed", false: "refused"}[on])
		return nil
	}
	if on {
		if t.Store == brokerStore {
			return fmt.Errorf("%s has moved to the broker, which never hands the key itself out, so there is no copy here to allow. Use a tool the broker can serve (gh, git, an AI SDK); moved keys come back to this Mac only with ocluso broker uninstall", name)
		}
		if err := a.confirmLower(name+" for tools that need the key itself", store.LevelVault, store.LevelAsk); err != nil {
			return err
		}
	}
	if err := a.update(func(f *store.File) error {
		x := f.Get(name)
		if x == nil {
			return noToken(f, name)
		}
		x.VaultRaw = on
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{name}, Command: cmdline(), Result: fmt.Sprintf("raw key at vault: %v", on)})
	if on {
		a.printf("%s: at Vault, tools that need the key itself now get it from here, with Touch ID. That is weaker than Vault, and its page says so.\n", name)
	} else {
		a.printf("%s: at Vault, tools that need the key itself are refused again.\n", name)
	}
	return nil
}

// brokerMay applies the rules every other way to a key has: the broker's own
// policy file can narrow them, never widen them. apart: the daemon has a
// keychain of its own and can't see the user's settings, only the company's.
// other: it runs as another user than its callers.
func (a *App) brokerMay(actor, token string, apart, other bool) error {
	if err := policyBroken(); err != nil {
		return err
	}
	t := &store.Token{Name: token}
	if !apart {
		f, err := a.load()
		if err != nil {
			return errors.New("the settings of your keys can't be read")
		}
		if t = f.Get(token); t == nil {
			return fmt.Errorf("no value stored for %q", token)
		}
		if err := notPlain(t); err != nil {
			return err
		}
		if t.Login != "" || t.ShortLived || t.AWSProfile != "" {
			return fmt.Errorf("%s is a login or makes short-lived keys, which the broker can't use", token)
		}
	}
	x := *a
	x.kr, x.Stderr, x.parent, x.byParent = nil, io.Discard, nil, false
	x.Agent, x.AgentName, x.askFor = actor != "human", actor, "a broker session"
	if why := x.barred(t); why != "" {
		return fmt.Errorf("%s is %s", token, why)
	}
	// The question names the user and the device, and here both would be the
	// daemon's: people could then say yes to their own laptop.
	if pol, _ := policy.Current(); (apart || other) && x.needsApproval(token) {
		return fmt.Errorf("%s was not used: an AI agent may use it only after a person approved it, and a broker that runs apart from you can't ask for that%s", token, pol.Ask())
	}
	x.use = keyUse{via: "broker", by: time.Now().Add(approveBroker), given: &approvals{}}
	return x.allow(token)
}

// brokerKeyring is the dedicated daemon keychain when --keychain is given
// (the daemon runs as its own user), else the user's normal store.
func (a *App) brokerKeyring(keychain, pwFile string) (keyring.Backend, error) {
	if keychain == "" {
		return a.keyring()
	}
	pw, err := os.ReadFile(pwFile)
	if err != nil {
		return nil, err
	}
	return keyring.OpenDaemonKeychain(config.KeychainService(), keychain, strings.TrimSpace(string(pw)))
}

// brokerOpen asks the daemon for an HTTP or git gateway and holds it open.
func (a *App) brokerOpen(op string, in []string) error {
	socket := brokerClientSocket()
	var args []string
	for i := 0; i < len(in); i++ {
		if in[i] == "--socket" {
			if i++; i >= len(in) {
				return usagef("--socket needs a path")
			}
			socket = in[i]
			continue
		}
		args = append(args, in[i])
	}
	if op == "gh" && len(args) == 1 {
		args = append(args, "api.github.com")
	}
	if len(args) != 2 || strings.HasPrefix(args[0], "-") || strings.HasPrefix(args[1], "-") {
		if op == "gh" {
			return usagef("broker gh [--socket PATH] TOKEN [HOST]")
		}
		return usagef("broker %s [--socket PATH] TOKEN HOST", op)
	}
	token, host := args[0], args[1]
	src := broker.Source{Name: "broker", Socket: socket, Ask: func(id string) error { return touchid.BrokerPresence(socket, id) }}
	rep, sess, err := src.Open(broker.Request{Op: op, Token: token, Host: host})
	if err != nil {
		if rep.Error == "" { // the daemon never answered
			return fmt.Errorf("ocluso: no broker answered at %s (%v). Start one with: ocluso broker serve", socket, err)
		}
		return err
	}
	defer sess.Close()
	switch op {
	case "gh":
		dir, err := os.MkdirTemp("", "ocluso-gh-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		env, err := broker.GHEnv(rep.Socket, rep.StandIn, broker.GHConfigDir(os.Getenv), dir)
		if err != nil {
			return err
		}
		// The stand-in is worth nothing without the socket, which answers only you.
		a.printf("env -u GITHUB_TOKEN GH_CONFIG_DIR=%s GH_TOKEN=%s GH_TELEMETRY=0 gh <command>\n", shellQuote(env["GH_CONFIG_DIR"]), env["GH_TOKEN"])
	case "git":
		// Run git so the credential is attached by the broker, never seen by git.
		// rep.Header is "insteadOf https://<host>/", with the host as the broker reads it.
		a.printf("git -c url.%s.%s <command>\n", rep.BaseURL, strings.Replace(rep.Header, " ", "=", 1))
	default:
		// The stand-in is a random placeholder, not the key: safe to print.
		a.printf("base_url  %s\nheader    %s\nscheme    %s\nstand-in  %s\n", rep.BaseURL, rep.Header, rep.Scheme, rep.StandIn)
	}
	a.eprintf("%s gateway open for %s -> %s; Ctrl-C to close\n", op, token, host)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

// brokerStatus says whether a broker is installed, which ocluso it runs and
// which keys it holds. It reads nothing but the broker's answer to "list",
// the policy file (anyone may read it) and ocluso's own list of keys.
// --json is for the app; its field names are kept stable.
func (a *App) brokerStatus(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) != 0 {
		return usagef("broker status [--json]")
	}
	st := a.brokerReport()
	st.KeychainWatch = a.keychainWatchReport()
	if p.has("json") {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(st)
	}
	switch {
	case !st.Installed:
		a.printf("No broker (the Vault) is installed on this Mac (no socket at %s). To set one up: %s\n", st.Socket, st.Fix)
		if st.KeychainWatch.Installed {
			a.printf("%s\n", watchLine(st.KeychainWatch))
		}
		return nil
	case !st.Answering:
		if st.KeychainWatch.Installed {
			a.eprintf("%s\n", watchLine(st.KeychainWatch))
		}
		return fmt.Errorf("a broker is installed (%s) but did not answer: %s. %s", st.Socket, st.Error, st.Fix)
	}
	a.printf("Broker: installed, running as %s, socket %s\n", st.Account, st.Socket)
	a.printf("%s\n", watchLine(st.KeychainWatch))
	if note := staleBroker(st.Version); note != "" {
		a.printf("ocluso: %s (%s)\n", st.Version, note)
	} else {
		a.printf("ocluso: %s, the same as this one\n", st.Version)
	}
	if !st.TouchID {
		a.printf("Touch ID: can't ask (%s), so keys for people only are refused\n", st.NoTouchID)
	}
	for _, w := range st.Warnings {
		a.printf("Warning: %s\n", w)
	}
	if len(st.Keys) == 0 {
		a.printf("Keys: none in its policy (%s)\n", st.Policy)
		return nil
	}
	a.printf("Keys:\n")
	for _, k := range st.Keys {
		state := "held"
		switch {
		case !k.InPolicy:
			state = "moved to the broker, but its policy no longer names it: add it back (sudo nano " + st.Policy + ")"
		case !k.Stored:
			state = "named in the policy, not moved: ocluso broker migrate " + k.Name
		case k.RequirePresence:
			state += ", Touch ID before each use"
		}
		a.printf("  %-24s %s\n", k.Name, state)
	}
	return nil
}

// brokerStatusReport is what `ocluso broker status` reports. Installed: the socket
// or the LaunchDaemon is there. Answering: the broker said what it holds.
// Fix is the one command that moves things on, when there is one.
type brokerStatusReport struct {
	Installed     bool             `json:"installed"`
	Answering     bool             `json:"answering"`
	Error         string           `json:"error,omitempty"`
	Account       string           `json:"account"`
	Socket        string           `json:"socket"`
	Policy        string           `json:"policy"`
	Version       string           `json:"version,omitempty"` // the ocluso the broker runs
	OclusoVersion string           `json:"ocluso_version"`    // this one
	UpToDate      bool             `json:"up_to_date"`
	TouchID       bool             `json:"touch_id"`
	NoTouchID     string           `json:"no_touch_id,omitempty"`
	Warnings      []string         `json:"warnings,omitempty"` // policy entries over shared hosting
	Keys          []brokerKeyState `json:"keys"`
	Fix           string           `json:"fix,omitempty"`
	// KeychainWatch is the root side's watch for keychain tools, which the
	// Vault's install adds with --keychain-watch (docs/KEYCHAIN_WATCH.md).
	KeychainWatch keychainWatchReport `json:"keychain_watch"`
}

// watchLine is the keychain watch in one line, for broker status.
func watchLine(w keychainWatchReport) string {
	switch {
	case !w.Installed:
		return "Keychain watch: not installed (" + w.Fix + ")"
	case w.On:
		s := "Keychain watch: on since " + w.Since.Local().Format("2 Jan 15:04") + ", " + plural(int(w.Reads), "read") + " found"
		if w.Warning != "" {
			s += ". Warning: " + w.Warning
		}
		return s
	}
	s := "Keychain watch off: " + w.Reason
	if w.Fix != "" {
		s += ". " + w.Fix
	}
	return s
}

// brokerKeyState is one key: what the policy lets it reach, whether the
// broker holds a value, and whether ocluso has it as moved to the broker.
// Never a value.
type brokerKeyState struct {
	Name            string   `json:"name"`
	Hosts           []string `json:"hosts"`
	Methods         []string `json:"methods,omitempty"`
	Paths           []string `json:"paths,omitempty"`
	AgentAllowed    bool     `json:"agent_allowed"`
	RequirePresence bool     `json:"require_presence"`
	InPolicy        bool     `json:"in_policy"`
	Stored          bool     `json:"stored"`
	Moved           bool     `json:"moved"`
}

// vaultApp is the Ocluso.app that can set up the Vault itself, or "": one
// signed with the installer that macOS asks the admin password for.
var vaultApp = func() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	for _, app := range []string{"/Applications/Ocluso.app", filepath.Join(config.Home(), "Applications", "Ocluso.app")} {
		if fi, err := os.Stat(filepath.Join(app, "Contents", "Library", "LaunchServices", "dev.ocluso.installer")); err == nil && fi.Mode().IsRegular() {
			return app
		}
	}
	return ""
}

// vaultFix says how to set up, update or redo the Vault: in the app where it
// can, else with the script to read and run.
func vaultFix(what string) string {
	if vaultApp() != "" {
		return map[string]string{"install": "in Ocluso: Keys › Sealed and Vault › Set Up…", "update": "in Ocluso: Keys › Sealed and Vault › Update",
			"again": "or take it down and set it up again in Ocluso: Keys › Sealed and Vault"}[what]
	}
	return map[string]string{"install": "ocluso broker install (a script to read, then run with sudo)", "update": "ocluso broker update > update.sh, review it, then: sudo sh update.sh",
		"again": "or reinstall: ocluso broker install"}[what]
}

func (a *App) brokerReport() brokerStatusReport {
	st := brokerStatusReport{Account: brokerAccount, Socket: broker.SystemSocket, Policy: broker.SystemPolicy, OclusoVersion: Version, Keys: []brokerKeyState{}}
	moved := map[string]bool{}
	if f, err := a.load(); err == nil {
		for _, t := range f.Tokens {
			if t.Store == brokerStore {
				moved[t.Name] = true
			}
		}
	}
	src := installedBroker()
	if src == nil {
		_, err := os.Stat(broker.DefaultPlan(brokerAccount, 1, "/").PlistPath)
		if err != nil {
			st.Fix = vaultFix("install")
		} else {
			st.Installed, st.Error = true, "its LaunchDaemon is there, but it has no socket: it isn't running"
			st.Fix = "sudo launchctl kickstart -k system/com.ocluso.broker   (" + vaultFix("again") + ")"
		}
		st.addMoved(moved, nil)
		return st
	}
	st.Installed = true
	rep, err := src.src.Status()
	if err != nil {
		st.Error = err.Error()
		st.Fix = "sudo launchctl kickstart -k system/com.ocluso.broker   (" + vaultFix("again") + ")"
		st.addMoved(moved, nil)
		return st
	}
	st.Answering, st.Version, st.TouchID, st.NoTouchID = true, rep.Version, rep.TouchID, rep.NoTouchID
	st.UpToDate = staleBroker(rep.Version) == ""
	if !st.UpToDate {
		st.Fix = "ocluso broker update"
	}
	if pol, err := broker.Load(broker.SystemPolicy); err == nil {
		st.Warnings = pol.Warnings()
	}
	held := map[string]bool{}
	for _, h := range rep.Tokens {
		held[h.Name] = true
		st.Keys = append(st.Keys, brokerKeyState{Name: h.Name, Hosts: h.Hosts, Methods: h.Methods, Paths: h.Paths, AgentAllowed: h.AgentAllowed,
			RequirePresence: h.Presence, InPolicy: true, Stored: h.Stored, Moved: moved[h.Name]})
	}
	st.addMoved(moved, held)
	return st
}

// addMoved lists the keys ocluso has as moved to the broker that the broker
// didn't name: its policy no longer does, or it couldn't be asked.
func (st *brokerStatusReport) addMoved(moved, held map[string]bool) {
	var names []string
	for n := range moved {
		if !held[n] {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		st.Keys = append(st.Keys, brokerKeyState{Name: n, Hosts: []string{}, Moved: true})
	}
}

// staleBroker is what to say when the installed broker runs another ocluso
// than this one, or "" when it runs the same.
func staleBroker(v string) string {
	switch {
	case v == Version:
		return ""
	case v == "":
		return "older than " + Version + ": ocluso broker update"
	default:
		return "this ocluso is " + Version + ": ocluso broker update"
	}
}

func (a *App) brokerInstall(sub string, in []string) error {
	user := brokerAccount
	var names []string
	watch := false
	for i := 0; i < len(in); i++ {
		switch {
		case in[i] == "--user" && i+1 < len(in):
			user, i = in[i+1], i+1
		case in[i] == "--keychain-watch" && sub == "install":
			watch = true
		case sub == "migrate" && !strings.HasPrefix(in[i], "-"):
			names = append(names, in[i])
		default:
			if sub == "migrate" {
				return usagef("broker migrate [--user NAME] KEY...")
			}
			if sub == "install" {
				return usagef("broker install [--user NAME] [--keychain-watch]")
			}
			return usagef("broker %s [--user NAME]", sub)
		}
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	switch sub {
	case "migrate":
		if len(names) == 0 {
			return usagef("broker migrate KEY...: name the keys to move; no key moves unless you name it")
		}
		pol, err := broker.Load(broker.SystemPolicy)
		if err != nil {
			return err
		}
		for _, n := range names {
			t := f.Get(n)
			if t == nil {
				return noToken(f, n)
			}
			if err := notMovable(t); err != nil {
				return err
			}
			if _, ok := pol.Tokens[n]; !ok {
				return fmt.Errorf("the broker's policy (%s) doesn't name %s: say where it may go first (sudo nano %s), or the broker couldn't use it", broker.SystemPolicy, n, broker.SystemPolicy)
			}
		}
	case "uninstall":
		for _, t := range f.Tokens {
			if t.Store == brokerStore {
				names = append(names, t.Name)
			}
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	plan := broker.DefaultPlan(user, os.Getuid(), exe)
	plan.Service = config.KeychainService()
	plan.Names = names
	plan.KeychainWatch = watch
	if err := plan.Validate(); err != nil {
		return usagef("broker %s: %v", sub, err)
	}
	switch sub {
	case "install":
		a.eprintf("# Review this, then run it with sudo. ocluso does not run it for you.\n# It creates the %s account, a root-owned copy of ocluso, a dedicated keychain, and a LaunchDaemon.\n", user)
		if watch {
			a.eprintf("# With --keychain-watch: a second LaunchDaemon, as root, that follows starts of security, op and secret-tool with eslogger.\n# It needs Full Disk Access, which only an administrator can give: the script ends by saying how.\n")
		}
		a.printf("%s", plan.Script())
	case "update":
		a.eprintf("# Review this, then run it with sudo. It gives the broker this ocluso (%s) and restarts it; keys and policy stay.\n", Version)
		a.printf("%s", plan.UpdateScript())
	case "uninstall":
		a.eprintf("# Review this, then run it as yourself (it asks for sudo). It brings back %d key(s) first, and removes nothing if one fails.\n", len(names))
		a.printf("%s", plan.UninstallScript())
	case "migrate":
		a.eprintf("# Review this, then run it as yourself (it asks for sudo). It moves %s into the daemon's keychain.\n", strings.Join(names, ", "))
		a.printf("%s", plan.MigrateScript())
	}
	return nil
}

// The app's install (docs/BROKER.md, "In the app"). macOS asks for the admin
// password once, in its own window; the app then runs, with that one
// authorization:
//
//	ocluso broker export --policy - KEY...      as the person, the policies on stdin: a SetupRequest on stdout
//	ocluso broker setup                         as root: reads it on stdin, installs, moves the keys
//	ocluso broker handover KEY                  as the person, for each key that moved
//
// and to undo it:
//
//	ocluso broker teardown --read [KEY...]      as root: every key it holds, hex-encoded, on stdout
//	ocluso broker restore KEY < value           as the person, for each
//	ocluso broker teardown --remove [KEY...]    as root, naming the keys that are back
//
// What runs as root is this program's own text, never a script file.

// brokerSetup is `ocluso broker setup`: the whole install, as root, from a
// SetupRequest on stdin, with one JSON line per step on stdout.
func (a *App) brokerSetup(in []string) error {
	if len(in) != 0 {
		return usagef("broker setup < request.json   (run as root, by the app)")
	}
	if err := runningAsRoot("setup"); err != nil {
		return err
	}
	if a.stdinTTY() {
		return errors.New("broker setup reads the app's request on stdin, not from a terminal")
	}
	var req broker.SetupRequest
	dec := json.NewDecoder(io.LimitReader(a.Stdin, 16<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return fmt.Errorf("broker setup: the request is not one this ocluso reads: %v", err)
	}
	plan, err := rootPlan(req.OwnerUID, req.Service)
	if err != nil {
		return err
	}
	if err := broker.Setup(plan, req, a.Stdout, broker.RunAsRoot); err != nil {
		return exitError{1, ""} // said on stdout, line by line
	}
	return nil
}

// brokerTeardown is `ocluso broker teardown --read [KEY...]` and `--remove
// [KEY...]`, as root: the two root halves of the uninstall. --read gives every
// key the daemon's keychain holds, and says which of KEY... it doesn't have.
// --remove takes the keys that are safely back, and refuses while the keychain
// holds another.
func (a *App) brokerTeardown(in []string) error {
	if len(in) == 0 || (in[0] != "--read" && in[0] != "--remove") {
		return usagef("broker teardown --read [KEY...] | --remove [KEY...]   (run as root, by the app)")
	}
	if err := runningAsRoot("teardown"); err != nil {
		return err
	}
	// The owner matters to the install only; reading keys out and removing
	// the daemon work without one (a LaunchDaemon that is gone names none).
	owner := ownerOfSocket()
	if owner <= 0 {
		owner = 1
	}
	plan, err := rootPlan(owner, "")
	if err != nil {
		return err
	}
	plan.Names = in[1:]
	enc := json.NewEncoder(a.Stdout)
	if in[0] == "--remove" {
		if err := broker.Remove(plan, broker.RunAsRoot); err != nil {
			return err
		}
		return enc.Encode(broker.Progress{Done: true})
	}
	keys, err := broker.ReadKeys(plan, broker.RunAsRoot)
	if err != nil {
		return err
	}
	return enc.Encode(keysBack(keys, plan.Names))
}

// readBack is what `broker teardown --read` prints.
type readBack struct {
	Keys    []readKey `json:"keys"`              // every key the daemon's keychain holds
	Missing []string  `json:"missing,omitempty"` // asked for, but it has no value for them
}

type readKey struct {
	Name     string `json:"name"`
	ValueHex string `json:"value_hex"`
}

func keysBack(held map[string]string, asked []string) readBack {
	out := readBack{Keys: []readKey{}}
	for n, h := range held {
		out.Keys = append(out.Keys, readKey{n, h})
	}
	sort.Slice(out.Keys, func(i, j int) bool { return out.Keys[i].Name < out.Keys[j].Name })
	for _, n := range asked {
		if _, ok := held[n]; !ok {
			out.Missing = append(out.Missing, n)
		}
	}
	return out
}

// brokerExport is `ocluso broker export --policy FILE KEY...`, as the person:
// the SetupRequest that moves KEY... with the policies in FILE (a JSON object
// of key name to policy, as in broker.json's "tokens"; "-" is stdin). It carries the
// values, so it goes to a pipe, never to a terminal.
//
// With --lines it writes "NAME HEX" lines instead, for the migrate script's
// daemon side: a key ocluso can't read is skipped, and said on stderr. The
// script can't read the values with security itself, as they may be encrypted.
func (a *App) brokerExport(in []string) error {
	var policyFile string
	var names []string
	lines := false
	for i := 0; i < len(in); i++ {
		switch {
		case in[i] == "--policy" && i+1 < len(in):
			policyFile, i = in[i+1], i+1
		case in[i] == "--lines":
			lines = true
		case !strings.HasPrefix(in[i], "-"):
			names = append(names, in[i])
		default:
			return usagef("broker export --policy FILE|- KEY... | --lines KEY...")
		}
	}
	if (policyFile == "") == !lines || len(names) == 0 {
		return usagef("broker export --policy FILE|- KEY... | --lines KEY...")
	}
	if f, ok := a.Stdout.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return errors.New("broker export writes the keys' values for the app's install; it won't print them to a terminal")
	}
	if lines {
		return a.brokerExportLines(names)
	}
	var b []byte
	var err error
	if policyFile == "-" { // from the app: no file another program could change in between
		b, err = io.ReadAll(io.LimitReader(a.Stdin, 4<<20))
	} else {
		b, err = os.ReadFile(policyFile)
	}
	if err != nil {
		return err
	}
	var pols map[string]broker.TokenPolicy
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pols); err != nil {
		return fmt.Errorf("%s: %v", policyFile, err)
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	req := broker.SetupRequest{V: 1, OwnerUID: os.Getuid(), Service: config.KeychainService()}
	for _, n := range names {
		t := f.Get(n)
		if t == nil {
			return noToken(f, n)
		}
		if err := notMovable(t); err != nil {
			return err
		}
		tp, ok := pols[n]
		if !ok {
			return fmt.Errorf("%s names no policy for %s: say where it may go", policyFile, n)
		}
		v, err := kr.Get(n)
		if err != nil {
			return fmt.Errorf("%s: %v", n, err)
		}
		req.Keys = append(req.Keys, broker.SetupKey{Name: n, ValueHex: hex.EncodeToString([]byte(v)), Policy: tp})
	}
	if err := req.Validate(); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "access", Via: "cli", Tokens: names, Command: cmdline(), Result: "exported for the broker's install"})
	return json.NewEncoder(a.Stdout).Encode(req)
}

// brokerExportLines is broker export --lines.
func (a *App) brokerExportLines(names []string) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	var sent []string
	for _, n := range names {
		t := f.Get(n)
		if t == nil {
			a.eprintf("skipped %s (ocluso has no key of that name)\n", n)
			continue
		}
		if err := notMovable(t); err != nil {
			a.eprintf("skipped %s (%v)\n", n, err)
			continue
		}
		v, err := kr.Get(n)
		if err != nil {
			a.eprintf("skipped %s (%v)\n", n, err)
			continue
		}
		a.printf("%s %s\n", n, hex.EncodeToString([]byte(v)))
		sent = append(sent, n)
	}
	if len(sent) > 0 {
		a.audit(audit.Entry{Event: "access", Via: "cli", Tokens: sent, Command: cmdline(), Result: "read for the broker's migrate script"})
	}
	return nil
}

// runningAsRoot refuses a root half of the app's install that isn't root.
func runningAsRoot(sub string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("the broker installs as its own user on macOS only")
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("broker %s runs as root, with the app's authorization (macOS asks for the admin password). For a script to read and run yourself: ocluso broker install", sub)
	}
	return nil
}

// rootPlan is the install plan for owner, run by this very program as root.
func rootPlan(owner int, service string) (broker.InstallPlan, error) {
	exe, err := os.Executable()
	if err != nil {
		return broker.InstallPlan{}, err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	plan := broker.DefaultPlan(brokerAccount, owner, exe)
	if service != "" {
		plan.Service = service
	}
	if err := plan.Validate(); err != nil {
		return broker.InstallPlan{}, err
	}
	return plan, nil
}

// ownerOfSocket is the uid the installed broker answers, from its
// LaunchDaemon (--owner), or 0 when there is none to read.
func ownerOfSocket() int {
	b, err := os.ReadFile(broker.DefaultPlan(brokerAccount, 1, "/").PlistPath)
	if err != nil {
		return 0
	}
	if m := ownerRe.FindSubmatch(b); m != nil {
		n, _ := strconv.Atoi(string(m[1]))
		return n
	}
	return 0
}

var ownerRe = regexp.MustCompile(`<string>--owner</string><string>([0-9]+)</string>`)

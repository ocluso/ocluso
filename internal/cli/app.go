// Package cli implements the ocluso command line.
package cli

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/agent"
	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/awsprofile"
	"github.com/ocluso/ocluso/internal/checks"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/decoy"
	"github.com/ocluso/ocluso/internal/dotenv"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/policy"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/redact"
	"github.com/ocluso/ocluso/internal/rules"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/sources"
	"github.com/ocluso/ocluso/internal/store"
	"github.com/ocluso/ocluso/internal/touchid"
	"golang.org/x/term"
)

// Version is set at build time.
var Version = "0.16.1"

// App holds process-wide state; tests construct it directly.
type App struct {
	Stdin                  *os.File
	Stdout, Stderr         io.Writer
	Now                    func() time.Time
	HTTP                   *http.Client
	Agent                  bool
	AgentName              string
	parent                 *agent.Parent // the agent process that started this one, if any
	byParent               bool          // only the process tree says this is an agent
	Client                 string        // what an MCP client calls itself, for the audit log
	plain                  bool          // --no-color
	kr                     *keyring.Router
	broker                 *socketSource // the installed broker, once asked (keysource.go)
	removedNow, removedAll int           // keys this command took out of plain-text files, and the total
	movedNow               []string      // their names, with those counted before: all are still to replace
	convertAsked           bool          // convert asked a person at a terminal, who said yes
	askFor, askDir         string        // the command a key is for and its folder, shown in a Touch ID prompt
	starts                 string        // the full path of the program askFor starts (programAt), "" if none is
	program                string        // the program a key was allowed for by its name: it and no other is started
	pin                    string        // the same, once the person allowed it a held key itself: it and no other is started
	use                    keyUse        // what a key is for, if a person has to approve it
	lendFiles              bool          // resolveTokens may lend key files; the caller takes them back
	toolDirs               []string      // where to look for secret managers' tools besides PATH
	wanted                 []string      // keys asked for and in no log entry yet, see trail.go
	useID                  string        // the log's id for the command that is running
	session                string        // the conversation's id, if a hook told it
	offers                 bool          // plain `ocluso` asks about this project next, so `start` needn't ask for a first key
	more                   bool          // plain `ocluso` goes on with the project after `start`
	end                    string        // what `start` would have said last
	ready                  bool          // the user was told how to go on in this terminal
	timed                  *timedState
	seal                   *touchid.Sealer           // the helper that encrypts Standard keys: see seal.go
	asker                  func() (id, label string) // whom this process acts for, if not itself (the SSH agent)
	noWindows              bool                      // callers can't be told apart, so no approval may last (the broker)
	ruleCmd                []string                  // the command keys are for, for the rules (see rules.go)
	rulesRead, rulesWarned bool
	rulesSets              []*rules.Set
	rulesErr               error
	rulesNote              string            // something to know about the rules in force (rules_signed.go)
	rulesState             string            // how rules.toml stands: rulesSigned, rulesChanged… (rules_signed.go)
	rateSeen               map[string]bool   // rates counted for this command (rules_enforce.go)
	scopeAt                string            // a shim: the folder the program works in, if not this one (see scope.go)
	scopeUnsure            string            // a shim: why that folder can't be told
	scopeOK                map[string]bool   // keys kept to other folders that the person let this command use
	scopeTitle             map[string]string // Touch ID keys kept to other folders: what their prompt says
	checking               bool              // reads are for checking keys with their providers, not for a command
	decoySeen              map[string]bool   // decoy signals this process raised already (decoys.go)
	children               childCache        // where keys made for the hour are kept, if not the key holder (a test's)
	behind                 *agent.Behind     // who is behind this command (loosen.go), once looked at
	personSeen             bool              // a person was seen behind it, or said yes (loosen.go)
	personAsked            bool              // with Touch ID: the next question about the same command is skipped
	hostsAsked             map[string]bool   // this command's keys that ask before a new host (hostask.go): no alert about a host afterwards
	hostsPassed            hostYes           // which earlier yes let this command reach a host unasked (hostask.go, earlier.go)
	recState, recWhy       string            // how ocluso's record of its settings stands (record.go), once looked at
	recAt                  time.Time         // when
	came                   *agent.Where      // how this command came in: at the Mac or over SSH (remote.go)
}

// NewApp builds an App from the real environment.
func NewApp() *App {
	a := &App{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now,
		HTTP: &http.Client{Timeout: 20 * time.Second, Transport: quietTransport()}}
	if s, err := readAgents(); err != nil {
		a.eprintf("ocluso: warning: %v\n", err)
	} else {
		agent.Added = s.Programs
	}
	marked, _ := agent.Detect()
	a.Agent, a.AgentName, a.parent = agent.DetectAll()
	a.byParent = a.Agent && !marked
	a.use.given = &approvals{}
	a.timed = &timedState{}
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	audit.Ship = ship
	return a
}

// quietTransport is Go's usual one without HTTP/2. With HTTP/2, anyone who can
// set GODEBUG=http2debug=2 makes Go print every request header, and so the
// key that `ocluso check` sends.
func quietTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ForceAttemptHTTP2 = false
	// The copied settings offer HTTP/2. A server that takes it up gets HTTP/1
	// from us, and hangs up.
	t.TLSClientConfig = &tls.Config{NextProtos: []string{"http/1.1"}}
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	return t
}

// actor is who is acting: "human" or the detected agent.
func (a *App) actor() string {
	if a.Agent {
		return a.AgentName
	}
	return "human"
}

// audit records an event (never a value; commands are masked).
func (a *App) audit(e audit.Entry, secrets ...redact.Secret) {
	if e.Actor == "" {
		e.Actor = a.actor()
	}
	if e.Via == "mcp" {
		e.Client = a.Client
	}
	if e.Session == "" && e.Actor != "human" && e.Via != "watch" { // the keychain watch writes about other processes
		e.Session = a.session
	}
	if m := decoy.Known(); !m.Empty() { // a decoy in the log would tell which values are decoys
		e.Command, e.Result = m.Mask(e.Command), m.Mask(e.Result)
	}
	if e.Remote == "" && (e.Event == "access" || e.Event == "denied" || e.Event == "failed" || e.Event == "end") {
		if w := a.where(); w.SSH {
			e.Remote = remoteText(w)
		}
	}
	switch e.Event {
	case "access":
		if w := a.earlierYes(e.Tokens); e.Earlier == "" {
			e.Earlier = w
		}
	case "denied": // the use never started: what was noted for it is over
		a.earlierYes(e.Tokens)
	}
	a.addKeys(&e)
	a.addProject(&e)
	a.watch(&e, secrets)
	audit.Log(e, secrets...)
}

func cmdline() string { return strings.Join(os.Args, " ") }

// Exit codes.
const (
	exitOK    = 0
	exitErr   = 1
	exitUsage = 64
)

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func usagef(f string, a ...any) error { return usageError{fmt.Sprintf(f, a...)} }

// exitError carries a specific exit code.
type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

// keyring returns a router that sends each token to the store holding it.
func (a *App) keyring() (*keyring.Router, error) {
	if a.kr != nil {
		return a.kr, nil
	}
	f, err := a.load()
	if err != nil {
		return nil, err
	}
	legacy := keyring.PlatformDefault()
	newName := f.Settings.Backend
	if newName == "" {
		newName = legacy
	}
	byToken, refs := map[string]string{}, map[string]string{}
	for _, t := range f.Tokens {
		byToken[t.Name] = t.Store
		refs[t.Name] = t.From
	}
	vault := f.Settings.OPVault
	a.kr = keyring.NewRouter(newName, legacy, byToken, func(name string) (keyring.Backend, error) {
		if (&store.Token{Store: name}).Incomplete() {
			return nil, errors.New("its details are missing from " + store.ExtraFile + ", so it is not used. A key for your company's gateway: ocluso edit NAME --base-url URL. A Kubernetes login: ocluso kube")
		}
		if s := sources.ByID(name); s != nil {
			return sources.NewBackend(s, refs, a.sourceOptions()), nil
		}
		if name == touchid.StoreName {
			return a.touchBackend()
		}
		if name == brokerStore {
			return heldByBroker{}, nil
		}
		if name == holderStore {
			return holderBackend{}, nil
		}
		b, err := keyring.OpenNamed(name, config.KeychainService(), vault)
		if err == nil && sealedStore(name) {
			b = a.sealed(b, f.Settings.KeychainPlain)
		}
		return b, err
	})
	a.kr.Fetched, a.kr.Seen = a.noteFetched, a.noteRead
	a.kr.Allow = a.allow
	a.kr.Background = os.Getenv(checks.BackgroundEnv) != ""
	return a.kr, nil
}

func (a *App) load() (*store.File, error) { return store.Load(config.TokensFile()) }

func (a *App) update(fn func(*store.File) error) error {
	if err := config.EnsureDir(); err != nil {
		return err
	}
	return store.Update(config.TokensFile(), fn)
}

func (a *App) printf(f string, args ...any)  { fmt.Fprintf(a.Stdout, f, args...) }
func (a *App) eprintf(f string, args ...any) { fmt.Fprintf(a.Stderr, f, args...) }

func (a *App) stdinTTY() bool { return a.Stdin != nil && term.IsTerminal(int(a.Stdin.Fd())) }

func (a *App) refuseAgent(what string) error {
	if a.Agent {
		a.audit(audit.Entry{Event: "denied", Via: "cli", Command: cmdline(), Result: what + " is not available to agents"})
		return exitError{exitErr, fmt.Sprintf("ocluso: %s is not available to AI agents (detected: %s). Ask the user to run it.\n\n%s", what, a.AgentName, agent.HowTo)}
	}
	return nil
}

// barred returns why the current agent may not use t, or "" if it may.
func (a *App) barred(t *store.Token) string {
	if pol, _ := policy.Current(); a.Agent && pol.NotForAgents(t.Name) {
		return "off-limits to agents" + pol.Ask()
	}
	if a.Agent {
		if why := a.recordBars(); why != "" {
			return why
		}
	}
	switch {
	case !a.Agent || t.AllowsAgent(a.AgentName):
		return ""
	case len(t.AgentsAllowed) == 0:
		return "off-limits to agents"
	}
	return "not allowed for " + a.AgentName
}

// sameConfig refuses an agent that points ocluso at other settings than the
// agent itself was started with: in those, no key would be off-limits.
func (a *App) sameConfig() error {
	if !a.Agent || a.parent == nil {
		return nil
	}
	if home, ok := a.parent.Getenv("HOME"); !ok || home == "" {
		return nil // the system doesn't show that process's settings
	}
	want := config.DirFor(func(k string) string { v, _ := a.parent.Getenv(k); return v })
	if sameDir(want, config.Dir()) {
		return nil
	}
	// An app started from the Dock doesn't know what your shell files set. Only
	// refuse when the settings it does know are really in use.
	if _, err := os.Stat(filepath.Join(want, filepath.Base(config.TokensFile()))); err != nil {
		return nil
	}
	a.audit(audit.Entry{Event: "denied", Via: "cli", Command: cmdline(), Result: "other ocluso settings than the agent's own"})
	return errors.New("HOME, XDG_CONFIG_HOME or OCLUSO_HOME was changed for this command, so ocluso would use other settings than yours. Not available to AI agents; run it without that change.")
}

func sameDir(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

// --- argument parsing --------------------------------------------------------

type kind int

const (
	kBool kind = iota
	kString
	kMulti // repeatable; comma-separated values are split
	kOpt   // bool that may carry =value
)

type spec struct {
	long, short string
	k           kind
}

type args struct {
	pos   []string
	vals  map[string][]string
	set   map[string]bool
	after []string // after "--" (or after first positional when stopAtPos)
}

func (p *args) str(name string) string {
	if v := p.vals[name]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}
func (p *args) multi(name string) []string { return p.vals[name] }
func (p *args) has(name string) bool       { return p.set[name] }

func unknownOption(word string, specs []spec) error {
	word, _, _ = strings.Cut(word, "=")
	names := []string{}
	for _, s := range specs {
		names = append(names, s.long)
	}
	msg := "unknown option" + typed(word)
	if n := nearest(strings.TrimLeft(word, "-"), names); n != "" {
		msg += ". Did you mean --" + n + "?"
	}
	return usageError{msg}
}

// onParse lets a test compare the options with the table in commands.go.
var onParse func([]spec)

func parse(in []string, specs []spec, stopAtPos bool) (*args, error) {
	if onParse != nil {
		onParse(specs)
	}
	p := &args{vals: map[string][]string{}, set: map[string]bool{}}
	find := func(name string) *spec {
		for i := range specs {
			if specs[i].long == name || (specs[i].short != "" && specs[i].short == name) {
				return &specs[i]
			}
		}
		return nil
	}
	for i := 0; i < len(in); i++ {
		a := in[i]
		if a == "--" {
			p.after = append(p.after, in[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			if stopAtPos {
				p.after = append(p.after, in[i:]...)
				break
			}
			p.pos = append(p.pos, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		val, hasVal := "", false
		if k, v, ok := strings.Cut(name, "="); ok {
			name, val, hasVal = k, v, true
		}
		s := find(name)
		if s == nil {
			return nil, unknownOption(a, specs)
		}
		p.set[s.long] = true
		switch s.k {
		case kBool:
			if hasVal {
				return nil, usagef("option --%s takes no value", s.long)
			}
		case kOpt:
			if hasVal {
				p.vals[s.long] = append(p.vals[s.long], val)
			}
		case kString, kMulti:
			if !hasVal {
				if i+1 >= len(in) {
					return nil, usagef("option --%s needs a value", s.long)
				}
				i++
				val = in[i]
			}
			if s.k == kMulti {
				for _, v := range strings.Split(val, ",") {
					if v = strings.TrimSpace(v); v != "" {
						p.vals[s.long] = append(p.vals[s.long], v)
					}
				}
				if val == "" {
					p.vals[s.long] = append(p.vals[s.long], "")
				}
			} else {
				p.vals[s.long] = append(p.vals[s.long], val)
			}
		}
	}
	return p, nil
}

// --- time/duration parsing ---------------------------------------------------

// parseDays parses "90d", "12w", "6m" (months = 30d), "1y" or a bare number of days.
func parseDays(s string) (int, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || s == "0" || s == "never" || s == "off" {
		return 0, nil
	}
	mult := 1
	switch {
	case strings.HasSuffix(s, "d"):
		s = s[:len(s)-1]
	case strings.HasSuffix(s, "w"):
		s, mult = s[:len(s)-1], 7
	case strings.HasSuffix(s, "m"):
		s, mult = s[:len(s)-1], 30
	case strings.HasSuffix(s, "y"):
		s, mult = s[:len(s)-1], 365
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad duration %q (use e.g. 90d, 12w, 6m, 1y)", s)
	}
	return n * mult, nil
}

// parseExpiry parses an absolute date/time or a relative "30d".
func parseExpiry(s string, now time.Time) (*time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "never" || s == "none" {
		return nil, nil
	}
	for _, l := range []string{"2006-01-02", time.RFC3339, "2006-01-02T15:04", "2006-01-02 15:04"} {
		if t, err := time.ParseInLocation(l, s, time.Local); err == nil {
			return &t, nil
		}
	}
	d, err := parseDays(s)
	if err != nil {
		return nil, fmt.Errorf("bad expiry %q (use YYYY-MM-DD, RFC3339 or e.g. 30d)", s)
	}
	t := now.Add(time.Duration(d) * 24 * time.Hour)
	return &t, nil
}

// --- reading values ----------------------------------------------------------

// readValue obtains a token value without echoing it. Order: --from-env,
// piped stdin, interactive hidden prompt on the terminal.
func (a *App) readValue(p *args, name string, envNames []string) (string, error) {
	if p.has("from-env") {
		v := p.str("from-env")
		if v == "" && len(envNames) > 0 {
			v = envNames[0]
		}
		if v == "" {
			v = name
		}
		val := os.Getenv(v)
		if val == "" {
			return "", fmt.Errorf("$%s is empty or not exported in this shell", v)
		}
		return val, nil
	}
	if p.has("stdin") || !a.stdinTTY() {
		b, err := io.ReadAll(io.LimitReader(a.Stdin, 1<<20))
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("no terminal to prompt on; pipe the value in or use --from-env")
	}
	defer tty.Close()
	defer quietInput(tty)()
	fmt.Fprintf(tty, "Value for %s (input hidden, paste then Enter): ", name)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func validateValue(v string) error {
	if v == "" {
		return errors.New("empty value")
	}
	if strings.ContainsAny(v, "\n\r\x00") {
		return errors.New("value contains a newline or NUL byte")
	}
	if dotenv.IsRef(v) {
		return errors.New("that is a reference to a key (ocluso://...), not a key")
	}
	return nil
}

// confirm asks y/N on the terminal.
func (a *App) confirm(q string) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer tty.Close()
	fmt.Fprintf(tty, "%s [y/N] ", q)
	line, _ := bufio.NewReader(tty).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes"
}

// --- token resolution for run/shims -------------------------------------------

type resolved struct {
	env     map[string]string
	secrets []redact.Secret
	names   []string
	held    []string // keys the command around this one was given already (see approvedEnv)
	standIn bool     // some keys are stand-ins
	gated   []string // keys served through a gateway; the command has no value for them (keysource.go)
	files   []string // paths of key files, lent until keys.close
	keys    keyDir

	rawRefused []string    // keys whose refusal to this command, which needs the key itself, is logged
	unread     []unreadKey // keys that could not be had, when that isn't an error (shimstop.go)
}

// resolveTokens loads values for names (explicit=true: errors are fatal).
// Otherwise a key that ocluso decides not to give is said here, and one that it
// can't get is left in r.unread for the caller: goWithout or warnUnread.
// cmd (basename of the program, "" if unknown) selects per-command env names.
func (a *App) resolveTokens(f *store.File, names []string, aliases map[string]string, explicit bool, cmd string) (out *resolved, _ error) {
	r := &resolved{env: map[string]string{}}
	if len(names) > 0 {
		a.want(names...)
	}
	defer func() {
		if out == nil {
			r.keys.close()
		}
	}()
	if err := policyBroken(); err != nil && len(names) > 0 {
		return nil, err
	}
	if err := a.sameConfig(); err != nil && len(names) > 0 {
		return nil, err
	}
	kr, err := a.keyring()
	if err != nil {
		return nil, err
	}
	// One Touch ID prompt for all the keys a timed folder covers. A key whose
	// approval is declined is refused again where it is read.
	if err := a.unlockNames(f, names, aliases); err != nil && explicit {
		return nil, err
	}
	seen := map[string]bool{}
	values := map[string]string{}
	awsSet := "" // who provides AWS credentials: "keys" or "profile"
	for _, n := range names {
		if seen[n] {
			continue
		}
		seen[n] = true
		t := f.Get(n)
		if t == nil {
			t = f.ByEnv(n) // allow referring to a token by its env var name
		}
		if t == nil {
			msg := noToken(f, n).Error()
			if a.Agent && !looksLikeKey(n) {
				msg = fmt.Sprintf("no token called %q is stored; `ocluso list` shows the names. ", n) + askFor(displayName(n))
			}
			if bad, like := unknownKey(f, []string{n}); bad != "" && len(like) > 0 && !looksLikeKey(n) { // a project's or provider's name, not a key to add
				msg = fmt.Sprintf("no key is called %s. Did you mean %s? If this project's .ocluso.toml or .env says %s, correct it there", displayName(bad), strings.Join(like, " or "), displayName(bad))
			}
			if explicit {
				return nil, errors.New(msg)
			}
			a.eprintf("ocluso: warning: %s\n", msg)
			continue
		}
		if t.SSH() || t.KeyFile == nil || !a.lendFiles {
			err = notPlain(t)
		}
		if err != nil {
			if explicit {
				return nil, err
			}
			a.eprintf("ocluso: %v (not injected)\n", err)
			continue
		}
		if why := a.barred(t); why != "" {
			msg := fmt.Sprintf("token %s is marked off-limits to AI agents; ask the user to run this command", t.Name)
			if len(t.AgentsAllowed) > 0 || strings.Contains(why, "policy") {
				msg = fmt.Sprintf("token %s is %s; ask the user to run this command", t.Name, why)
			}
			a.audit(audit.Entry{Event: "denied", Via: "cli", Tokens: []string{t.Name}, Command: cmdline(), Result: why})
			if explicit {
				return nil, errors.New(msg)
			}
			a.eprintf("ocluso: %s (not injected)\n", msg)
			continue
		}
		if err := a.ruleGates(f, t); err != nil {
			if explicit {
				return nil, err
			}
			if !a.withheld(err) {
				r.miss(t.Name, err.Error())
				continue
			}
			a.eprintf("ocluso: %v (not injected)\n", err)
			continue
		}
		if v := a.held(t); v != "" {
			vars := t.EnvFor(cmd)
			for e, n := range aliases {
				if n == t.Name || f.ByEnv(n) == t {
					vars = append(vars, e)
				}
			}
			r.keep(t, v, vars)
			continue
		}
		// AWS credentials are a set. Never mix two sets, and let a choice made
		// for this command (an outer run, AWS_PROFILE) win over a binding.
		names := t.EnvFor(cmd)
		for e, n := range aliases {
			if n == t.Name || f.ByEnv(n) == t {
				names = append(names, e)
			}
		}
		if awsNames(names) || t.AWSProfile != "" {
			problem := ""
			switch {
			case !explicit && awsprofile.Chosen():
				problem = "the environment already chooses AWS credentials"
			case t.AWSProfile != "" && awsSet != "", awsSet == "profile":
				problem = "another token already provides AWS credentials; choose one"
			case t.AWSProfile != "" && len(names) > len(t.EnvFor(cmd)):
				problem = "an AWS profile can't be given another variable name"
			}
			if problem != "" {
				if explicit {
					return nil, fmt.Errorf("%s: %s", t.Name, problem)
				}
				a.eprintf("ocluso: %s not injected: %s\n", t.Name, problem)
				continue
			}
			awsSet = "keys"
		}
		if t.AWSProfile != "" {
			awsSet = "profile"
			c, err := a.awsCreds(t)
			if err != nil {
				if explicit {
					return nil, err
				}
				if !a.withheld(err) {
					r.miss(t.Name, fmt.Sprintf("%s not injected: %v", t.Name, err))
					continue
				}
				a.eprintf("ocluso: warning: %s not injected: %v\n", t.Name, err)
				continue
			}
			for k, v := range c.Env() {
				r.env[k] = v
			}
			a.handed(t.Name, c.AccessKeyID)
			r.secrets = append(r.secrets, redact.Secret{Name: t.Name, Value: c.SecretAccessKey})
			if c.SessionToken != "" {
				r.secrets = append(r.secrets, redact.Secret{Name: t.Name, Value: c.SessionToken})
			}
			r.names = append(r.names, t.Name)
			continue
		}
		if t.Login == loginGH && cmd == "gh" && !explicit && ghHasOther(f, names, aliases) {
			continue // as gh itself would choose
		}
		if t.Login == loginGH && cmd == "gh" && ghSignedIn() { // gh would prefer ours to it
			a.eprintf("ocluso: you signed in to gh again, so %s was not used. To keep the new login in ocluso: %s\n", t.Name, ghAgain)
			continue
		}
		if done, err := a.throughGateway(f, t, cmd, aliases, kr, r); err != nil {
			if explicit {
				return nil, err
			}
			if !a.withheld(err) {
				r.miss(t.Name, err.Error())
				continue
			}
			a.eprintf("ocluso: %v (not injected)\n", err)
			continue
		} else if done {
			continue
		}
		v, err := kr.Fetch(t.Name)
		if err == nil && dotenv.IsRef(v) {
			err = errors.New("it holds an ocluso:// reference instead of a key; replace it with `ocluso rotate " + t.Name + "`")
		} else if err == nil && v == "" {
			err = errors.New("its value is empty; store it again: ocluso rotate " + t.Name)
		}
		if err != nil {
			where := kr.Description()
			if t.From != "" {
				where = storeLabel(t.Store)
			}
			msg := fmt.Sprintf("cannot read %s from %s: %v", t.Name, where, err)
			if isTouch(t) {
				msg = fmt.Sprintf("%s was not used: %v", t.Name, err)
			}
			if no := approvalErr(err); no != nil {
				msg = no.Error()
			}
			if explicit {
				return nil, errors.New(msg)
			}
			if !a.withheld(err) {
				r.miss(t.Name, msg)
				continue
			}
			a.eprintf("ocluso: warning: %s\n", msg)
			continue
		}
		if t.KeyFile != nil { // the command gets a path, not the key
			k, err := readKept(v, t.Name, t.KeyFile.Box)
			if err == nil {
				v, err = r.keys.lend(t, k.File)
			}
			if err != nil {
				if explicit {
					return nil, fmt.Errorf("%s: %w", t.Name, err)
				}
				r.miss(t.Name, fmt.Sprintf("%s: %v", t.Name, err))
				continue
			}
			values[t.Name] = v
			for _, e := range t.EnvFor(cmd) {
				r.env[e] = v
			}
			r.secrets, r.names, r.files = append(r.secrets, fileSecrets(t, k.File)...), append(r.names, t.Name), append(r.files, v)
			continue
		}
		values[t.Name] = v
		for _, e := range t.EnvFor(cmd) {
			r.env[e] = v
		}
		if t.Login == loginNPM && npmSignedIn() {
			a.eprintf("ocluso: you signed in to npm again, so %s was not used. To keep the new login in ocluso: ocluso logins drop npm, then ocluso logins move npm\n", t.Name)
		} else if t.Login == loginNPM && (explicit || !npmProjectToken(nil)) { // tied to the registry; npmProjectToken sees a project that names it for another
			r.env[npmAuthVar] = v
		}
		r.secrets = append(r.secrets, redact.Secret{Name: t.Name, Value: v})
		r.names = append(r.names, t.Name)
	}
	for envName, tokName := range aliases {
		t := f.Get(tokName)
		if t == nil {
			continue
		}
		if v, ok := values[t.Name]; ok {
			r.env[envName] = v
		}
	}
	if err := a.shorten(f, r); err != nil {
		if explicit {
			return nil, err
		}
		for _, n := range r.names {
			if shortLived(f, f.Get(n)) {
				r.miss(n, fmt.Sprintf("short-lived key not injected: %v", err))
			}
		}
		r.drop(func(n string) bool { t := f.Get(n); return t != nil && (t.Provider == "aws" || shortLived(f, t)) })
	}
	if awsSet == "keys" && r.env["AWS_ACCESS_KEY_ID"] != "" && r.env["AWS_SECRET_ACCESS_KEY"] != "" && r.env["AWS_SESSION_TOKEN"] == "" {
		r.env["AWS_SESSION_TOKEN"] = runner.Unset // it would belong to other credentials
	}
	return r, nil
}

// unnamed takes npm's login out of the variables of its own that npm would get
// it in, unless the project or the user asked for them. npm has it as
// npmAuthVar, and a project's .npmrc can name any other variable to send it
// to a registry of its choice.
func (r *resolved) unnamed(f *store.File, proj *project.Project, aliases map[string]string, cmd string) {
	for _, t := range f.Tokens {
		if t.Login != loginNPM || cmd != "npm" || proj != nil && contains(proj.TokenNames(), t.Name) {
			continue
		}
		for _, e := range t.EnvFor(cmd) {
			if _, asked := aliases[e]; !asked {
				delete(r.env, e)
			}
		}
	}
}

// implicitTokens returns tokens bound to cmd plus those the project declares.
func implicitTokens(f *store.File, proj *project.Project, cmd string, args []string) ([]string, map[string]string) {
	var names []string
	base := filepath.Base(cmd)
	for _, t := range f.Tokens {
		for _, c := range t.Commands {
			if c == base && (t.Login != loginNPM || npmGets(args) && !npmProjectToken(args)) && (t.Login != loginGH || !ghSignsIn(args)) {
				names = append(names, t.Name)
			}
		}
	}
	aliases := map[string]string{}
	if proj != nil && proj.AppliesTo(base) {
		names = append(names, proj.Tokens...)
		for k, v := range proj.Env {
			aliases[k] = v
			names = append(names, v)
		}
	}
	sort.Strings(names)
	return names, aliases
}

func fmtDate(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02")
}

func ago(t time.Time, now time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

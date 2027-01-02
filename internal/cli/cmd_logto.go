package cli

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/policy"
	"github.com/ocluso/ocluso/internal/shiplog"
	"github.com/ocluso/ocluso/internal/store"
)

// Sending the activity log somewhere else (see package shiplog). This, the
// checks of keys and the daily look for a new release (updates.go) are the only
// network calls ocluso makes by itself, and this one only after the user or the
// company's policy turned it on.

// logTokenName is the receiver's token in the system keychain. It is no key
// of the user's: no list shows it and no command can get it. The value starts
// with the host it is for, so that a changed address never receives it.
const logTokenName = "_ocluso.log-token"

// Two places can get the log at once: the company's, from its policy, and
// the person's own. Each has a queue of its own, with its own device id and
// numbers, so that each receiver sees a series without holes, at its level.
type logTarget struct {
	by string        // "company" or "you"
	q  shiplog.Queue //
	d  *shiplog.Dest // without the token
	ca string        // the name of the file with the server's own certificates
}

func companyQueue() shiplog.Queue { return shiplog.Queue{Dir: filepath.Join(config.Dir(), "ship")} }
func ownQueue() shiplog.Queue     { return shiplog.Queue{Dir: filepath.Join(config.Dir(), "ship-own")} }

func queueOf(by string) shiplog.Queue {
	if by == "company" {
		return companyQueue()
	}
	return ownQueue()
}

// logTargets returns where the log goes now, the company's first.
func logTargets(f *store.File) []logTarget {
	pol, _ := policy.Current()
	var out []logTarget
	if d := destOf(pol.LogTo, pol.LogLevel); d != nil {
		out = append(out, logTarget{by: "company", q: companyQueue(), d: d})
	}
	if f != nil && f.Settings.LogTo != nil {
		if d := destOf(f.Settings.LogTo.URL, f.Settings.LogTo.Level); d != nil {
			moveOwnQueue(pol.LogTo == "")
			t := logTarget{by: "you", q: ownQueue(), d: d}
			if c := f.Settings.LogTo.CAFile; c != "" {
				t.ca = filepath.Base(c)
			}
			out = append(out, t)
		}
	}
	return out
}

func targetBy(ts []logTarget, by string) *logTarget {
	for i := range ts {
		if ts[i].by == by {
			return &ts[i]
		}
	}
	return nil
}

func destOf(to, level string) *shiplog.Dest {
	if to == "" {
		return nil
	}
	u, err := shiplog.ParseDest(to)
	if err != nil {
		return nil
	}
	if levelSays[level] == "" { // none, or one of a newer ocluso
		level = "names"
	}
	return &shiplog.Dest{URL: u, Level: level}
}

// moveOwnQueue runs once. Before there could be two places, the one queue
// "ship" was the person's own when the company had none: then it moves, with
// its device id and numbers.
func moveOwnQueue(noCompany bool) {
	own := ownQueue().Dir
	if _, err := os.Lstat(own); err == nil {
		return
	}
	if noCompany {
		os.Rename(companyQueue().Dir, own)
	}
	os.MkdirAll(own, 0o700)
}

// logDestReady adds what sending to by's place needs: the token and
// certificates. Nil if that place is off now.
func logDestReady(f *store.File, by string) (*shiplog.Dest, error) {
	t := targetBy(logTargets(f), by)
	if t == nil {
		return nil, nil
	}
	d := t.d
	pol, _ := policy.Current()
	ca, err := pol.CA()
	if err != nil {
		return nil, err
	}
	d.CA = ca
	if by == "company" {
		d.Token = pol.LogToken
		return d, nil
	}
	if s := f.Settings.LogTo; s.CAFile != "" {
		b, err := os.ReadFile(s.CAFile)
		if err != nil {
			return nil, err
		}
		if sum(b) != s.CASum {
			return nil, fmt.Errorf("the certificate file %s has changed; if that is right: ocluso log --to %s --ca-file %s", printable(s.CAFile), d.URL, shellQuote(s.CAFile))
		}
		d.CA = append(append(append([]byte{}, d.CA...), '\n'), b...)
	}
	d.Token = logToken(f.Settings.LogTo, d.URL)
	return d, nil
}

func logStore(s *store.LogTo) (keyring.Backend, error) {
	return keyring.OpenNamed(s.Store, s.Service, "")
}

func logToken(s *store.LogTo, u *url.URL) string {
	b, err := logStore(s)
	if err != nil {
		return ""
	}
	v, err := b.Get(logTokenName)
	host, token, ok := strings.Cut(v, " ")
	if err != nil || !ok || host != u.Host {
		return ""
	}
	return token
}

func storedIn(f *store.File) func(string) bool {
	return func(n string) bool { return f != nil && f.Get(n) != nil || brokerHas(n) }
}

// brokerHas knows the keys of a broker that has a keychain of its own.
var brokerHas = func(string) bool { return false }

// ship queues an entry that was just logged. It must never get in the way.
func ship(e audit.Entry) {
	f, _ := store.Load(config.TokensFile())
	ts := logTargets(f)
	for _, t := range ts {
		if e.Extra && t.d.Level != "trace" {
			continue // people agreed to the other levels before there were such entries
		}
		t.q.Add(logRecord(e, t.d.Level, f))
	}
	startSender(ts)
}

// tickSender starts the sender if something is waiting or the daily sign of
// life is due. It runs with every command, so it looks at little.
func tickSender() {
	pol, _ := policy.Current()
	due := false
	for _, q := range []shiplog.Queue{companyQueue(), ownQueue()} {
		if _, err := os.Lstat(filepath.Join(q.Dir, "state")); err == nil || q.Dir == companyQueue().Dir && pol.LogTo != "" {
			due = due || q.Due()
		}
	}
	if due {
		f, _ := store.Load(config.TokensFile())
		startSender(logTargets(f))
	}
}

// startSender starts the process that sends the queues. It lives on by itself
// for as long as there is something to send.
func startSender(ts []logTarget) {
	if testing.Testing() || !slices.ContainsFunc(ts, func(t logTarget) bool { return !t.q.Sending() && t.q.Due() }) {
		return
	}
	startInBackground("_ship")
}

// startInBackground runs `ocluso ARG` in a process that nobody waits for.
func startInBackground(arg string) {
	self, err := os.Executable()
	if err != nil {
		return
	}
	// Through a shell that ends at once, so that the process belongs to the
	// system. As a child it would stay behind as a zombie of an MCP server, or
	// of the user's program where ocluso becomes that program.
	cmd := exec.Command("/bin/sh", "-c", `"$0" "$1" </dev/null >/dev/null 2>&1 &`, self, arg)
	cmd.Dir = "/"
	// What it needs, none of the user's keys, and nothing with which one
	// command could spoil it for the others.
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/run/current-system/sw/bin"}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "HOME", "USER", "LOGNAME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "OCLUSO_HOME",
			"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy":
			cmd.Env = append(cmd.Env, kv)
		default:
			if testEnv(k) {
				cmd.Env = append(cmd.Env, kv)
			}
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	_ = cmd.Run()
}

// cmdShip is the sender. Each place has its own, so that one that is slow or
// down holds up nothing for the other.
func (a *App) cmdShip() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10) // also for reading the system log
	time.Sleep(300 * time.Millisecond)                   // a command's end usually follows its start
	f, err := a.load()
	if err != nil {
		return err
	}
	return a.sendAll(ctx, logTargets(f), 2*time.Second, 3)
}

// sendAll sends to every place at once. tries: a line may have come in just
// as the sender was about to stop.
func (a *App) sendAll(ctx context.Context, ts []logTarget, linger time.Duration, tries int) error {
	removed := sync.OnceValue(removedLines) // slow, and the same for both
	errs := make([]error, len(ts))
	var wg sync.WaitGroup
	for i, t := range ts {
		wg.Go(func() {
			for range tries {
				if errs[i] = a.runSender(ctx, t.by, linger, a.heartbeat(t.by, removed)); errs[i] != nil || !t.q.Due() {
					return
				}
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (a *App) runSender(ctx context.Context, by string, linger time.Duration, beat func(bool) shiplog.Record) error {
	return queueOf(by).Run(ctx, func() (*shiplog.Dest, error) {
		f, err := a.load()
		if err != nil {
			return nil, err
		}
		return logDestReady(f, by)
	}, beat, linger)
}

// signOfLife is a heartbeat's content. At level trace it says which computer
// the device id belongs to.
func signOfLife(level string, f *store.File) (r shiplog.Record) {
	if level == "trace" {
		r = logRecord(audit.Entry{}, level, f)
	}
	r.Version = Version
	return r
}

// heartbeat makes by's sign of life. Once a day it adds how many lines of the
// last 24 hours were removed from the local log, as far as the system's copy
// can tell.
func (a *App) heartbeat(by string, removed func() int) func(bool) shiplog.Record {
	return func(daily bool) shiplog.Record {
		r := shiplog.Record{Version: Version}
		if f, err := a.load(); err == nil {
			if t := targetBy(logTargets(f), by); t != nil {
				r = signOfLife(t.d.Level, f)
			}
		}
		if daily {
			r.Removed = removed()
		}
		return r
	}
}

func removedLines() int {
	if audit.TestsOptOut() {
		return 0
	}
	if sys, err := audit.System(time.Now().Add(-24 * time.Hour)); err == nil {
		if gone, err := audit.Missing(sys); err == nil {
			return len(gone)
		}
	}
	return 0
}

// logProblem says why activity may be missing at the company's receiver, or "".
func logProblem() string { return queueProblem(companyQueue()) }

func queueProblem(q shiplog.Queue) string {
	x, err := q.Check()
	switch {
	case errors.Is(err, shiplog.ErrBusy):
		return "another program keeps the queue for sending activity busy"
	case err != nil:
		return "activity can't be queued for sending: " + err.Error()
	case x.Dropped > 0:
		return fmt.Sprintf("%s could not be sent in time and was given up", plural(int(x.Dropped), "log entry"))
	}
	return ""
}

// logRequired refuses keys if the company insists that activity is sent.
func logRequired() error {
	pol, _ := policy.Current()
	if pol.LogRequired != "block" {
		return nil
	}
	if why := logProblem(); why != "" {
		return fmt.Errorf("no key was used, because %s. To try again: ocluso log --to --send%s", why, pol.Ask())
	}
	return nil
}

// levelSays tells in short what each level sends.
var levelSays = map[string]string{
	"names": "time, key name, who, result",
	"full":  "time, key name, who, result, program, folder",
	"trace": "time, key name, who, result, program, folder, user name, computer name, AI session, where a key went, why one was refused, key fingerprints",
}

func (a *App) cmdLogTo(p *args) error {
	to := p.str("to")
	if to == "" && len(p.pos) == 1 {
		to = p.pos[0]
	} else if len(p.pos) > 0 {
		return usagef("usage: ocluso log --to [URL | off]")
	}
	for _, o := range []string{"since", "token", "agents", "event", "limit", "follow", "verify", "session", "id", "leaked"} {
		if p.has(o) {
			return usagef("--%s does not go with --to", o)
		}
	}
	level := p.str("level")
	if level != "" && levelSays[level] == "" {
		return usagef("--level is names, full or trace")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	ts := logTargets(f)
	own, company := targetBy(ts, "you"), targetBy(ts, "company")
	switch {
	case p.has("preview"):
		if level == "" {
			level = "names"
			if len(ts) > 0 {
				level = ts[0].d.Level
			}
		}
		return a.previewLog(f, ts, level)
	case p.has("send"):
		if len(ts) == 0 {
			return errors.New("the log is not sent anywhere")
		}
		for _, t := range ts {
			if err := t.q.Beat(); err != nil {
				return err
			}
		}
		if a.stdinTTY() {
			a.eprintf("Sending, and comparing the log with the system's copy. That can take a minute...\n")
		}
		if err := a.sendAll(context.Background(), ts, 0, 1); err != nil && !errors.Is(err, shiplog.ErrBusy) {
			return err
		}
		return a.logToStatus(p, ts)
	case to == "" && level == "":
		return a.logToStatus(p, ts)
	}
	if err := a.loosen("changing where the log goes"); err != nil {
		return err
	}
	pol, _ := policy.Current()
	if own == nil && company != nil && (to == "off" || to == "") {
		return fmt.Errorf("your company's policy sends the log to %s, at level %s; that can't be changed here%s. Your own address can go with it: ocluso log --to URL",
			company.d.URL.Host, company.d.Level, pol.Ask())
	}
	if to == "off" {
		return a.logToOff(f, own)
	}
	if to == "" {
		if own == nil {
			return usagef("--level goes with an address: ocluso log --to URL --level full")
		}
		to = own.d.URL.String()
	}
	return a.logToOn(p, f.Settings.LogTo, own, company, to, firstNonEmpty(level, "names"))
}

func (a *App) logToOn(p *args, old *store.LogTo, before, company *logTarget, to, level string) error {
	u, err := shiplog.ParseDest(to)
	if err != nil {
		return usagef("%v", err)
	}
	s := &store.LogTo{URL: u.String(), Level: level, Store: keyring.PlatformDefault(), Service: config.KeychainService()}
	var ca []byte                                                   // the server's own certificates
	if old != nil && before != nil && before.d.URL.Host == u.Host { // what belongs to this server stays
		s.CAFile, s.CASum, s.Store, s.Service = old.CAFile, old.CASum, old.Store, old.Service
	}
	switch c := p.str("ca-file"); {
	case c != "":
		if ca, err = certificates(c); err != nil {
			return err
		}
		s.CAFile, s.CASum = logCAPath(filepath.Base(c), ca), sum(ca)
	case p.has("ca-file"): // --ca-file "": none any more
		s.CAFile, s.CASum = "", ""
	case s.CAFile != "":
		if ca, err = os.ReadFile(s.CAFile); err != nil {
			return err
		}
		if sum(ca) != s.CASum {
			return fmt.Errorf("the certificate file %s has changed; if that is right, add --ca-file %s", printable(s.CAFile), shellQuote(s.CAFile))
		}
	}
	what := "the time, the key's name, who used it (you or which AI agent) and whether it worked"
	if level != "names" {
		what += ", and the program, the folder and how long it took"
	}
	if level == "trace" {
		what += ".\nLevel trace also sends who and where you are: your user name, this computer's name, the id of the AI agent's conversation, the MCP app, the repository or host a key went to, " +
			"why one was refused, and a fingerprint of each key (SHA-256, or the AWS access key id), so that a leaked key can be traced back to this computer"
	}
	a.printf("From now on, ocluso sends every use of a key to %s: %s.\nNever a key itself. See exactly what: ocluso log --to --preview --level %s\n", u.Host, what, level)
	if company != nil {
		a.printf("Your company's policy sends it to %s as well, at level %s; that goes on as before.\n", company.d.URL.Host, company.d.Level)
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("nothing changed: re-run with --yes")
		}
		if !a.confirm("Switch it on?") {
			return errors.New("aborted; nothing changed")
		}
	}
	token := ""
	switch {
	case u.Scheme == "syslog+tls":
	case p.has("stdin"), a.stdinTTY() && logToken(s, u) == "" && a.confirm("Does "+u.Host+" want a token?"):
		if token, err = a.readValue(p, "the token for "+u.Host, nil); err == nil {
			err = validateValue(token)
		}
		if err != nil {
			return err
		}
	default:
		token = logToken(s, u) // the one from last time
	}
	if strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return errors.New("that can't be a token")
	}
	// Try it before relying on it.
	try := &shiplog.Dest{URL: u, Level: level, Token: token}
	pol, _ := policy.Current()
	if try.CA, err = pol.CA(); err != nil {
		return err
	}
	if len(ca) > 0 {
		try.CA = append(append(append([]byte{}, try.CA...), '\n'), ca...)
	}
	x, err := ownQueue().Info()
	if err != nil {
		return err
	}
	test, _ := json.Marshal(shiplog.Record{Device: x.Device, Time: a.Now().UTC(), Event: "test", Version: Version})
	if err := try.Send(context.Background(), [][]byte{test}); err != nil {
		return fmt.Errorf("not switched on: %w", err)
	}
	if before != nil && before.d.URL.Host != u.Host {
		if err := a.tellOff(); err != nil {
			a.eprintf("%s could not be told that it gets nothing more: %v\n", before.d.URL.Host, err)
		}
	}
	b, err := logStore(s)
	if err != nil {
		return err
	}
	if token != "" {
		if err := b.Set(logTokenName, u.Host+" "+token); err != nil {
			return err
		}
	}
	if p.str("ca-file") != "" {
		if err := os.MkdirAll(filepath.Dir(s.CAFile), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(s.CAFile, ca, 0o600); err != nil {
			return err
		}
	}
	if err := a.update(func(f *store.File) error { f.Settings.LogTo = s; return nil }); err != nil {
		return err
	}
	tidyLogCA(s.CAFile)
	moveOwnQueue(company == nil)
	ownQueue().Beat()
	a.audit(audit.Entry{Event: "log-to", Via: "cli", Result: "on: " + u.String() + " (" + level + ")"})
	x, _ = ownQueue().Info()
	a.printf("On. This device is %s there. Switch it off: ocluso log --to off\n", x.Device)
	return nil
}

// Ocluso keeps a copy of the certificates of the person's own log server: the
// file they chose may be in Downloads, where it doesn't stay, and where the
// sender would have to ask for access. The folder has the content's hash in
// its name, so a new copy never overwrites the one in use.
func logCADir() string { return filepath.Join(config.Dir(), "log-ca") }

func logCAPath(name string, ca []byte) string {
	return filepath.Join(logCADir(), sum(ca)[:12], name)
}

// tidyLogCA removes the copies that are not in use.
func tidyLogCA(used string) {
	copies, _ := filepath.Glob(filepath.Join(logCADir(), "*", "*"))
	for _, c := range copies {
		if c != used {
			os.Remove(c)
			os.Remove(filepath.Dir(c)) // only if it is empty
		}
	}
	os.Remove(logCADir())
}

// certificates reads a file as PEM or DER and returns only its certificates,
// as PEM: a private key in the same file is not copied.
func certificates(file string) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const most = 4 << 20 // a whole system's certificates are a quarter of a megabyte
	b, err := io.ReadAll(io.LimitReader(f, most))
	if err != nil {
		return nil, err
	}
	var out []byte
	add := func(der []byte) {
		if cs, err := x509.ParseCertificates(der); err == nil {
			for _, c := range cs {
				out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
			}
		}
	}
	for rest := b; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			add(block.Bytes)
		}
	}
	if out == nil {
		add(b)
	}
	if out == nil {
		return nil, fmt.Errorf("%s holds no certificate", printable(file))
	}
	return out, nil
}

// tellOff tells the person's own receiver that it gets nothing more: that is
// an event too. Event log-to is always about the person's own address; the
// company's is in its policy.
func (a *App) tellOff() error {
	a.audit(audit.Entry{Event: "log-to", Via: "cli", Result: "off"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := a.runSender(ctx, "you", 0, nil)
	for i := 0; errors.Is(err, shiplog.ErrBusy) && i < 40; i++ { // the sender is at it already
		time.Sleep(100 * time.Millisecond)
		err = a.runSender(ctx, "you", 0, nil)
	}
	return err
}

func (a *App) logToOff(f *store.File, own *logTarget) error {
	if own == nil {
		a.printf("The log is not sent anywhere.\n")
		return nil
	}
	d := own.d
	err := a.tellOff()
	if err := a.update(func(f *store.File) error { f.Settings.LogTo = nil; return nil }); err != nil {
		return err
	}
	if b, err := logStore(f.Settings.LogTo); err == nil {
		b.Delete(logTokenName)
	}
	tidyLogCA("")
	ownQueue().Clear()
	a.printf("Off. Nothing more is sent to %s.\n", d.URL.Host)
	if err != nil {
		a.printf("It could not be told (%v), so the last entries may be missing there.\n", err)
	}
	return nil
}

// destStatus is one place in `ocluso log --to --json`.
type destStatus struct {
	To    string `json:"to"`
	Level string `json:"level"`
	By    string `json:"by"`
	CA    string `json:"ca,omitempty"` // the name of the file with the server's own certificates
	shiplog.Info
}

func (a *App) logToStatus(p *args, ts []logTarget) error {
	var all []destStatus
	for _, t := range ts {
		x, err := t.q.Info()
		if err != nil {
			return err
		}
		all = append(all, destStatus{t.d.URL.String(), t.d.Level, t.by, t.ca, x})
	}
	if p.has("json") {
		// The first place at the top, as before there could be two.
		first := destStatus{}
		if len(all) > 0 {
			first = all[0]
		} else if x, err := ownQueue().Info(); err == nil {
			first.Info = x
		}
		return json.NewEncoder(a.Stdout).Encode(struct {
			On bool `json:"on"`
			destStatus
			Destinations []destStatus `json:"destinations"`
		}{len(all) > 0, first, append([]destStatus{}, all...)})
	}
	if len(all) == 0 {
		a.printf("The activity log stays on this machine. To send it somewhere too: ocluso log --to https://logs.example.com/ocluso\n")
		return nil
	}
	for i, x := range all {
		if i > 0 {
			a.printf("\n")
		}
		who := "you switched it on"
		if x.By == "company" {
			who = "set by your company's policy"
		}
		a.printf("Your activity is sent to %s (%s).\n", x.To, who)
		a.printf("  what           %s. See it: ocluso log --to --preview --level %s\n", "level "+x.Level+": "+levelSays[x.Level], x.Level)
		if x.CA != "" {
			a.printf("  certificate    %s, the server's own\n", printable(x.CA))
		}
		a.printf("  this device    %s\n", firstNonEmpty(x.Device, "no id yet"))
		last := "never"
		if x.OK != nil {
			last = x.OK.Local().Format("2 Jan 2006 15:04")
		}
		a.printf("  last success   %s\n  waiting        %s\n", last, plural(int(x.Backlog), "entry"))
		if x.Dropped > 0 {
			a.printf("  given up       %s, because the queue was full\n", plural(int(x.Dropped), "entry"))
		}
		if x.Refused > 0 {
			a.printf("  refused        %s in the last day, set aside so that the rest arrives: %s\n", plural(int(x.Refused), "entry"), printable(firstNonEmpty(x.RefusedWhy, "no reason given")))
		}
		if x.Error != "" {
			a.printf("  problem        %s. It is tried again by itself; now: ocluso log --to --send\n", printable(x.Error))
		}
	}
	return nil
}

// previewLog prints lines exactly as they would be sent.
func (a *App) previewLog(f *store.File, ts []logTarget, level string) error {
	es, err := audit.Read(audit.Filter{Limit: 10})
	if err != nil {
		return err
	}
	q := ownQueue()
	for _, t := range ts {
		if t.d.Level == level {
			q = t.q
			break
		}
	}
	x, err := q.Info()
	if err != nil {
		return err
	}
	enc := json.NewEncoder(a.Stdout)
	for i, e := range es {
		if e.Extra && level != "trace" {
			continue
		}
		r := logRecord(e, level, f)
		r.Device, r.Seq = firstNonEmpty(x.Device, "random-id"), x.Seq+int64(i)+1
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	beat := signOfLife(level, f)
	beat.Device, beat.Seq, beat.Time, beat.Event = firstNonEmpty(x.Device, "random-id"), x.Seq+int64(len(es))+1, a.Now().UTC(), "heartbeat"
	return enc.Encode(beat)
}

// logTo reports on sending, for doctor.
func (d *doctor) logTo() {
	for _, t := range logTargets(d.f) {
		d.logTarget(t)
	}
}

func (d *doctor) logTarget(t logTarget) {
	title := "Activity sent to " + t.d.URL.Host
	x, err := t.q.Check()
	_, setup := logDestReady(d.f, t.by)
	who := "you switched it on"
	if t.by == "company" {
		who = "by your company's policy"
	}
	fix := "ocluso log --to --send"
	switch {
	case err != nil:
		d.warn("log-to", title, "it can't be queued: "+err.Error(), "check the folder "+d.path(t.q.Dir))
	case x.Dropped > 0:
		d.warn("log-to", title, queueProblem(t.q), fix)
	case setup != nil:
		d.warn("log-to", title, "nothing can be sent: "+printable(setup.Error()), "ocluso log --to")
	case x.Oldest != nil && time.Since(*x.Oldest) > 24*time.Hour:
		d.warn("log-to", title, "entries have been waiting for more than a day: "+printable(firstNonEmpty(x.Error, "no error so far")), fix)
	case x.Refused > 0:
		d.warn("log-to", title, fmt.Sprintf("%s refused %s; they were set aside so that the rest arrives: %s", t.d.URL.Host, plural(int(x.Refused), "entry"), printable(firstNonEmpty(x.RefusedWhy, "no reason given"))), "ocluso log --to")
	default:
		d.ok("log-to", title, fmt.Sprintf("%s, level %s (%s); %s waiting", who, t.d.Level, levelSays[t.d.Level], plural(int(x.Backlog), "entry")))
	}
}

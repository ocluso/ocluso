package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/eswatch"
	"github.com/DeeAjayi/ocluso/internal/running"
)

// The keychain watch's root side (docs/KEYCHAIN_WATCH.md). With the Vault
// installed with --keychain-watch, a second LaunchDaemon, run as root, starts
//
//	/Library/PrivilegedHelperTools/com.ocluso.keychain-watch _keychain-watch --eslogger /usr/bin/eslogger ...
//
// which starts `eslogger exec fork exit` itself and reads what it prints. It
// writes each read it finds to the spool, and what state it is in to
// status.json, both root's and readable by all. It never stops for a failing
// eslogger: it says why it is off, and tries again later, so that launchd
// doesn't start it over and over.

// keychainWatchDir is the root side's folder: only root can add to it, like
// the broker's /var/db/ocluso-broker. The tests give it another.
var keychainWatchDir = func() string { return systemWatchDir }

const systemWatchDir = "/var/db/ocluso-watch"

func keychainSpool() string       { return filepath.Join(keychainWatchDir(), "keychain-reads.jsonl") }
func keychainWatchStatus() string { return filepath.Join(keychainWatchDir(), "status.json") }

// How long the daemon waits before it tries eslogger again, at first and at
// most; and how often it says it is still there. Tests make them short.
var (
	watchRetry     = 30 * time.Second
	watchRetryMost = 10 * time.Minute
	watchBeat      = time.Minute
)

// watchStale: a status that says "on" and is older than this is a daemon
// that stopped without saying so.
const watchStale = 3 * time.Minute

// watchStatus is status.json: what the root side is doing. Never a value,
// and no command: names of programs at most, in Warning.
type watchStatus struct {
	On       bool      `json:"on"`
	Reason   string    `json:"reason,omitempty"` // why it is off, in words
	Since    time.Time `json:"since"`            // when it went on, or off
	Checked  time.Time `json:"checked"`          // its last word; every minute while on
	PID      int       `json:"pid,omitempty"`
	Eslogger string    `json:"eslogger,omitempty"`
	Reads    int64     `json:"reads"`             // reads found since it went on
	Warning  string    `json:"warning,omitempty"` // the last warning, while on
	Version  string    `json:"version,omitempty"` // the ocluso it runs
}

// watchDaemon is the loop the LaunchDaemon runs. It returns when it is told
// to stop, or with once after eslogger ended the first time.
func (a *App) watchDaemon(esl, vault, spool, status string, t eswatch.Trust, once bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	var mu sync.Mutex
	st := watchStatus{PID: os.Getpid(), Eslogger: esl, Version: Version}
	save := func() {
		mu.Lock()
		st.Checked = a.Now().UTC()
		b, _ := json.MarshalIndent(st, "", "  ")
		mu.Unlock()
		if err := writeRootFile(status, append(b, '\n')); err != nil {
			fmt.Fprintf(a.Stderr, "ocluso: keychain watch: %v\n", err)
		}
	}
	lastOff := ""
	off := func(why string, tell bool) {
		mu.Lock()
		changed := st.On || st.Reason != why
		st.On, st.Reason, st.Warning = false, why, ""
		if changed {
			st.Since = a.Now().UTC()
		}
		mu.Unlock()
		save()
		fmt.Fprintf(a.Stderr, "ocluso: keychain watch off: %s\n", why)
		if tell && why != lastOff { // once per reason: a retry that fails the same way is no news
			lastOff = why
			_ = appendSpool(spool, watchRecord{Time: a.Now().UTC(), Kind: "off", Warn: "the keychain watch is off: " + why})
		}
	}
	wait := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	backoff := watchRetry
	for ctx.Err() == nil {
		if vault != "" {
			if _, err := os.Stat(vault); err != nil {
				off("the Vault isn't installed here (no "+vault+"); the watch runs only beside it", true)
				if once || !wait(watchRetryMost) {
					break
				}
				continue
			}
		}
		if fi, err := os.Stat(esl); err != nil || fi.IsDir() {
			off("there is no eslogger at "+esl+": it comes with macOS 13 and later", true)
			if once || !wait(watchRetryMost) {
				break
			}
			continue
		}
		began := a.Now()
		why := a.runEslogger(ctx, esl, spool, t, func() {
			mu.Lock()
			st.On, st.Reason, st.Since, st.Reads, st.Warning = true, "", a.Now().UTC(), 0, ""
			mu.Unlock()
			if lastOff != "" {
				lastOff = ""
				_ = appendSpool(spool, watchRecord{Time: a.Now().UTC(), Kind: "on", Warn: "the keychain watch is on again"})
			}
			save()
		}, func(found bool, warning string) {
			mu.Lock()
			if found {
				st.Reads++
			}
			if warning != "" {
				st.Warning = warning
			}
			mu.Unlock()
		}, save)
		if ctx.Err() != nil {
			break
		}
		off(why, true)
		if once {
			return nil
		}
		if strings.Contains(why, "schema_version") {
			<-ctx.Done() // until an update of ocluso restarts it: trying again reads the same
			break
		}
		if a.Now().Sub(began) > watchRetryMost {
			backoff = watchRetry // it ran a good while: this is a new failure
		}
		if !wait(backoff) {
			break
		}
		backoff = min(2*backoff, watchRetryMost)
	}
	if ctx.Err() != nil { // a restart or shutdown: no news, but not "on" either
		off("its daemon was stopped, by launchd or a person", false)
	}
	return nil
}

// runEslogger runs eslogger until it ends, and says why it ended. on is
// called once it started, seen for each read and warning, beat every minute.
func (a *App) runEslogger(ctx context.Context, esl, spool string, t eswatch.Trust, on func(), seen func(bool, string), beat func()) string {
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(run, esl, "exec", "fork", "exit")
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	errb := &tailBuffer{max: 4 << 10}
	cmd.Stderr = errb
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "eslogger could not be started: " + err.Error()
	}
	if err := cmd.Start(); err != nil {
		return "eslogger could not be started: " + err.Error()
	}
	var schema atomic.Value // why it stopped reading, if the schema changed
	w := eswatch.New(t)
	w.Now = a.Now
	tick := time.NewTicker(watchBeat)
	defer tick.Stop()
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				beat()
			}
		}
	}()
	// It is on once eslogger prints: without Full Disk Access it ends first.
	_ = w.Run(&onFirst{r: out, on: on}, func(f eswatch.Finding) {
		if schema.Load() != nil {
			return // what is still in the buffer was read with the fields of another schema
		}
		f = maskFinding(f)
		if err := appendSpool(spool, watchRecord{Time: f.Time, Read: &f}); err != nil {
			fmt.Fprintf(a.Stderr, "ocluso: keychain watch: %v\n", err)
		}
		seen(true, "")
	}, func(x eswatch.Warning) {
		if schema.Load() != nil {
			return
		}
		if strings.HasPrefix(x.Kind, "schema-") {
			// Reading on with fields that may have moved would miss reads quietly.
			schema.Store(schemaWhy(x.Kind))
			cancel()
			_ = out.Close() // read no further, even if a child of eslogger keeps its end open
			return
		}
		_ = appendSpool(spool, watchRecord{Time: a.Now().UTC(), Warn: x.Text, Kind: x.Kind})
		seen(false, x.Text)
	})
	close(done)
	err = cmd.Wait()
	if why, ok := schema.Load().(string); ok {
		return why
	}
	if ctx.Err() != nil {
		return "stopped"
	}
	return esloggerWhy(err, errb.String())
}

// schemaWhy is the reason the watch went off for eslogger's schema_version.
func schemaWhy(kind string) string {
	v := strings.TrimPrefix(kind, "schema-")
	if v == "none" {
		return "eslogger's output has no schema_version any more, so it may have changed. The watch stopped rather than miss reads without saying so; an ocluso that knows the new output turns it on again"
	}
	return fmt.Sprintf("eslogger's output is schema_version %s, and this ocluso reads %d. The watch stopped rather than miss reads without saying so; an ocluso that knows the new output turns it on again",
		v, eswatch.Schemas[len(eswatch.Schemas)-1])
}

// esloggerWhy says, in words, why eslogger ended. Its messages name the
// Endpoint Security error (es_new_client_result_t); those are what is matched.
// They were not seen on a real Mac: no eslogger was run while this was written.
func esloggerWhy(err error, stderr string) string {
	said := lastLines(stderr, 2)
	low := strings.ToLower(stderr)
	exe, _ := os.Executable()
	switch {
	case strings.Contains(low, "not_permitted") || strings.Contains(low, "not permitted") || strings.Contains(low, "full disk access") || strings.Contains(low, "tcc"):
		return "eslogger has no Full Disk Access. An administrator gives it in System Settings › Privacy & Security › Full Disk Access: + and Cmd-Shift-G, " + exe + " (eslogger said: " + said + ")"
	case strings.Contains(low, "not_privileged") || strings.Contains(low, "must be run as root") || strings.Contains(low, "requires root"):
		return "eslogger must run as root, and this watch isn't root (eslogger said: " + said + ")"
	case strings.Contains(low, "too_many_clients"):
		return "the Mac has too many Endpoint Security clients running (eslogger said: " + said + ")"
	case strings.Contains(low, "not_entitled") || strings.Contains(low, "entitlement"):
		return "eslogger isn't allowed to use Endpoint Security on this Mac (eslogger said: " + said + ")"
	}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee) && said != "":
		return fmt.Sprintf("eslogger stopped (%s): %s", ee, said)
	case err != nil && said != "":
		return fmt.Sprintf("eslogger stopped (%v): %s", err, said)
	case err != nil:
		return fmt.Sprintf("eslogger stopped (%v)", err)
	case said != "":
		return "eslogger ended: " + said
	}
	return "eslogger ended without saying why"
}

// onFirst calls on before it gives the first bytes read from r.
type onFirst struct {
	r    io.Reader
	on   func()
	done bool
}

func (o *onFirst) Read(p []byte) (int, error) {
	n, err := o.r.Read(p)
	if n > 0 && !o.done {
		o.done = true
		o.on()
	}
	return n, err
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	b   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = t.b[len(t.b)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.ToValidUTF8(t.b, []byte("?")))
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return printable(strings.TrimSpace(strings.Join(lines, " ")))
}

// writeRootFile replaces path in one rename, readable by all: the daemon is
// root, and the person's ocluso reads it.
func writeRootFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".status-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	err = errors.Join(err, tmp.Chmod(0o644), tmp.Close())
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// splitTrust sorts the files given as ocluso's: a file only root can replace,
// in folders only root can change, is ocluso by its path; any other is only
// a claim, for the person's log to back up (eswatch.Trust.Unproven).
func splitTrust(paths []string) (sure, unproven []string) {
	for _, p := range paths {
		if rootsAlong(p) {
			sure = append(sure, p)
		} else {
			unproven = append(unproven, p)
		}
	}
	return sure, unproven
}

// rootsAlong reports whether only root can change path, or any folder above it.
func rootsAlong(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	if real, err := filepath.EvalSymlinks(path); err == nil && real != path {
		return false // the link could be changed to point elsewhere, or eslogger names the real file
	}
	for p := path; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != rootUID || fi.Mode()&0o022 != 0 {
			return false
		}
		if p == "/" {
			return true
		}
	}
}

// keychainWatchReport is what `ocluso broker status` says of the watch.
type keychainWatchReport struct {
	Installed bool      `json:"installed"`
	On        bool      `json:"on"`
	Reason    string    `json:"reason,omitempty"` // why it is off
	Since     time.Time `json:"since,omitzero"`
	Checked   time.Time `json:"checked,omitzero"`
	Reads     int64     `json:"reads"`
	Warning   string    `json:"warning,omitempty"`
	Fix       string    `json:"fix,omitempty"`
}

// keychainWatchPlist is the watch's LaunchDaemon, as the install writes it.
const keychainWatchPlist = "/Library/LaunchDaemons/com.ocluso.keychain-watch.plist"

func (a *App) keychainWatchReport() keychainWatchReport {
	r := keychainWatchReport{}
	b, err := os.ReadFile(keychainWatchStatus())
	if err != nil {
		if _, perr := os.Stat(keychainWatchPlist); perr == nil {
			r.Installed, r.Reason = true, "its LaunchDaemon is there, but it has written no status: it hasn't run"
			r.Fix = "sudo launchctl kickstart -k system/com.ocluso.keychain-watch"
		}
		if !r.Installed {
			r.Fix = "ocluso broker install --keychain-watch: a script to read, then run with sudo"
		}
		return r
	}
	r.Installed = true
	var st watchStatus
	if err := json.Unmarshal(b, &st); err != nil {
		r.Reason = "its status file can't be read: " + err.Error()
		return r
	}
	r.On, r.Reason, r.Since, r.Checked, r.Reads, r.Warning = st.On, st.Reason, st.Since, st.Checked, st.Reads, st.Warning
	if err := rootsOnly(keychainWatchStatus()); err != nil && keychainWatchDir() == systemWatchDir {
		r.On, r.Reason = false, err.Error()
	}
	if r.On && a.Now().Sub(st.Checked) > watchStale {
		r.On, r.Reason = false, "its daemon has said nothing since "+st.Checked.Local().Format("2 Jan 15:04")+": it may have stopped"
	}
	if !r.On {
		r.Fix = "sudo launchctl kickstart -k system/com.ocluso.keychain-watch"
		if strings.Contains(r.Reason, "Full Disk Access") || strings.Contains(r.Reason, "schema_version") {
			r.Fix = "" // the reason says what to do
		}
	}
	return r
}

// keychainWatchOn: the root side is installed and has said so. Then the
// person's ocluso marks its own reads, and the sweep collects.
func keychainWatchOn() bool {
	_, err := os.Stat(keychainWatchStatus())
	return err == nil
}

// ownMarked: this process wrote its line for the keychain watch.
var ownMarked atomic.Bool

// markOwnReads is keyring.BeforeRead: once per process, a line in the log
// before ocluso first starts security, op or secret-tool, so that the
// person's ocluso can tell the watch's "unproven" reads by this process as
// its own (provenByLog). Only while the watch is on; never a name or value.
func (a *App) markOwnReads() {
	if !ownMarked.CompareAndSwap(false, true) || !keychainWatchOn() {
		return
	}
	audit.Log(audit.Entry{Event: "keychain-own", Actor: a.actor(), Via: "cli", Extra: true,
		Result: "ocluso reads its own keys in this process; the keychain watch matches its reads to this line"})
}

// provenByLog takes out the "unproven" reads that the log shows ocluso
// making: a line from that very process, after it started (a pid is used
// again) and not long after the read.
func provenByLog(recs []watchRecord) (kept []watchRecord, proven int) {
	pids := map[int]bool{}
	for _, r := range recs {
		if r.Read != nil && r.Read.Ocluso == "unproven" {
			for _, p := range logWriters(r.Read) {
				pids[p.PID] = true
			}
		}
	}
	if len(pids) == 0 {
		return recs, 0
	}
	lines := map[int][]time.Time{}
	_ = audit.Each(func(e audit.Entry) {
		if pids[e.PID] && e.Via != "watch" {
			lines[e.PID] = append(lines[e.PID], e.Time)
		}
	})
	for _, r := range recs {
		if r.Read == nil || r.Read.Ocluso != "unproven" {
			kept = append(kept, r)
			continue
		}
		f := r.Read
		ok := false
		for _, p := range logWriters(f) {
			from, to := f.Time.Add(-10*time.Minute), f.Time.Add(5*time.Minute)
			if !p.Start.IsZero() {
				from = p.Start.Add(-running.Slack)
			}
			for _, t := range lines[p.PID] {
				if !t.Before(from) && !t.After(to) {
					ok = true
				}
			}
		}
		if ok {
			proven++
		} else {
			kept = append(kept, r)
		}
	}
	return kept, proven
}

// logWriters are the processes whose line in the log would make f ocluso's:
// the one that started the tool, and, when that is a fork of ocluso about to
// become the tool (fork, then exec), the ocluso process it was forked from,
// which is the one that writes the log. Each with its start, when known.
func logWriters(f *eswatch.Finding) []eswatch.Proc {
	out := []eswatch.Proc{f.Reader}
	if p := f.Reader.PPID; p > 1 {
		up := eswatch.Proc{PID: p}
		if len(f.Chain) > 0 && f.Chain[0].PID == p {
			up = f.Chain[0]
		}
		out = append(out, up)
	}
	return out
}

// oclusoPID is the process an unproven read's alert names: the one whose line
// in the log was looked for.
func oclusoPID(f *eswatch.Finding) eswatch.Proc {
	if len(f.Chain) > 0 && f.Chain[0].PID == f.Reader.PPID && f.Chain[0].Exe == f.Reader.Exe {
		return f.Chain[0]
	}
	return f.Reader
}

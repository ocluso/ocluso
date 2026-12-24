package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dialog"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/shims"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// The sweep looks for what no command of ocluso's sees happen, and makes alerts
// of it:
//   - the Touch ID helper refused a program that isn't ocluso (kind touch-id).
//     The helper writes that to the system log; it is read back with `log show`;
//   - a guard hook, a shim or the shell lines went or changed, and ocluso
//     didn't do it (kind protection).
//
// The app runs `ocluso _sweep` every minute; `ocluso alerts` runs it too.
// Like the rest of the alerts it is a clue, not a lock: a program running as
// the user can edit sweep.json as well as the files it watches.

func sweepFile() string { return filepath.Join(config.Dir(), "sweep.json") }

// sweepState is what the sweep remembers from one run to the next.
type sweepState struct {
	// TouchID: the system log was read up to here.
	TouchID time.Time `json:"touch_id_read"`
	// Guards: each guard's print when last looked at. "" = it wasn't there.
	Guards map[string]string `json:"guards"`
}

// updateSweep changes the sweep's state under a lock. A sweep that is already
// running is not waited for: there is nothing new for a second one.
func updateSweep(fn func(*sweepState)) error {
	path := sweepFile()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	for try := 0; syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; try++ {
		if try == 40 {
			return alerts.ErrBusy
		}
		time.Sleep(5 * time.Millisecond)
	}
	st := &sweepState{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, st)
	}
	fn(st)
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".sweep-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	if err = errors.Join(err, tmp.Chmod(0o600), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// cmdSweep is run by the app every minute. It prints nothing and never fails.
func (a *App) cmdSweep(in []string) error {
	if len(in) > 0 {
		return usagef("usage: ocluso _sweep")
	}
	a.sweep(true)
	return nil
}

// sweep looks for changed guards and, with readLog, the helper's refusals in
// the system log, and tells the user what it found.
func (a *App) sweep(readLog bool) {
	if _, err := os.Stat(rulesPath()); readLog && err == nil {
		a.clockCheck() // the app runs this every minute
	}
	if readLog {
		a.lockdownSweep("")    // a locked agent whose settings loosened: within the app's minute
		a.recordSweep()        // ocluso's record of its settings, checked with the Touch ID helper
		if keychainWatchOn() { // what the root side's keychain watch found since the last look
			if _, _, err := a.collectKeychainReads(keychainSpool(), keychainWatchDir() == systemWatchDir); err != nil {
				fmt.Fprintf(a.Stderr, "ocluso: keychain watch: %v\n", err)
			}
		}
	}
	var items []alerts.Item
	_ = updateSweep(func(st *sweepState) {
		items = append(items, a.guardChanges(st, a.guards(nil))...)
		if readLog {
			items = append(items, a.touchIDRefusals(st)...)
		}
	})
	if len(items) == 0 {
		return
	}
	_ = alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool {
		for _, it := range items {
			s.Tell(it)
		}
		return true
	})
}

// ownChange runs fn, which changes ocluso's own guards: setup, teardown, the
// shims. What changed before is told first; what fn changes is not news. f is
// the store as fn leaves it, when it isn't saved yet; nil reads it.
func (a *App) ownChange(f *store.File, fn func() error) error {
	a.sweep(false)
	err := fn()
	gs := a.guards(f)
	_ = updateSweep(func(st *sweepState) {
		st.Guards = map[string]string{}
		for _, g := range gs {
			st.Guards[g.ID] = g.Print
		}
	})
	return err
}

// guards are setup's guards and a shim for each command bound to a key in f,
// or in the store when f is nil.
func (a *App) guards(f *store.File) []setup.Guard {
	none, _ := parse(nil, setupSpecs, false)
	var gs []setup.Guard
	if o, err := a.setupOptions(none); err == nil {
		gs = setup.Guards(o)
	}
	if f == nil {
		f, _ = a.load()
	}
	if f != nil {
		for _, c := range f.Commands() {
			p := filepath.Join(config.ShimDir(), c)
			g := setup.Guard{ID: "shim:" + c, What: "The shim that hands keys to " + c, File: p}
			if bin := shims.Target(config.ShimDir(), c); bin != "" {
				g.Print = bin // a shim that starts another program is a changed one
			} else if b, err := os.ReadFile(p); err == nil {
				g.Print = fmt.Sprintf("not a shim: %x", sha256.Sum256(b))
			}
			gs = append(gs, g)
		}
	}
	return gs
}

// guardChanges compares the guards with what st remembers, and remembers them.
// A guard that went or changed is news; one that came is not. The first time,
// and for a guard that is new to the list, there is nothing to compare with.
func (a *App) guardChanges(st *sweepState, gs []setup.Guard) (out []alerts.Item) {
	first := st.Guards == nil
	now := a.Now().UTC()
	seen := map[string]string{}
	for _, g := range gs {
		seen[g.ID] = g.Print
		was, known := st.Guards[g.ID]
		if first || !known || was == "" || was == g.Print {
			continue
		}
		it := alerts.Item{ID: audit.NewID(), At: now, Kind: "protection", File: tilde(g.File)}
		it.Why = g.What + " was removed"
		if g.Print != "" {
			it.Why = g.What + " was changed"
		}
		if fi, err := os.Stat(g.File); err == nil && fi.ModTime().Before(now) && now.Sub(fi.ModTime()) < 7*24*time.Hour {
			it.Happened = fi.ModTime().UTC()
		}
		out = append(out, it)
	}
	st.Guards = seen
	return out
}

// touchIDLog returns what the Touch ID helper wrote to the system log since
// then, as `log show --style ndjson` gives it. It is the only way to read the
// system log back that is there on every Mac, and needs no rights. Reading a
// minute of it takes well under a second.
var touchIDLog = func(since time.Time) ([]byte, error) {
	if runtime.GOOS != "darwin" || audit.TestsOptOut() { // the e2e tests must not find this Mac's own lines
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/usr/bin/log", "show", "--style", "ndjson", "--start", since.Local().Format("2006-01-02 15:04:05"),
		"--predicate", `subsystem == "dev.ocluso" AND category == "touch-id"`)
	c.Env = []string{"PATH=/usr/bin:/bin"}
	return c.Output()
}

// The line written by logNotOcluso in touchid/main.swift.
var notOclusoLine = regexp.MustCompile(`^refused not-ocluso pid=(\d+) path=(.*)$`)

// touchIDRefusals reads the helper's refusals since st.TouchID, at most a day
// back. Lines from the moment the read started on are left for the next one,
// so none is counted twice.
func (a *App) touchIDRefusals(st *sweepState) (out []alerts.Item) {
	now := a.Now().UTC()
	since := st.TouchID
	if since.IsZero() || now.Sub(since) > 24*time.Hour {
		since = now.Add(-24 * time.Hour)
	}
	b, err := touchIDLog(since)
	if err != nil {
		return nil // tried again next time
	}
	st.TouchID = now
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var l struct {
			Timestamp    string `json:"timestamp"`
			Subsystem    string `json:"subsystem"`
			Category     string `json:"category"`
			EventMessage string `json:"eventMessage"`
		}
		if json.Unmarshal(sc.Bytes(), &l) != nil || l.Subsystem != "dev.ocluso" || l.Category != "touch-id" {
			continue
		}
		at, err := time.Parse("2006-01-02 15:04:05.999999-0700", l.Timestamp)
		m := notOclusoLine.FindStringSubmatch(l.EventMessage)
		if err != nil || m == nil || at.Before(since) || !at.Before(now) {
			continue
		}
		path := dialog.Clean(m[2], 300)
		it := alerts.Item{ID: audit.NewID(), At: now, Kind: "touch-id", From: path, Happened: at.UTC()}
		if path == "" {
			it.From = "a program that had already ended"
		}
		it.Why = "A program that isn't ocluso tried to open a Touch ID key: " + it.From
		out = append(out, it)
	}
	slices.SortFunc(out, func(x, y alerts.Item) int { return x.Happened.Compare(y.Happened) })
	return out
}

// protectionLine is how `ocluso alerts` says a protection or touch-id alert.
func protectionLine(it alerts.Item) string {
	s := printable(it.Why)
	if it.Kind == "protection" && it.File != "" {
		s += " (" + printable(it.File) + ")"
	}
	if !it.Happened.IsZero() {
		s += ", at " + it.Happened.Local().Format("2 Jan 15:04")
	}
	if it.Count > 1 {
		s += ", " + times(it.Count)
	}
	return strings.TrimSpace(s)
}

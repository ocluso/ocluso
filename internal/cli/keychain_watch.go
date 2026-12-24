package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/eswatch"
	"github.com/DeeAjayi/ocluso/internal/keyring"
)

// The keychain watch (docs/KEYCHAIN_WATCH.md). Its root daemon, installed
// with the Vault (ocluso broker install --keychain-watch), runs
//
//	ocluso _keychain-watch --eslogger /usr/bin/eslogger --spool FILE --status FILE --vault PLIST
//
// which starts eslogger and writes each read it finds to FILE, which only
// root can write (keychain_watch_daemon.go). The person's own ocluso reads
// that file with --collect, from the sweep, and writes what is in it to their
// log and alerts. --from reads eslogger's lines from a file or stdin instead:
// with --spool as the daemon would, without it straight to the log, for
// trying it on a file of eslogger's lines.

// spoolMax: then the file moves to FILE.1, and the one before is gone.
const spoolMax = 10 << 20

// watchRecord is one line of the spool: a read, or a warning.
type watchRecord struct {
	Time time.Time        `json:"time"`
	Warn string           `json:"warn,omitempty"`
	Kind string           `json:"kind,omitempty"` // the warning's, as eswatch.Warning
	Read *eswatch.Finding `json:"read,omitempty"`
}

// rootUID is root's; a test can say the person running it is root.
var rootUID = 0

func (a *App) cmdKeychainWatch(in []string) error {
	// What it writes decides what is news later: a read made up now would keep
	// a real one from being told.
	if err := a.refuseAgent("_keychain-watch"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"from", "", kString}, {"spool", "", kString}, {"collect", "", kBool},
		{"eslogger", "", kString}, {"status", "", kString}, {"vault", "", kString}, {"once", "", kBool},
		{"ocluso-team", "", kString}, {"ocluso-id", "", kMulti}, {"ocluso-path", "", kMulti}, {"service", "", kMulti}}, false)
	if err != nil {
		return err
	}
	modes := 0
	for _, m := range []string{"collect", "from", "eslogger"} {
		if p.has(m) {
			modes++
		}
	}
	if len(p.pos) > 0 || modes != 1 {
		return usagef("usage: ocluso _keychain-watch --eslogger PATH [--spool FILE] [--status FILE] [--vault PLIST] [--once] [trust], or --from FILE|- [--spool FILE] [trust], " +
			"or --collect [--spool FILE]. trust: [--ocluso-team TEAM] [--ocluso-id ID]... [--ocluso-path PATH]... [--service NAME]...")
	}
	if p.has("collect") {
		spool := firstNonEmpty(p.str("spool"), keychainSpool())
		logged, told, err := a.collectKeychainReads(spool, !p.has("spool"))
		if err != nil {
			return err
		}
		a.printf("keychain watch: %s written to the log, %s.\n", plural(logged, "line"), plural(told, "alert"))
		return nil
	}

	t := eswatch.Trust{Team: p.str("ocluso-team"), IDs: p.multi("ocluso-id"),
		Services: append([]string{config.KeychainService(), keyring.LegacyService, canaryService}, p.multi("service")...)}
	if len(t.IDs) == 0 {
		t.IDs = []string{"dev.ocluso.cli", "dev.ocluso.app"}
	}
	paths := p.multi("ocluso-path")
	if exe, err := os.Executable(); err == nil { // this build, by its path
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		paths = append(paths, exe)
	}
	// A file only root can replace is ocluso by its path; any other one is
	// only a claim, which the person's log must back up.
	t.Paths, t.Unproven = splitTrust(paths)
	if p.has("eslogger") {
		if t.Team == "" {
			t.Team = ownTeam()
		}
		return a.watchDaemon(p.str("eslogger"), p.str("vault"), firstNonEmpty(p.str("spool"), keychainSpool()),
			firstNonEmpty(p.str("status"), keychainWatchStatus()), t, p.has("once"))
	}
	var r io.Reader = a.Stdin
	if from := p.str("from"); from != "-" {
		f, err := os.Open(from)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	w := eswatch.New(t)
	w.Now = a.Now
	var recs []watchRecord
	var warns []string
	spool := p.str("spool")
	emit := func(rec watchRecord) {
		if spool == "" {
			recs = append(recs, rec)
			return
		}
		if err := appendSpool(spool, rec); err != nil {
			fmt.Fprintf(a.Stderr, "ocluso: keychain watch: %v\n", err)
		}
	}
	err = w.Run(r, func(f eswatch.Finding) {
		f = maskFinding(f)
		emit(watchRecord{Time: f.Time, Read: &f})
	}, func(x eswatch.Warning) {
		warns = append(warns, x.Text)
		emit(watchRecord{Time: a.Now().UTC(), Warn: x.Text, Kind: x.Kind})
	})
	a.printf("%s", watchSummary(w.Stats(), warns))
	if spool == "" {
		logged, told := a.tellKeychainReads(recs)
		if n := w.Stats().Unproven - countUnproven(recs); n > 0 {
			a.printf("keychain watch: %d by ocluso at a path others could change, as its log shows (left out).\n", n)
		}
		a.printf("keychain watch: %s written to the log, %s.\n", plural(logged, "line"), plural(told, "alert"))
	}
	return err
}

// watchSummary says what the watch read, and what it left out and why.
func watchSummary(st eswatch.Stats, warns []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "keychain watch: %s, %s read: %s found.\n", plural(st.Lines, "line"), plural(st.Events, "event"), plural(st.Findings, "read"))
	var left []string
	if st.Ours > 0 {
		left = append(left, fmt.Sprintf("%d by ocluso of its own keys (in its log already)", st.Ours))
	}
	if st.NoValue > 0 {
		left = append(left, fmt.Sprintf("%d that show no value", st.NoValue))
	}
	if st.Quiet > 0 {
		left = append(left, fmt.Sprintf("%d repeats of a program reading its own item", st.Quiet))
	}
	if st.Unproven > 0 {
		left = append(left, fmt.Sprintf("%d reads of ocluso's own items by a program that may be ocluso, for its log to decide", st.Unproven))
	}
	if len(left) > 0 {
		fmt.Fprintf(&b, "  Left out: %s.\n", strings.Join(left, ", "))
	}
	var lost []string
	if st.Malformed > 0 {
		lost = append(lost, plural(st.Malformed, "line")+" that aren't JSON")
	}
	if st.Missing > 0 {
		lost = append(lost, plural(st.Missing, "event")+" without a field the watch needs")
	}
	if st.Dropped > 0 {
		lost = append(lost, fmt.Sprintf("%d events the system dropped", st.Dropped))
	}
	if len(lost) > 0 {
		fmt.Fprintf(&b, "  Not read: %s.\n", strings.Join(lost, ", "))
	}
	for _, w := range warns {
		fmt.Fprintf(&b, "  Warning: %s.\n", w)
	}
	return b.String()
}

// maskFinding takes anything shaped like a key out of what is written down.
// These tools take no value on their command line for a read, but a person can
// type one anywhere, and the programs above can have been started with one.
func maskFinding(f eswatch.Finding) eswatch.Finding {
	mask := func(words []string, most int) []string {
		if words == nil {
			return nil
		}
		out := make([]string, 0, min(len(words), most))
		for _, w := range words[:min(len(words), most)] {
			out = append(out, audit.MaskCommand(w, nil))
		}
		return out
	}
	f.Args = mask(f.Args, 40)
	f.Item = audit.MaskCommand(f.Item, nil)
	f.Service = audit.MaskCommand(f.Service, nil)
	f.Reader.Args = mask(f.Reader.Args, 8)
	chain := make([]eswatch.Proc, len(f.Chain))
	for i, p := range f.Chain {
		p.Args = mask(p.Args, 8)
		chain[i] = p
	}
	f.Chain = chain
	return f
}

// appendSpool adds rec to the root daemon's file. It is root's, readable by
// all: what is in it are names and masked commands, which ps shows as well.
func appendSpool(path string, rec watchRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() > spoolMax {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return errors.Join(err, f.Close())
}

// rootsOnly checks that only root can change path and its folder. Otherwise
// any program running as the person could write reads that never happened.
func rootsOnly(path string) error {
	for _, p := range []string{filepath.Dir(path), path} {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != rootUID || fi.Mode()&0o022 != 0 || fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is not root's alone, so what is in it can't be trusted; it was not read", p)
		}
	}
	return nil
}

// watchState is how far the person's ocluso has read the spool.
type watchState struct {
	Ino    uint64 `json:"ino"`
	Offset int64  `json:"offset"`
}

func watchStateFile() string { return filepath.Join(config.Dir(), "keychain-watch.json") }

// collectKeychainReads reads what the root daemon wrote since last time, for
// this person, and tells it. own: the spool must be root's alone.
func (a *App) collectKeychainReads(spool string, own bool) (logged, told int, err error) {
	if _, err := os.Stat(spool); errors.Is(err, os.ErrNotExist) {
		if keychainWatchOn() {
			return 0, 0, nil // it is on and has found nothing yet
		}
		return 0, 0, errors.New("no keychain watch writes here (" + spool + "): it comes with the Vault, ocluso broker install --keychain-watch. See docs/KEYCHAIN_WATCH.md")
	}
	if own {
		if err := rootsOnly(spool); err != nil {
			return 0, 0, err
		}
	}
	if err := os.MkdirAll(config.Dir(), 0o700); err != nil {
		return 0, 0, err
	}
	lf, err := os.OpenFile(watchStateFile()+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return 0, 0, err
	}
	defer lf.Close()
	if syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return 0, 0, nil // another one is reading it now
	}
	var st watchState
	if b, err := os.ReadFile(watchStateFile()); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	var recs []watchRecord
	// The rest of the file before it moved to .1, then the new one.
	if old, err := os.Open(spool + ".1"); err == nil {
		if ino(old) == st.Ino && st.Ino != 0 {
			recs, _ = readSpool(old, st.Offset)
			st = watchState{}
		}
		old.Close()
	}
	f, err := os.Open(spool)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	if n := ino(f); n != st.Ino {
		st = watchState{Ino: n}
	}
	if fi, err := f.Stat(); err == nil && fi.Size() < st.Offset {
		st.Offset = 0 // made anew
	}
	more, end := readSpool(f, st.Offset)
	recs = append(recs, more...)
	st.Offset = end
	uid := os.Getuid()
	mine := recs[:0]
	for _, r := range recs {
		if r.Read == nil || r.Read.UID == uid || r.Read.UID == 0 || r.Read.UID < 0 {
			mine = append(mine, r)
		}
	}
	logged, told = a.tellKeychainReads(mine)
	b, _ := json.Marshal(st)
	return logged, told, os.WriteFile(watchStateFile(), append(b, '\n'), 0o600)
}

func ino(f *os.File) uint64 {
	if fi, err := f.Stat(); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			return uint64(st.Ino)
		}
	}
	return 0
}

// readSpool reads whole lines from offset on, and returns where the last whole
// one ended: a line still being written is read next time.
func readSpool(f *os.File, offset int64) (out []watchRecord, end int64) {
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, offset
	}
	end = offset
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return out, end // a last line without its newline is not done yet
		}
		end += int64(len(line))
		var rec watchRecord
		if json.Unmarshal(line, &rec) == nil && (rec.Read != nil || rec.Warn != "") {
			out = append(out, rec)
		}
	}
}

// tellKeychainReads writes each read to the log, and tells the person what is
// news: a program reading an item it was not seen reading before, and every
// dump. A program reading the item it keeps for itself is written down once a
// day, with no alert.
func (a *App) tellKeychainReads(recs []watchRecord) (logged, told int) {
	recs, _ = provenByLog(recs)
	if len(recs) == 0 {
		return 0, 0
	}
	now := a.Now().UTC()
	var entries []audit.Entry
	var items []alerts.Item
	decide := func(s *alerts.State) bool {
		entries, items = nil, nil
		for _, r := range recs {
			e, it, ok := a.keychainEntry(r, s, now)
			if ok {
				entries = append(entries, e)
			}
			if it != nil {
				items = append(items, *it)
			}
		}
		for _, it := range items {
			s.Tell(it)
		}
		return true
	}
	if err := alerts.Update(alertsFile(), a.firstAlerts, decide); err != nil {
		decide(a.firstAlerts()) // all of it goes in the log even so
		items = nil
		fmt.Fprintf(a.Stderr, "ocluso: keychain watch: the alerts could not be saved: %v\n", err)
	}
	for _, e := range entries {
		a.audit(e) // which masks decoys too
	}
	return len(entries), len(items)
}

// keychainEntry is the log's line for r, and its alert if it is news.
func (a *App) keychainEntry(r watchRecord, s *alerts.State, now time.Time) (e audit.Entry, it *alerts.Item, log bool) {
	if r.Warn != "" {
		e = audit.Entry{Time: r.Time, Event: "keychain-watch", Actor: "human", Via: "watch", Result: r.Warn, Extra: true}
		if r.Kind == "off" { // the same words for the same reason: repeats count up
			it = &alerts.Item{ID: audit.NewID(), Kind: "keychain", At: now, Happened: r.Time,
				Why: "The keychain watch may miss reads: it is off, because " + strings.TrimPrefix(r.Warn, "the keychain watch is off: ")}
			return e, it, true
		}
		if why := warnWhy(r.Kind); why != "" {
			it = &alerts.Item{ID: audit.NewID(), Kind: "keychain", At: now, Why: "The keychain watch may miss reads: " + why}
		}
		return e, it, true
	}
	f := r.Read
	procs := append([]eswatch.Proc{f.Reader}, f.Chain...)
	var steps []step
	who := ""
	for _, p := range procs {
		if p.Exe == "" {
			continue
		}
		steps = append(steps, stepOf(p.Exe, p.Args))
		if who == "" {
			who = agent.NameOf(p.Exe, p.Args)
		}
	}
	folder, path := "", ""
	if f.Cwd != "" {
		folder, path = whereUsed(&audit.Entry{Cwd: f.Cwd})
	}
	from, _, odd := origin(steps, folder)
	switch base := filepath.Base(f.Reader.Exe); {
	case len(steps) == 0:
		from = "a program the watch did not see start"
	case base == "ocluso" || f.Ocluso != "":
		from = printable(tilde(f.Reader.Exe)) // the file says which: a lookalike lies elsewhere
	case from == "the background":
		from = steps[0].name // only shells were seen: the app around them started before the watch
	}
	cmd := strings.Join(f.Args, " ")
	if f.Args == nil {
		cmd = f.Tool + " (its arguments were not in eslogger's output)"
	}
	why := keychainWhy(f)
	if f.Ocluso == "asked" || f.Ocluso == "item" {
		why = strings.Replace(why, " outside ocluso", "", 1)
	}
	switch f.Ocluso {
	case "asked":
		why += "; ocluso started it because it was asked to run this command"
	case "item":
		why += "; ocluso started it, but the item isn't one of ocluso's"
	case "unproven":
		p := oclusoPID(f)
		why += fmt.Sprintf("; the program is named ocluso or is at ocluso's path, but ocluso's log has no line from it (pid %d%s), so it may not be ocluso", p.PID, startedAt(p.Start))
	}
	if odd != "" {
		why += "; " + odd
	}
	result := why
	user := userName(f.UID)
	if user != "" {
		result += "; as " + user
	}
	e = audit.Entry{Time: f.Time, Event: "keychain-read", Actor: firstNonEmpty(who, "human"), Via: "watch", Command: cmd, Cwd: f.Cwd,
		PID: f.PID, Chain: chainNames(steps), Result: result, Extra: true}
	if f.Reader.Exe != "" {
		e.Parent = fmt.Sprintf("%s[%d]", filepath.Base(f.Reader.Exe), f.Reader.PID)
	}
	if f.Quiet != "" {
		k := "keychain-quiet|" + f.Reader.TeamID + "/" + f.Reader.SigningID + "|" + f.Tool + "|" + f.Item
		if at, ok := s.Known[k]; ok && now.Sub(at) < 24*time.Hour {
			return e, nil, false
		}
		s.Known[k] = now
		e.Result += "; " + f.Quiet + ", so no alert. Once a day in this log"
		return e, nil, true
	}
	it = &alerts.Item{ID: audit.NewID(), Kind: "keychain", At: now, Happened: f.Time, Who: who, From: from, Why: why,
		Command: cmd, Folder: folder, Path: path, Chain: e.Chain, User: user}
	if f.Dump || f.Verb == "?" {
		return e, it, true // never routine: each is news, repeats count up
	}
	k := "keychain|" + from + "|" + f.Tool + " " + f.Verb + "|" + f.Item
	_, seen := s.Known[k]
	s.Known[k] = now
	if seen {
		return e, nil, true
	}
	return e, it, true
}

// warnWhy is a watch warning's alert, the same words each time so that
// repeats count up; "" for one that is only written to the log.
func warnWhy(kind string) string {
	switch {
	case kind == "dropped":
		return "the system dropped events before it could read them"
	case strings.HasPrefix(kind, "missing-"):
		return "eslogger's events lack fields it needs; its output may have changed"
	case strings.HasPrefix(kind, "schema-"):
		return "eslogger's output is not the version it was written for (" + strings.TrimPrefix(kind, "schema-") + ")"
	}
	return "" // a line that isn't JSON: eslogger cut short when it stopped
}

// keychainWhy says what a read did, in plain words.
func keychainWhy(f *eswatch.Finding) string {
	item := printable(f.Item)
	switch {
	case f.Verb == "?":
		return "started " + f.Tool + ", but the watch could not see what it was asked: eslogger's output lacked its arguments"
	case f.Verb == "interactive":
		return "started security's interactive mode, so what it was asked on its input can't be seen"
	case f.Verb == "dump-keychain":
		return "dumped the keychain with its values: " + item
	case f.Tool == "security":
		return "read a keychain item outside ocluso: " + item
	case f.Tool == "op":
		return "read from 1Password outside ocluso (op " + f.Verb + "): " + firstNonEmpty(item, "an item")
	}
	return "read from the system's secret store outside ocluso (secret-tool " + f.Verb + "): " + item
}

// keychainLine is how `ocluso alerts` says a keychain alert.
func keychainLine(it alerts.Item) string {
	who := firstNonEmpty(it.From, "A program")
	if it.Who != "" && it.Who != "human" {
		who = agentLabel(it.Who, it.Client)
	}
	if it.From == "" && it.Who == "" { // a warning of the watch's own
		who = ""
	}
	s := strings.TrimSpace(who + " " + printable(it.Why))
	if it.User != "" {
		s += ", as " + printable(it.User)
	}
	if !it.Happened.IsZero() {
		s += ", at " + it.Happened.Local().Format("2 Jan 15:04")
	}
	if it.Count > 1 {
		s += ", " + times(it.Count)
	}
	return s
}

// countUnproven counts the reads still marked unproven: the log didn't back them.
func countUnproven(recs []watchRecord) (n int) {
	recs, _ = provenByLog(recs)
	for _, r := range recs {
		if r.Read != nil && r.Read.Ocluso == "unproven" {
			n++
		}
	}
	return n
}

func startedAt(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return ", started " + t.Local().Format("2 Jan 15:04:05")
}

// userName is the account of uid, as the alert names it: "root", a name, or
// "uid N" for one this Mac doesn't know; "" when the watch didn't see it.
func userName(uid int) string {
	switch {
	case uid < 0:
		return ""
	case uid == 0:
		return "root"
	}
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil && u.Username != "" {
		return u.Username
	}
	return "uid " + strconv.Itoa(uid)
}

// ownTeam is the Team ID of this program's Developer ID signature, or "":
// the daemon trusts ocluso's signature by it when it wasn't told one.
func ownTeam() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	out, _ := exec.Command("/usr/bin/codesign", "-dv", exe).CombinedOutput()
	for _, l := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(l, "TeamIdentifier="); ok && v != "not set" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

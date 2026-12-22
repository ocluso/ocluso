// Package eswatch reads what Apple's eslogger prints about programs starting,
// and finds the ones that read a secret with a command line tool: security
// find-generic-password -w, security dump-keychain -d, op read, secret-tool
// lookup and the like. It is meant to run as root, fed by
// `eslogger exec fork exit`; see docs/KEYCHAIN_WATCH.md.
//
// It sees programs being started, whoever starts them and however. It does not
// see a program that asks the keychain itself, through Apple's Security
// framework, as most apps and libraries do: there is no program to start.
//
// eslogger's output is not an interface Apple keeps stable. This package relies
// on a few fields only (see esMessage), says when the schema_version is one it
// wasn't written for, and counts events it couldn't read, so that a change
// shows up as a warning and not as reads that are quietly missed.
package eswatch

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Schemas are the schema_version values this was written for: the one
// eslogger printed from macOS 13 to 26 as Apple's documentation describes it.
// No eslogger could be run while writing it (it needs root); see the fixtures.
var Schemas = []int{1}

// csValid is CS_VALID in the kernel's code signing flags: the signature was
// checked when the program started.
const csValid = 0x1

// Proc is one process as the watch knows it.
type Proc struct {
	PID       int      `json:"pid"`
	PPID      int      `json:"ppid,omitempty"`
	Exe       string   `json:"exe"`
	Args      []string `json:"args,omitempty"` // nil when it started before the watch did
	SigningID string   `json:"signing_id,omitempty"`
	TeamID    string   `json:"team_id,omitempty"`
	Valid     bool     `json:"valid,omitempty"` // its signature was checked (CS_VALID)
	UID       int      `json:"uid"`             // its real user id; -1 when not known
	// Start is when the process started: es_process_t's start_time, or the
	// time of its exec event. Zero when neither was seen. With the pid it
	// tells one process from a later one that got the same pid.
	Start time.Time `json:"start,omitzero"`
}

// Finding is one command that read, or may have read, a secret.
type Finding struct {
	Time time.Time `json:"time"`
	Match
	Args []string `json:"args"` // the command, as it was started. Never a value: these tools take none on the command line for a read
	Cwd  string   `json:"cwd,omitempty"`
	PID  int      `json:"pid"`
	UID  int      `json:"uid"`
	// Reader is the program that started it, Chain the ones above that,
	// nearest first, as far as the watch saw them start.
	Reader Proc   `json:"reader"`
	Chain  []Proc `json:"chain,omitempty"`
	// Quiet says why it is no news: a program reading the item it keeps for
	// itself, such as Claude Code its login. It is still written down.
	Quiet string `json:"quiet,omitempty"`
	// Repeats: quiet reads of the same item by the same program that were left
	// out since the last one written down.
	Repeats int `json:"repeats,omitempty"`
	// Ocluso: ocluso started it, but it is not ocluso reading its own key:
	// "asked" (ocluso run or a shim was asked to run this command) or "item"
	// (an item that isn't ocluso's). "unproven": a program that may be ocluso
	// read one of ocluso's own items, but nothing the system checked says it
	// is ocluso (see Trust.Unproven). The person's ocluso decides, from its
	// log: a line from that process (its pid, after its start) makes it ocluso's.
	Ocluso string `json:"ocluso,omitempty"`
}

// Trust says which programs are ocluso. ocluso reads its own keys with
// /usr/bin/security (internal/keyring), and those reads are in its own log.
type Trust struct {
	// Team is the Apple Team ID of ocluso's Developer ID signature, and IDs the
	// signing ids under it (dev.ocluso.cli, dev.ocluso.app). The system checked
	// that signature when the program started; nobody else can sign so.
	Team string
	IDs  []string
	// Paths are the exact files of builds that are not signed so: a
	// developer's build, or the copy only root can replace that the broker
	// daemon runs. A path is only as safe as who can write to it: anything
	// running as the person can replace a file in ~/.local/bin or Homebrew's
	// folders with another program.
	Paths []string
	// Unproven are files of ocluso that anything running as the person can
	// replace: Homebrew's, ~/.local/bin, a developer's build. A read of
	// ocluso's own item by one of these, or by any program whose file is named
	// ocluso, is not left out here but marked "unproven", for the person's
	// ocluso to check against its log.
	Unproven []string
	// Services are the keychain services ocluso keeps its own items under.
	// ocluso is trusted only with these: started with OCLUSO_SERVICE set to
	// another app's service it would read that app's item.
	Services []string
}

// Quiet is a program that reads an item it keeps for itself, known by its
// signature. Its reads are written down once an hour at most, and are no news.
type Quiet struct {
	Team, ID string
	Tool     string
	Service  string // the start of the item's service
	Why      string
}

// Readers are the programs known to read their own item with security, seen
// in their code. Claude Code 2.1 keeps its login in the keychain and reads it
// with `security find-generic-password -a USER -w -s "Claude Code-credentials"`
// whenever its cache of 30 seconds runs out. Installed with npm it runs in node
// and has no signature of its own: then it is not known here.
var Readers = []Quiet{
	{Team: "Q6L2SF6YDW", ID: "com.anthropic.claude-code", Tool: "security", Service: "Claude Code", Why: "Claude Code reads its own login"},
}

// Stats counts what a watch has read, so that nothing is left out unsaid.
type Stats struct {
	Lines     int         `json:"lines"`
	Events    int         `json:"events"`    // exec, fork and exit events read
	Other     int         `json:"other"`     // events of other kinds, not looked at
	Findings  int         `json:"findings"`  // reads found
	Ours      int         `json:"ours"`      // ocluso reading its own keys: in ocluso's log already
	NoValue   int         `json:"no_value"`  // lookups that show no value, such as find-generic-password without -w
	Quiet     int         `json:"quiet"`     // quiet reads left out, as they were repeats
	Unproven  int         `json:"unproven"`  // reads of ocluso's items by a program that may be ocluso: for the log to decide
	Malformed int         `json:"malformed"` // lines that are not JSON
	Missing   int         `json:"missing"`   // events without a field the watch needs
	Dropped   uint64      `json:"dropped"`   // events the system dropped, by the gaps in global_seq_num
	Schemas   map[int]int `json:"schemas"`   // schema_version -> how many events had it; -1 = none
}

// Watcher follows processes from eslogger's events.
type Watcher struct {
	Trust   Trust
	Readers []Quiet
	// QuietEvery is how often a quiet read is written down at most.
	QuietEvery time.Duration
	// WarnEvery is how often the same warning is given at most.
	WarnEvery time.Duration
	// Now is the clock, for events without a time.
	Now func() time.Time

	procs  map[int]*Proc
	stats  Stats
	seq    uint64 // the last global_seq_num, 0 = none yet
	warned map[string]time.Time
	quiet  map[string]*quietSeen
}

type quietSeen struct {
	at      time.Time
	repeats int
}

// maxProcs bounds the process table. Events can be dropped, exits too, and a
// table that only grows would take the computer's memory over months.
const maxProcs = 1 << 16

// New returns a watcher that trusts t as ocluso.
func New(t Trust) *Watcher {
	return &Watcher{Trust: t, Readers: Readers, QuietEvery: time.Hour, WarnEvery: time.Hour, Now: time.Now,
		procs: map[int]*Proc{}, warned: map[string]time.Time{}, quiet: map[string]*quietSeen{}, stats: Stats{Schemas: map[int]int{}}}
}

// Stats returns the counts so far.
func (w *Watcher) Stats() Stats {
	s := w.stats
	s.Schemas = map[int]int{}
	for k, v := range w.stats.Schemas {
		s.Schemas[k] = v
	}
	return s
}

// The fields of eslogger's JSON that are read, named as in es_message_t.
// Pointers tell a field that is missing from one that is zero.
type esFile struct {
	Path *string `json:"path"`
}

type esToken struct {
	PID  *int `json:"pid"`
	RUID *int `json:"ruid"`
}

type esProcess struct {
	AuditToken *esToken `json:"audit_token"`
	StartTime  *string  `json:"start_time"`
	PPID       *int     `json:"ppid"`
	SigningID  *string  `json:"signing_id"`
	TeamID     *string  `json:"team_id"`
	Flags      *uint32  `json:"codesigning_flags"`
	Executable *esFile  `json:"executable"`
}

type esMessage struct {
	Schema  *int       `json:"schema_version"`
	Time    string     `json:"time"`
	Seq     *uint64    `json:"global_seq_num"`
	Process *esProcess `json:"process"`
	Event   *struct {
		Exec *struct {
			Target *esProcess `json:"target"`
			Args   []string   `json:"args"`
			Cwd    *esFile    `json:"cwd"`
		} `json:"exec"`
		Fork *struct {
			Child *esProcess `json:"child"`
		} `json:"fork"`
		Exit *json.RawMessage `json:"exit"`
	} `json:"event"`
}

func str(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// proc turns an es_process_t into a Proc. ok is false without a pid or an
// executable: then it can't be told apart from any other.
func proc(p *esProcess) (Proc, bool) {
	if p == nil || p.AuditToken == nil || p.AuditToken.PID == nil || p.Executable == nil || p.Executable.Path == nil {
		return Proc{}, false
	}
	out := Proc{PID: *p.AuditToken.PID, Exe: *p.Executable.Path, SigningID: str(p.SigningID), TeamID: str(p.TeamID), UID: -1}
	if p.PPID != nil {
		out.PPID = *p.PPID
	}
	if p.AuditToken.RUID != nil {
		out.UID = *p.AuditToken.RUID
	}
	out.Valid = p.Flags != nil && *p.Flags&csValid != 0
	if p.StartTime != nil {
		if t, err := time.Parse(time.RFC3339Nano, *p.StartTime); err == nil {
			out.Start = t.UTC()
		}
	}
	return out, true
}

// Run reads eslogger's lines from r until it ends, and calls found for each
// read and warn for each warning. Lines longer than 4 MB are counted as
// malformed and skipped.
func (w *Watcher) Run(r io.Reader, found func(Finding), warn func(Warning)) error {
	br := bufio.NewReaderSize(r, 256<<10)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if line, err = readLong(br, line); line == nil {
				w.stats.Lines++
				w.stats.Malformed++
				w.warn(warn, "malformed", "a line of eslogger's output is over 4 MB; it was skipped")
			}
		}
		if len(bytes.TrimSpace(line)) > 0 {
			w.Line(line, found, warn)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// readLong finishes a line that filled the buffer: nil if it is over 4 MB, as
// an exec with a huge list of arguments can be. Then the rest of it is skipped.
func readLong(br *bufio.Reader, first []byte) ([]byte, error) {
	const most = 4 << 20
	buf := append([]byte(nil), first...)
	for {
		part, err := br.ReadSlice('\n')
		if len(buf) <= most {
			buf = append(buf, part...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if len(buf) > most {
			return nil, err
		}
		return buf, err
	}
}

// Line reads one line of eslogger's output.
func (w *Watcher) Line(b []byte, found func(Finding), warn func(Warning)) {
	w.stats.Lines++
	var m esMessage
	if err := json.Unmarshal(b, &m); err != nil {
		w.stats.Malformed++
		w.warn(warn, "malformed", "a line of eslogger's output is not JSON; it was skipped")
		return
	}
	w.schema(m.Schema, warn)
	w.gap(m.Seq, warn)
	if m.Event == nil {
		w.missing(warn, "event")
		return
	}
	at := w.Now().UTC()
	if t, err := time.Parse(time.RFC3339Nano, m.Time); err == nil {
		at = t.UTC()
	}
	switch e := m.Event; {
	case e.Exec != nil:
		w.stats.Events++
		w.exec(at, m.Process, e.Exec.Target, e.Exec.Args, e.Exec.Cwd, found, warn)
	case e.Fork != nil:
		w.stats.Events++
		parent, ok1 := proc(m.Process)
		child, ok2 := proc(e.Fork.Child)
		if !ok1 || !ok2 {
			w.missing(warn, "fork")
			return
		}
		if p := w.procs[parent.PID]; p != nil && p.Exe == child.Exe {
			child.Args = p.Args // a fork runs the same program, started with the same words
		}
		if child.PPID == 0 {
			child.PPID = parent.PID
		}
		w.put(child)
	case e.Exit != nil:
		w.stats.Events++
		if p, ok := proc(m.Process); ok {
			delete(w.procs, p.PID)
		} else {
			w.missing(warn, "exit")
		}
	default:
		w.stats.Other++
	}
}

func (w *Watcher) put(p Proc) {
	if len(w.procs) >= maxProcs {
		w.procs = map[int]*Proc{} // the chains above programs are shorter for a while
	}
	w.procs[p.PID] = &p
}

func (w *Watcher) schema(v *int, warn func(Warning)) {
	n := -1
	if v != nil {
		n = *v
	}
	w.stats.Schemas[n]++
	if slices.Contains(Schemas, n) {
		return
	}
	if n < 0 {
		w.warn(warn, "schema-none", "eslogger's output has no schema_version: it may have changed, and reads may be missed. The watch goes on with the fields it can read")
		return
	}
	w.warn(warn, fmt.Sprintf("schema-%d", n), fmt.Sprintf("eslogger's output is schema_version %d; the watch was written for %d. It goes on with the fields it can read, but reads may be missed until it is updated", n, Schemas[len(Schemas)-1]))
}

func (w *Watcher) gap(seq *uint64, warn func(Warning)) {
	if seq == nil {
		return
	}
	if w.seq != 0 && *seq > w.seq+1 {
		n := *seq - w.seq - 1
		w.stats.Dropped += n
		w.warn(warn, "dropped", fmt.Sprintf("the system dropped %d events before the watch could read them, so reads may be missing (%d in all so far)", n, w.stats.Dropped))
	}
	w.seq = *seq
}

func (w *Watcher) missing(warn func(Warning), what string) {
	w.stats.Missing++
	w.warn(warn, "missing-"+what, "an "+what+" event in eslogger's output lacks a field the watch needs; it was skipped. Its output may have changed")
}

// Warning says that reads may have been missed.
type Warning struct {
	// Kind is malformed, dropped, schema-N (schema-none without one), or
	// missing-exec, missing-fork, missing-exit, missing-event.
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// warn gives a warning once per WarnEvery for each kind.
func (w *Watcher) warn(warn func(Warning), kind, text string) {
	now := w.Now()
	if at, ok := w.warned[kind]; ok && now.Sub(at) < w.WarnEvery {
		return
	}
	w.warned[kind] = now
	if warn != nil {
		warn(Warning{Kind: kind, Text: text})
	}
}

func (w *Watcher) exec(at time.Time, by *esProcess, target *esProcess, args []string, cwd *esFile, found func(Finding), warn func(Warning)) {
	reader, ok1 := proc(by)
	t, ok2 := proc(target)
	if !ok1 || !ok2 {
		w.missing(warn, "exec")
		// A watched tool without its process is still worth telling.
		if target != nil && target.Executable != nil && Tool(str(target.Executable.Path), str(target.SigningID)) != "" && found != nil {
			tool := Tool(str(target.Executable.Path), str(target.SigningID))
			w.stats.Findings++
			found(Finding{Time: at, Match: Match{Tool: tool, Verb: "?", Value: true}, Args: args, UID: -1, Reader: Proc{UID: -1}})
		}
		return
	}
	known := w.procs[reader.PID]
	if known != nil && known.Exe == reader.Exe {
		reader.Args = known.Args
		if reader.Start.IsZero() {
			reader.Start = known.Start
		}
	} else if p := w.procs[reader.PPID]; p != nil && p.Exe == reader.Exe { // posix_spawn: no fork event of its own
		reader.Args = p.Args
	}
	t.Args = args
	if t.PPID == 0 {
		t.PPID = reader.PPID
	}
	if t.Start.IsZero() {
		t.Start = at
	}
	w.put(t)
	tool := Tool(t.Exe, t.SigningID)
	if tool == "" {
		return
	}
	if args == nil {
		w.missing(warn, "exec")
	}
	m, ok := MatchArgs(tool, args)
	if !ok {
		w.stats.NoValue++
		return
	}
	if w.ours(reader, m, args) {
		w.stats.Ours++
		return
	}
	f := Finding{Time: at, Match: m, Args: args, PID: t.PID, UID: t.UID, Reader: reader, Chain: w.chain(reader.PPID)}
	switch {
	case w.Trust.trusted(reader):
		f.Ocluso = "item"
		if runsFor(reader.Args, args) {
			f.Ocluso = "asked"
		}
	case w.Trust.unproven(reader) && !runsFor(reader.Args, args) && w.ownItem(m):
		f.Ocluso = "unproven"
		w.stats.Unproven++
	}
	if cwd != nil {
		f.Cwd = str(cwd.Path)
	}
	if q := w.quietFor(reader, m); q != nil {
		k := reader.TeamID + "|" + reader.SigningID + "|" + m.Item
		s := w.quiet[k]
		if s != nil && at.Sub(s.at) < w.QuietEvery {
			s.repeats++
			w.stats.Quiet++
			return
		}
		if s == nil {
			s = &quietSeen{}
			w.quiet[k] = s
		}
		f.Quiet, f.Repeats = q.Why, s.repeats
		s.at, s.repeats = at, 0
	}
	w.stats.Findings++
	if found != nil {
		found(f)
	}
}

// chain lists the programs above pid, nearest first, as far as they are known.
func (w *Watcher) chain(pid int) (out []Proc) {
	for range 16 {
		p := w.procs[pid]
		if pid <= 1 || p == nil {
			return out
		}
		out = append(out, *p)
		pid = p.PPID
	}
	return out
}

// trusted reports whether p is ocluso, and how that is known.
func (t Trust) trusted(p Proc) bool {
	if t.Team != "" && p.TeamID == t.Team && p.Valid && slices.Contains(t.IDs, p.SigningID) {
		return true
	}
	return slices.Contains(t.Paths, p.Exe)
}

// unproven reports whether p may be ocluso, though nothing the system
// checked says so: a file of ocluso's that others can replace, or one named so.
func (t Trust) unproven(p Proc) bool {
	return slices.Contains(t.Unproven, p.Exe) || filepath.Base(p.Exe) == "ocluso"
}

// ours reports whether ocluso read one of its own keys. ocluso also starts the
// person's own commands (ocluso run, the shims): a command it was asked to run
// is theirs, not ocluso's, and so is anything started below that.
func (w *Watcher) ours(reader Proc, m Match, args []string) bool {
	if !w.Trust.trusted(reader) || runsFor(reader.Args, args) {
		return false
	}
	return w.ownItem(m)
}

// ownItem reports whether m reads what ocluso reads for itself.
func (w *Watcher) ownItem(m Match) bool {
	switch {
	case m.Tool == "security" && m.Verb == "interactive":
		return true // the broker unlocks its keychain so; the password goes on its input
	case m.Tool == "security" && strings.HasPrefix(m.Verb, "find-"), m.Tool == "secret-tool":
		return m.Service != "" && slices.Contains(w.Trust.Services, m.Service)
	case m.Tool == "op":
		return true // its own items, and the ones the person linked (ocluso sources)
	}
	return false
}

// runsFor reports whether ocluso, started with own, was asked to run the
// command args: own ends with it, as in `ocluso run -t KEY -- security ...`.
func runsFor(own, args []string) bool {
	if len(own) < len(args)+1 || len(args) == 0 {
		return false
	}
	tail := own[len(own)-len(args):]
	if filepath.Base(tail[0]) != filepath.Base(args[0]) {
		return false
	}
	return slices.Equal(tail[1:], args[1:])
}

func (w *Watcher) quietFor(reader Proc, m Match) *Quiet {
	for i, q := range w.Readers {
		if reader.Valid && reader.TeamID == q.Team && reader.SigningID == q.ID && m.Tool == q.Tool && !m.Dump && m.Service != "" && strings.HasPrefix(m.Service, q.Service) {
			return &w.Readers[i]
		}
	}
	return nil
}

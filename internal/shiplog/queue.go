// Package shiplog sends the activity log to a place this machine can't
// change. It is off unless the user or the company's policy turns it on.
//
// A command only adds a numbered line to a small queue. A separate process
// sends the queue and ends when it is empty. Every line has the device's
// random id and the next number, so the receiver notices what is missing and
// what came twice. Whoever can edit the queue can also see that the numbers
// go on: a removed line leaves a gap.
package shiplog

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/audit"
)

// Record is one line as it is sent. Nothing else leaves the machine.
type Record struct {
	Device string    `json:"device"` // random, made on this machine
	Seq    int64     `json:"seq"`
	Time   time.Time `json:"time"`
	Event  string    `json:"event"`
	Actor  string    `json:"actor,omitempty"`
	Via    string    `json:"via,omitempty"`
	Tokens []string  `json:"tokens,omitempty"`
	Result string    `json:"result,omitempty"`
	// event "gateway"
	Requests   int64 `json:"requests,omitempty"`
	Errors     int64 `json:"errors,omitempty"`
	Redactions int64 `json:"redactions,omitempty"`
	// level "full"
	ID         string `json:"id,omitempty"`
	Program    string `json:"program,omitempty"` // without what follows it
	Cwd        string `json:"cwd,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	// events "heartbeat" and "device"
	Version   string `json:"version,omitempty"`
	Dropped   int64  `json:"dropped,omitempty"` // lines given up because the queue was full
	Removed   int    `json:"removed,omitempty"` // lines missing from the local log, by the system log's copy
	Before    string `json:"before,omitempty"`  // the id this device had before
	BeforeSeq int64  `json:"before_seq,omitempty"`
	// Lines the receiver refused while it took the ones after them, and the
	// numbers of the last few of them.
	Refused    int64   `json:"refused,omitempty"`
	RefusedSeq []int64 `json:"refused_seq,omitempty"`
	// level "trace"; see trace.go
	User    string      `json:"user,omitempty"`
	Host    string      `json:"host,omitempty"`
	Session string      `json:"session,omitempty"`
	Client  string      `json:"client,omitempty"`
	To      string      `json:"to,omitempty"`
	Reason  string      `json:"reason,omitempty"`
	Keys    []audit.Key `json:"keys,omitempty"`
	Extra   bool        `json:"extra,omitempty"` // only sent at this level
}

// From makes a record of a log entry. Level "names" leaves out everything
// that could tell what the work is about. No level has the command's
// arguments or free text: somebody may have typed a key there that ocluso
// doesn't recognise. For the same reason only the names of stored keys count:
// a project's file can ask for anything, also for a key in place of its name.
func From(e audit.Entry, level string, stored func(name string) bool) Record {
	actor := e.Actor
	if actor != "" && actor != "human" && actor != "unverified" && !agent.Known(actor) { // unverified: the broker can't tell
		actor = "another agent"
	}
	var names []string
	for _, n := range e.Tokens {
		if !stored(n) && e.Event != "remove" { // only a stored one can be removed
			n = "(not stored)"
		}
		names = append(names, n)
	}
	r := Record{Time: e.Time, Event: e.Event, Actor: actor, Via: e.Via, Tokens: names, Requests: e.Requests, Errors: e.Errors, Redactions: e.Redactions, Result: result(e)}
	if level == "full" {
		r.Program, r.Cwd, r.DurationMS = program(e), e.Cwd, e.DurationMS
		if linked(e.Event, e.Via) {
			r.ID = e.ID
		}
	}
	return r
}

// linked reports whether level full has the id that links a use to its end.
// Since trace, other entries have one too.
func linked(event, via string) bool {
	return (event == "access" || event == "end") && (via == "run" || via == "shim" || via == "mcp" || via == "broker")
}

var (
	word   = regexp.MustCompile(`^[a-z-]{1,30}$`)
	exitRe = regexp.MustCompile(`^exit -?\d{1,3}\b`)
	progRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,32}$`)
)

func result(e audit.Entry) string {
	switch e.Event {
	case "check", "log-to", "approval": // "valid: authenticated as somebody", "on: https://…", "approved: by somebody"
		if w, _, _ := strings.Cut(e.Result, ":"); word.MatchString(w) {
			return w
		}
	case "end": // "exit 0, value hidden from output"
		return exitRe.FindString(e.Result)
	case "denied":
		if e.Result == "paused: this conversation" || e.Result == "paused: all agents" {
			return e.Result
		}
		if w, ok := strings.CutPrefix(e.Result, "guard: "); ok && word.MatchString(w) {
			return e.Result
		}
		if w, ok := strings.CutPrefix(e.Result, "approval "); ok { // "approval declined: by somebody"
			if w, _, _ = strings.Cut(w, ":"); word.MatchString(w) {
				return "approval: " + w
			}
		}
	}
	return ""
}

// program is the name of the program a key was for. Only where the command
// is a program and its arguments, not a line for a shell, and only if there
// is such a program: anything else could be a key in the wrong place.
func program(e audit.Entry) string {
	f := strings.Fields(e.Command)
	if len(f) == 0 || e.Via != "run" && e.Via != "shim" {
		return ""
	}
	if p := filepath.Base(f[0]); progRe.MatchString(p) {
		if _, err := exec.LookPath(f[0]); err == nil {
			return p
		}
	}
	return ""
}

// atLevel returns the lines as d may have them: they can have been queued
// when more was sent, or for somebody else.
func atLevel(lines [][]byte, level string) [][]byte {
	if level == "trace" {
		return lines
	}
	out := make([][]byte, 0, len(lines))
	for _, l := range lines {
		var r Record
		if json.Unmarshal(l, &r) != nil {
			continue
		}
		b, _ := json.Marshal(r.cut(level))
		out = append(out, b)
	}
	return out
}

// state is kept in one small block of fixed size, written in place.
type state struct {
	Device  string    `json:"device"`
	File    uint64    `json:"file"`              // this file's own number on the disk
	Machine string    `json:"machine,omitempty"` // hash of the hardware's id; never sent
	Seq     int64     `json:"seq"`
	Off     int64     `json:"off"` // how much of the oldest queue file was sent
	Dropped int64     `json:"dropped,omitempty"`
	Late    int64     `json:"late,omitempty"` // how much of the file "late" is in the queue
	Beat    time.Time `json:"beat"`
	OK      time.Time `json:"ok"`
	Tried   time.Time `json:"tried"`
	Fails   int       `json:"fails,omitempty"`
	Error   string    `json:"error,omitempty"`
	// Lines set aside because the receiver refused them, not yet told.
	Refused    int64   `json:"refused,omitempty"`
	RefusedSeq []int64 `json:"refused_seq,omitempty"`
	RefusedWhy string  `json:"refused_why,omitempty"`
	// For people, also after the receiver was told: how many, and when the last one was.
	RefusedAll int64     `json:"refused_all,omitempty"`
	RefusedAt  time.Time `json:"refused_at,omitzero"`
}

// showRefused is how long after the last refused line people are shown them.
const showRefused = 24 * time.Hour

// maxRefusedSeq is how many numbers of refused lines are kept to be told.
const maxRefusedSeq = 10

const stateSize = 1024

// maxPart is how large a queue file gets before the next one starts. Two are
// kept: at the default level that is well over 50,000 lines.
var maxPart int64 = 8 << 20

// Queue is the folder with what is still to be sent.
type Queue struct{ Dir string }

func (q Queue) path(n string) string { return filepath.Join(q.Dir, n) }

// ErrBusy means another process held the queue for too long.
var ErrBusy = errors.New("the queue is busy")

// create is open for a command, which makes the queue's folder if need be.
func (q Queue) create(patience time.Duration) (*os.File, *state, func(), error) {
	if err := os.MkdirAll(q.Dir, 0o700); err != nil {
		return nil, nil, nil, err
	}
	return q.open(patience)
}

// open locks the queue and reads its state. A state file that was copied here
// from another disk (a backup, a new laptop) gets a new device id: two
// machines must never count on under the same one. It makes no folder: the
// sender, which outlives the command that started it, must not bring back one
// that was deleted.
func (q Queue) open(patience time.Duration) (*os.File, *state, func(), error) {
	lock, err := os.OpenFile(q.path("lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, nil, nil, err
	}
	for end := time.Now().Add(patience); ; {
		if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			break
		}
		if time.Now().After(end) {
			lock.Close()
			return nil, nil, nil, ErrBusy
		}
		time.Sleep(2 * time.Millisecond)
	}
	f, err := os.OpenFile(q.path("state"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		lock.Close()
		return nil, nil, nil, err
	}
	done := func() { f.Close(); lock.Close() }
	fi, err := f.Stat()
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	var ino uint64
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		ino = uint64(s.Ino)
	}
	var s state
	b, _ := io.ReadAll(io.LimitReader(f, stateSize))
	if json.Unmarshal(bytes.TrimSpace(b), &s) != nil || s.Device == "" || s.File != ino {
		q.renew(&s, ino)
		if err := save(f, &s); err != nil {
			done()
			return nil, nil, nil, err
		}
	}
	q.absorb(f, &s)
	return f, &s, done, nil
}

// How long to wait for the queue. Normally it is microseconds.
const (
	quick   = 200 * time.Millisecond // a command that adds a line
	patient = 2 * time.Second
)

// later keeps r for whoever gets the queue next, without waiting for it. So
// holding the queue can't make a line disappear.
func (q Queue) later(r Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	for range 5 {
		f, err := os.OpenFile(q.path("late"), os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return err
		}
		for i := 0; i < 10 && syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil; i++ {
			time.Sleep(time.Millisecond)
		}
		mine, err := f.Stat()
		if err == nil && mine.Size() > maxPart {
			err = ErrBusy
		}
		now, gone := os.Lstat(q.path("late"))
		if err == nil && (gone != nil || !os.SameFile(mine, now)) { // just emptied into the queue
			f.Close()
			continue
		}
		if err == nil {
			_, err = f.Write(append(append([]byte("\n"), b...), '\n')) // not onto a line that was cut short
		}
		f.Close()
		return err
	}
	return ErrBusy
}

// absorb numbers the lines that came in while the queue was held.
func (q Queue) absorb(sf *os.File, s *state) {
	f, err := os.OpenFile(q.path("late"), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		s.Late = 0
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return
	}
	if s.Late > fi.Size() {
		s.Late = 0
	}
	f.Seek(s.Late, io.SeekStart)
	text, err := io.ReadAll(io.LimitReader(f, 2*maxPart))
	if err != nil {
		return
	}
	for n := 0; ; n++ {
		l, rest, ok := bytes.Cut(text, []byte("\n"))
		if !ok {
			break
		}
		if n == 5000 { // the next one goes on; nobody should wait for long
			save(sf, s)
			return
		}
		text = rest
		s.Late += int64(len(l)) + 1
		var r Record
		if json.Unmarshal(l, &r) == nil && r.Event != "" {
			q.add(sf, s, r)
		}
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return
	}
	if fi, err = f.Stat(); err == nil && fi.Size() == s.Late+int64(len(text)) && os.Remove(q.path("late")) == nil {
		s.Late = 0
		save(sf, s)
	}
}

// renew starts over under a new id. The first line tells the receiver which
// id came before, as far as that is known.
func (q Queue) renew(s *state, ino uint64) {
	old := *s
	id := make([]byte, 8)
	rand.Read(id)
	*s = state{Device: hex.EncodeToString(id), File: ino, Off: old.Off, Dropped: old.Dropped, OK: old.OK}
	s.Seq++
	q.write(Record{Device: s.Device, Seq: s.Seq, Time: time.Now().UTC(), Event: "device", Before: old.Device, BeforeSeq: old.Seq})
}

func save(f *os.File, s *state) error {
	if len(s.Error) > 200 {
		s.Error = s.Error[:200]
	}
	if len(s.RefusedWhy) > 100 {
		s.RefusedWhy = s.RefusedWhy[:100]
	}
	if n := len(s.RefusedSeq); n > maxRefusedSeq {
		s.RefusedSeq = s.RefusedSeq[n-maxRefusedSeq:]
	}
	b, err := json.Marshal(s)
	for _, shorten := range []func(){func() { s.RefusedWhy = "" }, func() { s.RefusedSeq = nil }, func() { s.Error = "" }} {
		if err != nil || len(b) < stateSize {
			break
		}
		shorten() // what tells more than it counts goes first
		b, err = json.Marshal(s)
	}
	if err != nil || len(b) >= stateSize {
		return errors.New("the queue's state is too long")
	}
	b = append(b, bytes.Repeat([]byte(" "), stateSize-1-len(b))...)
	_, err = f.WriteAt(append(b, '\n'), 0)
	return err
}

func (q Queue) write(r Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(q.path("queue"), os.O_CREATE|os.O_APPEND|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	last := []byte("\n") // a line that was cut short must not spoil this one
	if n := fi.Size(); n > 0 {
		f.ReadAt(last, n-1)
	}
	if last[0] != '\n' {
		b = append([]byte("\n"), b...)
	}
	if _, err = f.Write(append(b, '\n')); err != nil {
		f.Truncate(fi.Size())
	}
	return err
}

// Add puts r in the queue under the next number. The number is saved first:
// if the machine stops in between, the receiver sees a gap, never two
// different lines with one number.
func (q Queue) Add(r Record) error {
	f, s, done, err := q.create(quick)
	if errors.Is(err, ErrBusy) {
		return q.later(r)
	}
	if err != nil {
		return err
	}
	defer done()
	return q.add(f, s, r)
}

func (q Queue) add(f *os.File, s *state, r Record) error {
	if fi, err := os.Stat(q.path("queue")); err == nil && fi.Size() > maxPart {
		if n, ok := q.unsent(q.path("queue.old"), s.Off); ok { // full: the oldest half goes
			s.Dropped += n
			s.Off = 0
		}
		if err := os.Rename(q.path("queue"), q.path("queue.old")); err != nil {
			return err
		}
	}
	s.Seq++
	r.Device, r.Seq = s.Device, s.Seq
	if err := save(f, s); err != nil {
		return err
	}
	err := q.write(r)
	if err != nil {
		s.Dropped++
		save(f, s)
	}
	return err
}

// unsent counts the lines of a queue file from off on.
func (q Queue) unsent(p string, off int64) (int64, bool) {
	f, err := os.Open(p)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	f.Seek(off, io.SeekStart)
	var n int64
	buf := make([]byte, 64<<10)
	for {
		k, err := f.Read(buf)
		n += int64(bytes.Count(buf[:k], []byte("\n")))
		if err != nil {
			return n, true
		}
	}
}

// head is the file to send from: the older one, if there are two.
func (q Queue) head() string {
	if _, err := os.Lstat(q.path("queue.old")); err == nil {
		return q.path("queue.old")
	}
	return q.path("queue")
}

// batch is a piece of the queue.
type batch struct {
	lines [][]byte
	ends  []int64 // where each line ends in the file
	ino   uint64  // the file it came from
	from  int64
	next  int64
}

func inode(fi os.FileInfo) uint64 {
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(s.Ino)
	}
	return 0
}

// next returns up to n lines that were not sent yet, without removing them.
func (q Queue) next(n int) (*batch, error) {
	sf, s, done, err := q.open(patient)
	if err != nil {
		return nil, err
	}
	defer done()
	f, err := os.OpenFile(q.head(), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		s.Off = 0
		return nil, save(sf, s)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if s.Off > fi.Size() { // somebody changed the file: rather twice than not at all
		s.Off = 0
	}
	f.Seek(s.Off, io.SeekStart)
	b := &batch{ino: inode(fi), from: s.Off, next: s.Off}
	text, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	for len(b.lines) < n {
		l, rest, ok := bytes.Cut(text, []byte("\n"))
		if !ok {
			if len(text) == 1<<20 || b.next+int64(len(text)) == fi.Size() && len(text) > 0 && len(b.lines) == 0 {
				b.next += int64(len(text)) // not a line of ours
			}
			break
		}
		text = rest
		b.next += int64(len(l)) + 1
		if json.Valid(l) && len(l) > 0 {
			b.lines = append(b.lines, l)
			b.ends = append(b.ends, b.next)
		}
	}
	return b, nil
}

// sent notes that b has arrived, and deletes what is no longer needed.
func (q Queue) sent(b *batch) error {
	sf, s, done, err := q.open(patient)
	if err != nil {
		return err
	}
	defer done()
	if len(b.lines) > 0 {
		s.OK, s.Fails, s.Error = time.Now().UTC(), 0, ""
	}
	for _, l := range b.lines {
		var r Record
		if (bytes.Contains(l, []byte(`"dropped"`)) || bytes.Contains(l, []byte(`"refused"`))) && json.Unmarshal(l, &r) == nil && r.Event == "heartbeat" {
			s.Dropped = max(0, s.Dropped-r.Dropped) // the receiver knows now
			s.Refused = max(0, s.Refused-r.Refused)
			s.RefusedSeq = slices.DeleteFunc(s.RefusedSeq, func(n int64) bool { return slices.Contains(r.RefusedSeq, n) })
			if s.Refused == 0 {
				s.RefusedSeq = nil
			}
		}
	}
	h := q.head()
	if fi, err := os.Lstat(h); err == nil && inode(fi) == b.ino {
		if s.Off = b.next; s.Off >= fi.Size() {
			s.Off = 0
			os.Remove(h)
		}
	}
	return save(sf, s)
}

func (q Queue) failed(why error) {
	sf, s, done, err := q.open(patient)
	if err != nil {
		return
	}
	defer done()
	s.Tried, s.Error = time.Now().UTC(), why.Error()
	s.Fails++
	save(sf, s)
}

// Info is what people are shown.
type Info struct {
	Device     string     `json:"device"`
	Seq        int64      `json:"seq"`
	Backlog    int64      `json:"backlog"`
	Dropped    int64      `json:"dropped"`
	Refused    int64      `json:"refused"`               // set aside, the last one in the last 24 hours
	RefusedWhy string     `json:"refused_why,omitempty"` // what the receiver said last
	OK         *time.Time `json:"last_success"`
	Error      string     `json:"error"`
	Oldest     *time.Time `json:"waiting_since"`
}

// Info reads the state. It makes nothing: before the first line there is none.
func (q Queue) Info() (Info, error) {
	if _, err := os.Lstat(q.path("state")); errors.Is(err, os.ErrNotExist) {
		return Info{}, nil
	}
	return q.Check()
}

// Check is Info that also finds out whether the queue can be used.
func (q Queue) Check() (Info, error) {
	_, s, done, err := q.create(patient)
	if err != nil {
		return Info{}, err
	}
	defer done()
	n, _ := q.unsent(q.head(), s.Off)
	if q.head() != q.path("queue") {
		m, _ := q.unsent(q.path("queue"), 0)
		n += m
	}
	x := Info{Device: s.Device, Seq: s.Seq, Backlog: n, Dropped: s.Dropped, Error: s.Error}
	if !due(s.RefusedAt, showRefused) {
		x.Refused, x.RefusedWhy = s.RefusedAll, s.RefusedWhy
	}
	if !s.OK.IsZero() {
		x.OK = &s.OK
	}
	if f, err := os.Open(q.head()); err == nil {
		defer f.Close()
		f.Seek(s.Off, io.SeekStart)
		var r Record
		if json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&r) == nil && !r.Time.IsZero() {
			x.Oldest = &r.Time
		}
	}
	return x, nil
}

const (
	beatEvery = 24 * time.Hour
	maxWait   = time.Hour
)

// wait is how long to leave a receiver alone after n failures in a row.
func wait(n int) time.Duration {
	if n == 0 {
		return 0
	}
	return min(time.Minute<<min(n-1, 10), maxWait)
}

// due reports whether it is time for something that was done at last. A time
// in the future comes from a clock that was wrong.
func due(last time.Time, every time.Duration) bool {
	now := time.Now()
	return last.After(now.Add(time.Minute)) || now.Sub(last) >= every
}

// Due reports whether a sender has something to do now.
func (q Queue) Due() bool {
	b, err := os.ReadFile(q.path("state"))
	var s state
	if err != nil || json.Unmarshal(bytes.TrimSpace(b), &s) != nil {
		return true
	}
	pause := wait(s.Fails)
	if s.Dropped > 0 { // the company may have keys blocked until this is told
		pause = min(pause, time.Minute)
	}
	if s.Fails > 0 && !due(s.Tried, pause) {
		return false
	}
	if due(s.Beat, beatEvery) || s.Dropped > 0 || s.Refused > 0 {
		return true
	}
	if fi, err := os.Stat(q.path("late")); err == nil && fi.Size() > s.Late {
		return true
	}
	fi, err := os.Stat(q.head())
	return err == nil && fi.Size() > s.Off
}

// Sending reports whether a sender is at work.
func (q Queue) Sending() bool {
	f, err := os.OpenFile(q.path("sending"), os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil
}

// hardware returns a hash of this machine's id that means nothing elsewhere.
func hardware(device, id string) string {
	if id == "" {
		return ""
	}
	h := sha256.Sum256([]byte(device + " " + id))
	return hex.EncodeToString(h[:8])
}

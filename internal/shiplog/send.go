package shiplog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/standin"
)

// Dest is where the log goes.
type Dest struct {
	URL   *url.URL
	Level string // names, full or trace
	Token string // for all but syslog; only ever sent to URL's host
	CA    []byte // extra root certificates
}

// ParseDest checks an address: https://…, syslog+tls://host[:6514] or one of
// the places, such as splunk+https://host:8088
func ParseDest(s string) (*url.URL, error) {
	if rest, ok := strings.CutPrefix(s, "syslog+tls://"); ok {
		u, err := standin.ParseBase("https://" + rest)
		if err != nil || u.Path != "" {
			return nil, errors.New("the address must look like syslog+tls://logs.example.com:6514")
		}
		u.Scheme = "syslog+tls"
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), "6514")
		}
		return u, nil
	}
	if kind, rest, ok := strings.Cut(s, "+https://"); ok && places[kind] != nil {
		u, err := standin.ParseBase("https://" + rest)
		if err != nil {
			return nil, fmt.Errorf("the address must look like %s+https://logs.example.com, without spaces, a user name, ? or #", kind)
		}
		return parsePlace(kind, u)
	}
	if !strings.HasPrefix(s, "https://") {
		return nil, errors.New("the address must start with https://, syslog+tls://, splunk+https://, datadog+https://, loki+https://, elastic+https:// or otlp+https://")
	}
	u, err := standin.ParseBase(s)
	if err != nil {
		return nil, errors.New("the address must look like https://logs.example.com/ocluso, without spaces, a user name, ? or #")
	}
	return u, nil
}

const (
	perBatch = 500
	attempt  = time.Minute
)

// Send delivers the lines. The answer only says whether they arrived;
// whatever else the receiver sends is thrown away.
func (d *Dest) Send(ctx context.Context, lines [][]byte) error {
	if p := placeOf(d.URL.Scheme); p != nil {
		tr, err := standin.Transport(d.CA)
		if err != nil {
			return err
		}
		defer tr.CloseIdleConnections()
		return d.sendTo(ctx, p, tr, lines)
	}
	ctx, cancel := context.WithTimeout(ctx, attempt)
	defer cancel()
	if d.URL.Scheme == "syslog+tls" {
		return d.syslog(ctx, lines)
	}
	tr, err := standin.Transport(d.CA)
	if err != nil {
		return err
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL.String(), bytes.NewReader(append(bytes.Join(lines, []byte("\n")), '\n')))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("User-Agent", "ocluso")
	if d.Token != "" {
		req.Header.Set("Authorization", "Bearer "+d.Token)
	}
	// The transport itself, not a client: it follows no redirects.
	r, err := tr.RoundTrip(req)
	if err != nil {
		return fmt.Errorf("%s can't be reached: %w", d.URL.Host, brief(err))
	}
	defer r.Body.Close()
	io.Copy(io.Discard, io.LimitReader(r.Body, 64<<10))
	if r.StatusCode/100 != 2 {
		return &status{d.URL.Host, r.StatusCode}
	}
	return nil
}

type status struct {
	host string
	code int
}

func (s *status) Error() string {
	why := ""
	switch {
	case s.code == 401 || s.code == 403:
		why = " (is the token right?)"
	case s.code/100 == 3:
		why = " (a redirect, which is not followed)"
	}
	return fmt.Sprintf("%s answered %d%s", s.host, s.code, why)
}

// refused means that the receiver turned lines down for what they are, not
// everything: a log product said which ones it did not store.
type refused struct{ err error }

func (r *refused) Error() string { return r.err.Error() }
func (r *refused) Unwrap() error { return r.err }

// linesRefused reports whether err may be about some of the lines only: then
// smaller batches find out which. 400 and 422 say "this request is wrong", 413
// "too large"; anything else is about the receiver.
func linesRefused(err error) bool {
	var s *status
	var r *refused
	return errors.As(err, &r) || errors.As(err, &s) && (s.code == http.StatusBadRequest || s.code == http.StatusUnprocessableEntity || s.code == http.StatusRequestEntityTooLarge)
}

// brief keeps the cause of a network error without addresses and ports.
func brief(err error) error {
	for e := err; e != nil; e = errors.Unwrap(e) {
		var op *net.OpError
		if !errors.As(e, &op) {
			return e
		}
		err = e
	}
	return err
}

// syslog sends each line as one message: RFC 5424 in the frames of RFC 5425.
// The protocol has no receipts, so a message can get lost if the connection
// breaks at the wrong moment. The numbers show it.
func (d *Dest) syslog(ctx context.Context, lines [][]byte) error {
	c, err := standin.DialTLS(ctx, d.URL.Host, d.CA)
	if err != nil {
		return fmt.Errorf("%s can't be reached: %w", d.URL.Host, brief(err))
	}
	defer c.Close()
	if t, ok := ctx.Deadline(); ok {
		c.SetDeadline(t)
	}
	var b bytes.Buffer
	for _, l := range lines {
		m := message(l)
		fmt.Fprintf(&b, "%d %s", len(m), m)
	}
	if _, err := c.Write(b.Bytes()); err != nil {
		return fmt.Errorf("%s stopped listening: %w", d.URL.Host, brief(err))
	}
	// Say goodbye and give the receiver a moment to complain.
	if err := c.CloseWrite(); err != nil {
		return fmt.Errorf("%s stopped listening: %w", d.URL.Host, brief(err))
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err = io.Copy(io.Discard, io.LimitReader(c, 64<<10))
	var slow net.Error
	if err != nil && !(errors.As(err, &slow) && slow.Timeout()) && !errors.Is(err, syscall.ECONNRESET) {
		return fmt.Errorf("%s refused the messages: %w", d.URL.Host, brief(err))
	}
	return nil
}

var msgID = regexp.MustCompile(`^[!-~]{1,32}$`)

func message(l []byte) string {
	var r Record
	json.Unmarshal(l, &r)
	level := 5 // notice
	if r.Event == "denied" {
		level = 4 // warning
	}
	dash := func(s string) string {
		if !msgID.MatchString(s) {
			return "-"
		}
		return s
	}
	// 13: log audit. The device's id stands in for the host name, which stays private.
	return fmt.Sprintf("<%d>1 %s %s ocluso - %s - %s", 13*8+level, r.Time.UTC().Format("2006-01-02T15:04:05.000Z"), dash(r.Device), dash(r.Event), l)
}

var errOff = errors.New("sending is off")

// Run sends what is waiting and returns when there is nothing left, or at the
// first failure. dest is asked right before every batch, because sending may
// have been switched off. Only one Run works at a time; another gets ErrBusy.
// beat makes the sign of life; daily is when it may take long. Without beat
// there is none.
func (q Queue) Run(ctx context.Context, dest func() (*Dest, error), beat func(daily bool) Record, linger time.Duration) error {
	// Its own folder, never ocluso's: that one is gone when ocluso was removed,
	// or a test has ended.
	if err := os.Mkdir(q.Dir, 0o700); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	lock, err := os.OpenFile(q.path("sending"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return ErrBusy
	}
	if err := q.sameMachine(); err != nil {
		return err
	}
	to := func() (*Dest, error) {
		d, err := dest()
		if err != nil {
			q.failed(err) // so that people are told, and it isn't tried all the time
		} else if d == nil {
			err = errOff
		}
		return d, err
	}
	size := perBatch
	for idle := time.Now(); ctx.Err() == nil; {
		b, err := q.next(size)
		if err != nil {
			return err
		}
		if b == nil || len(b.lines) == 0 {
			if b != nil {
				if err := q.sent(b); err != nil {
					return err
				}
				if b.next > b.from { // went past something that is not ours
					continue
				}
			}
			if beat != nil {
				made, err := q.heartbeat(lock, to, beat)
				if errors.Is(err, errOff) {
					return nil
				}
				if err != nil {
					return err
				}
				if made {
					continue
				}
			}
			if time.Since(idle) >= linger {
				return nil
			}
			time.Sleep(min(linger, 250*time.Millisecond))
			continue
		}
		d, err := to()
		if errors.Is(err, errOff) {
			return nil
		}
		if err != nil {
			return err
		}
		lines := atLevel(b.lines, d.Level)
		if len(lines) > 0 { // none if somebody else wrote them
			err = d.Send(ctx, lines)
		}
		if err != nil && linesRefused(err) {
			if len(b.lines) > 1 { // smaller, until the line is found
				size = len(b.lines) / 2
				continue
			}
			var set bool
			if set, err = q.setAside(ctx, d, err); set && err == nil {
				size, idle = perBatch, time.Now()
				continue
			}
		}
		if err != nil {
			q.failed(err)
			return err
		}
		if err := q.sent(b); err != nil {
			return err
		}
		idle = time.Now()
	}
	return ctx.Err()
}

// setAside is for a line that the receiver refused on its own. Is it the line
// or the receiver? The lines after it are sent, one by one, and if one of them
// is stored, the refused ones before it are set aside and counted: the next
// heartbeat tells their numbers. If none is stored, or there is no line after
// it yet, nothing is set aside, and it is tried again later.
func (q Queue) setAside(ctx context.Context, d *Dest, why error) (bool, error) {
	b, err := q.next(1 + maxProbe)
	if err != nil {
		return false, err
	}
	if b == nil {
		return false, why
	}
	for i := 1; i < len(b.lines); i++ {
		lines := atLevel(b.lines[i:i+1], d.Level)
		if len(lines) == 0 {
			continue
		}
		err := d.Send(ctx, lines)
		if err != nil && linesRefused(err) {
			why = err
			continue
		}
		if err != nil {
			return false, err
		}
		return true, q.skip(b, i, why)
	}
	return false, why
}

// maxProbe is how many lines after a refused one are tried before it counts
// as the receiver's problem.
const maxProbe = 5

// skip notes that b's lines before i were refused and line i was stored.
func (q Queue) skip(b *batch, i int, why error) error {
	sf, s, done, err := q.open(patient)
	if err != nil {
		return err
	}
	defer done()
	h := q.head()
	fi, err := os.Lstat(h)
	if err != nil || inode(fi) != b.ino {
		return nil // emptied meanwhile: they go again, which is better than lost
	}
	if due(s.RefusedAt, showRefused) {
		s.RefusedAll = 0
	}
	for _, l := range b.lines[:i] {
		var r Record
		json.Unmarshal(l, &r)
		s.Refused++
		s.RefusedAll++
		if r.Seq > 0 {
			s.RefusedSeq = append(s.RefusedSeq, r.Seq)
		}
	}
	s.RefusedWhy, s.RefusedAt = why.Error(), time.Now().UTC()
	s.OK, s.Fails, s.Error = time.Now().UTC(), 0, ""
	if s.Off = b.ends[i]; s.Off >= fi.Size() {
		s.Off = 0
		os.Remove(h)
	}
	return save(sf, s)
}

// heartbeat queues a sign of life if one is due. It is called when nothing is
// waiting, so lines that were given up have not been told yet.
func (q Queue) heartbeat(lock *os.File, to func() (*Dest, error), beat func(bool) Record) (made bool, err error) {
	f, s, done, err := q.open(patient)
	if err != nil {
		return false, err
	}
	daily, lost := due(s.Beat, beatEvery), s.Dropped > 0 || s.Refused > 0
	done()
	if !daily && !lost {
		return false, nil
	}
	if _, err := to(); err != nil {
		return false, err
	}
	if daily {
		// The daily one takes a while. Until then nobody else makes it (if this
		// process is killed, in ten minutes), and others can send.
		if f, s, done, err = q.open(patient); err != nil {
			return false, err
		}
		s.Beat = time.Now().UTC().Add(10*time.Minute - beatEvery)
		err = save(f, s)
		done()
		if err != nil {
			return false, err
		}
		syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	}
	r := beat(daily)
	if daily {
		// Queued whoever is sending now. If that is somebody else for long, they
		// send it.
		defer func() {
			for end := time.Now().Add(attempt); err == nil && syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; time.Sleep(50 * time.Millisecond) {
				if time.Now().After(end) {
					err = ErrBusy
				}
			}
		}()
		if _, err := to(); err != nil { // switched off meanwhile
			return false, err
		}
	}
	if f, s, done, err = q.open(patient); err != nil {
		return false, err
	}
	defer done()
	if !daily && s.Dropped == 0 && s.Refused == 0 {
		return false, nil
	}
	if daily {
		s.Beat = time.Now().UTC()
	}
	r.Time, r.Event, r.Dropped = time.Now().UTC(), "heartbeat", s.Dropped
	r.Refused, r.RefusedSeq = s.Refused, slices.Clone(s.RefusedSeq)
	return true, q.add(f, s, r)
}

// Beat makes the next Run send a heartbeat.
func (q Queue) Beat() error {
	f, s, done, err := q.create(patient)
	if err != nil {
		return err
	}
	defer done()
	s.Beat, s.Fails = time.Time{}, 0
	return save(f, s)
}

// Clear forgets what is waiting, for when sending is switched off.
func (q Queue) Clear() error {
	f, s, done, err := q.create(patient)
	if err != nil {
		return err
	}
	defer done()
	os.Remove(q.path("queue.old"))
	os.Remove(q.path("queue"))
	s.Off, s.Dropped, s.Fails, s.Error = 0, 0, 0, ""
	s.Refused, s.RefusedSeq, s.RefusedWhy, s.RefusedAll, s.RefusedAt = 0, nil, "", 0, time.Time{}
	return save(f, s)
}

// sameMachine gives a disk that was cloned into another machine its own id.
func (q Queue) sameMachine() error {
	id := machineID() // can take a while, so before the queue is locked
	f, s, done, err := q.open(patient)
	if err != nil {
		return err
	}
	defer done()
	now := hardware(s.Device, id)
	if now == "" || now == s.Machine {
		return nil
	}
	if s.Machine != "" {
		q.renew(s, s.File)
		now = hardware(s.Device, id)
	}
	s.Machine = now
	return save(f, s)
}

var uuidRe = regexp.MustCompile(`"IOPlatformUUID" = "([0-9A-Fa-f-]{36})"`)

// machineID is replaced in tests.
var machineID = func() string {
	if runtime.GOOS != "darwin" {
		b, _ := os.ReadFile("/etc/machine-id")
		return strings.TrimSpace(string(b))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if m := uuidRe.FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return ""
}

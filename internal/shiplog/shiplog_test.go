package shiplog

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
)

func all(string) bool { return true }

func init() { machineID = func() string { return "" } }

// receiver is a fake log server that can misbehave.
type receiver struct {
	*httptest.Server
	mu   sync.Mutex
	got  []Record
	auth []string
	bad  func(w http.ResponseWriter, n int) bool // true: answered already
	// badBody is bad with the request's body.
	badBody func(w http.ResponseWriter, body []byte) bool
	n       int
}

func newReceiver(t *testing.T) *receiver {
	r := &receiver{}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.n++
		r.auth = append(r.auth, q.Header.Get("Authorization"))
		if r.bad != nil && r.bad(w, bytes.Count(b, []byte("\n"))) || r.badBody != nil && r.badBody(w, b) {
			return
		}
		for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			var x Record
			if json.Unmarshal(l, &x) != nil {
				t.Errorf("not JSON: %q", l)
			}
			r.got = append(r.got, x)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) dest() *Dest {
	u, _ := url.Parse(r.URL)
	// The test certificate is made for example.com and 127.0.0.1.
	return &Dest{URL: u, Token: "write-only-token", CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.Certificate().Raw})}
}

// seqs returns the numbers received per device, without doubles.
func (r *receiver) seqs() map[string]map[int64]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]map[int64]int{}
	for _, x := range r.got {
		if out[x.Device] == nil {
			out[x.Device] = map[int64]int{}
		}
		out[x.Device][x.Seq]++
	}
	return out
}

func run(q Queue, d *Dest) error {
	return q.Run(context.Background(), func() (*Dest, error) { return d, nil }, func(bool) Record { return Record{Version: "t"} }, 0)
}

func TestEverythingArrivesOnce(t *testing.T) {
	q, r := Queue{filepath.Join(t.TempDir(), "ship")}, newReceiver(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() { // each opens the files anew, like separate commands
			defer wg.Done()
			for range 100 {
				for q.Add(Record{Event: "access"}) != nil {
				}
			}
		}()
	}
	for range 5 { // senders in between
		if err := run(q, r.dest()); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	if err := run(q, r.dest()); err != nil {
		t.Fatal(err)
	}
	x, _ := q.Info()
	got := r.seqs()[x.Device]
	if len(got) != 2002 || x.Seq != 2002 || x.Backlog != 0 || x.OK == nil { // and the device and heartbeat lines
		t.Fatalf("%d %+v", len(got), x)
	}
	for n, c := range got {
		if n < 1 || n > 2002 || c != 1 {
			t.Errorf("%d came %d times", n, c)
		}
	}
	if q.Due() {
		t.Error("due with nothing to do")
	}
	left, _ := os.ReadDir(q.Dir)
	if len(left) != 3 { // state, lock, sending
		t.Error(left)
	}
}

func TestOfflineForWeeks(t *testing.T) {
	old := maxPart
	maxPart = 64 << 10
	defer func() { maxPart = old }()
	q, r := Queue{filepath.Join(t.TempDir(), "ship")}, newReceiver(t)
	down := r.dest()
	down.URL = &url.URL{Scheme: "https", Host: "127.0.0.1:1"}
	if err := run(q, down); err == nil || strings.Contains(err.Error(), down.Token) {
		t.Fatal(err)
	}
	if q.Due() {
		t.Error("tries again at once")
	}
	for i := range 5000 {
		if err := q.Add(Record{Event: "access", Tokens: []string{fmt.Sprint("KEY_", i)}}); err != nil {
			t.Fatal(err)
		}
	}
	x, _ := q.Info()
	size := int64(0)
	for _, n := range []string{"queue", "queue.old"} {
		if fi, err := os.Stat(filepath.Join(q.Dir, n)); err == nil {
			size += fi.Size()
		}
	}
	if x.Dropped == 0 || x.Dropped+x.Backlog != x.Seq || size > 2*maxPart+1000 {
		t.Fatalf("%+v, %d bytes", x, size)
	}
	if err := run(q, r.dest()); err != nil {
		t.Fatal(err)
	}
	// The newest came, the gap is announced, and then it is over.
	got := r.seqs()[x.Device]
	var told int64
	for _, g := range r.got {
		told = max(told, g.Dropped)
	}
	y, _ := q.Info()
	if got[x.Seq] != 1 || int64(len(got)) != y.Seq-x.Dropped || told != x.Dropped || y.Dropped != 0 || y.Backlog != 0 || y.Error != "" {
		t.Errorf("got %d, told %d, %+v", len(got), told, y)
	}
}

func TestHostileReceiver(t *testing.T) {
	q, r := Queue{filepath.Join(t.TempDir(), "ship")}, newReceiver(t)
	other := newReceiver(t)
	for i := range 9 {
		q.Add(Record{Event: fmt.Sprint(i)})
	}
	for name, bad := range map[string]func(w http.ResponseWriter, n int) bool{
		"redirect": func(w http.ResponseWriter, _ int) bool {
			w.Header().Set("Location", other.URL)
			w.WriteHeader(307)
			return true
		},
		"refused": func(w http.ResponseWriter, _ int) bool { w.WriteHeader(401); return true },
		"broken":  func(w http.ResponseWriter, _ int) bool { panic(http.ErrAbortHandler) },
	} {
		r.bad = bad
		if err := run(q, r.dest()); err == nil {
			t.Error(name, "counted as delivered")
		}
		q.Beat()
	}
	if other.n != 0 {
		t.Error("followed a redirect")
	}
	// An endless answer is not read to the end, and 413 makes smaller batches.
	r.bad = func(w http.ResponseWriter, n int) bool {
		if n > 3 {
			w.WriteHeader(413)
			return true
		}
		for range 1000 {
			if _, err := w.Write(make([]byte, 10<<10)); err != nil {
				break
			}
		}
		return false
	}
	start := time.Now()
	if err := run(q, r.dest()); err != nil || time.Since(start) > 10*time.Second {
		t.Error(err, time.Since(start))
	}
	x, _ := q.Info()
	if len(r.seqs()[x.Device]) != int(x.Seq) || x.Backlog != 0 {
		t.Errorf("%v %+v", r.seqs(), x)
	}
}

func TestUntrustedCertificate(t *testing.T) {
	r := newReceiver(t)
	d := r.dest()
	d.CA = nil
	t.Setenv("SSL_CERT_FILE", "/nope")
	if err := d.Send(context.Background(), [][]byte{[]byte("{}")}); err == nil || r.n != 0 {
		t.Error(err)
	}
}

func TestEditedQueue(t *testing.T) {
	q, r := Queue{filepath.Join(t.TempDir(), "ship")}, newReceiver(t)
	add := func(n int) {
		for range n {
			q.Add(Record{Event: "access"})
		}
	}
	add(5)
	run(q, r.dest())
	x, _ := q.Info()
	// Deleted: the numbers go on, so it shows.
	add(5)
	os.Remove(filepath.Join(q.Dir, "queue"))
	add(1)
	run(q, r.dest())
	got := r.seqs()[x.Device]
	if got[x.Seq+5] != 0 || got[x.Seq+6] != 1 {
		t.Error("no gap", got)
	}
	// Rubbish is skipped and does not block the rest.
	add(1)
	p := filepath.Join(q.Dir, "queue")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, append([]byte("rubbish\n\x00\xff\n"+strings.Repeat("x", 3<<20)+"\n"), b...), 0o600)
	add(1)
	if err := run(q, r.dest()); err != nil {
		t.Fatal(err)
	}
	if y, _ := q.Info(); r.seqs()[x.Device][y.Seq] != 1 || y.Backlog != 0 {
		t.Errorf("%+v", y)
	}
	// Links lead nowhere else.
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, []byte("mine"), 0o600)
	os.Remove(p)
	os.Symlink(target, p)
	add(1)
	if b, _ := os.ReadFile(target); string(b) != "mine" {
		t.Error("wrote through a link")
	}
	// A broken state starts over under a new id.
	os.Remove(p)
	os.WriteFile(filepath.Join(q.Dir, "state"), []byte("{"), 0o600)
	add(1)
	if y, _ := q.Info(); y.Device == x.Device || y.Seq != 2 {
		t.Errorf("%+v", y)
	}
}

// Two laptops from one backup, and a disk cloned into another machine.
func TestCopiesGetTheirOwnID(t *testing.T) {
	a, r := Queue{filepath.Join(t.TempDir(), "ship")}, newReceiver(t)
	for range 3 {
		a.Add(Record{Event: "access"})
	}
	b := Queue{filepath.Join(t.TempDir(), "ship")}
	if err := os.CopyFS(b.Dir, os.DirFS(a.Dir)); err != nil {
		t.Fatal(err)
	}
	for _, q := range []Queue{a, b, a, b} {
		q.Add(Record{Event: "access"})
		if err := run(q, r.dest()); err != nil {
			t.Fatal(err)
		}
	}
	x, _ := a.Info()
	y, _ := b.Info()
	if x.Device == y.Device {
		t.Fatal("same id")
	}
	linked := false
	for _, g := range r.got {
		linked = linked || g.Device == y.Device && g.Event == "device" && g.Before == x.Device && g.BeforeSeq == 4
	}
	if !linked {
		t.Error("the new device does not say which one it was")
	}
	defer func() { machineID = func() string { return "" } }()
	machineID = func() string { return "one" }
	run(a, r.dest())
	if z, _ := a.Info(); z.Device != x.Device {
		t.Error("new id on the same machine")
	}
	machineID = func() string { return "two" }
	run(a, r.dest())
	if z, _ := a.Info(); z.Device == x.Device {
		t.Error("a cloned disk keeps the id")
	}
}

func TestClockChanges(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		last time.Time
		want bool
	}{{now, false}, {now.Add(-25 * time.Hour), true}, {now.Add(48 * time.Hour), true}, {time.Time{}, true}} {
		if due(c.last, beatEvery) != c.want {
			t.Error(c.last)
		}
	}
	if wait(0) != 0 || wait(1) != time.Minute || wait(100) != time.Hour {
		t.Error("wait")
	}
}

// The sender outlives the command that started it. When ocluso's folder is
// deleted meanwhile, it must not make it again: TestLogToProduct failed on
// that now and then, as the sender wrote into the folder being removed.
func TestSenderLeavesDeletedFolder(t *testing.T) {
	home := filepath.Join(t.TempDir(), "ocluso")
	q := Queue{filepath.Join(home, "ship")}
	if err := q.Add(Record{Event: "access"}); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(home); err != nil {
		t.Fatal(err)
	}
	dest := func() (*Dest, error) { return nil, errors.New("unreachable") }
	if err := q.Run(context.Background(), dest, func(bool) Record { return Record{Version: "t"} }, 0); err != nil {
		t.Error(err)
	}
	q.failed(errors.New("unreachable"))
	q.sameMachine()
	if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the sender made %s again: %v", home, err)
	}
}

func TestSlowHolderDoesNotHoldUpCommands(t *testing.T) {
	q := Queue{filepath.Join(t.TempDir(), "ship")}
	_, _, done, err := q.create(quick)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for range 3 { // kept, and numbered later
		if err := q.Add(Record{Event: "access"}); err != nil {
			t.Error(err)
		}
	}
	if time.Since(start) > 2*time.Second || !q.Due() {
		t.Error(time.Since(start))
	}
	if _, err := q.Check(); !errors.Is(err, ErrBusy) {
		t.Error("a queue that is held must show", err)
	}
	done()
	r := newReceiver(t)
	if err := run(q, r.dest()); err != nil {
		t.Fatal(err)
	}
	x, _ := q.Info()
	if got := r.seqs()[x.Device]; len(got) != 5 || x.Seq != 5 || x.Dropped != 0 { // and device, heartbeat
		t.Error(got, x)
	}
	if _, err := os.Stat(q.path("late")); err == nil {
		t.Error("left behind")
	}
}

// Lines come in late while others take them up.
func TestLateLinesAreNotLost(t *testing.T) {
	q, r := Queue{filepath.Join(t.TempDir(), "ship")}, newReceiver(t)
	q.Add(Record{Event: "access"})
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 100 {
				if err := q.later(Record{Event: "late"}); err != nil {
					t.Error(err)
				}
			}
		}()
		go func() {
			defer wg.Done()
			for range 50 {
				q.Check()
			}
		}()
	}
	wg.Wait()
	if err := run(q, r.dest()); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, g := range r.got {
		if g.Event == "late" {
			n++
		}
	}
	if x, _ := q.Info(); n != 800 || len(r.seqs()[x.Device]) != int(x.Seq) {
		t.Errorf("%d arrived, %+v", n, x)
	}
}

// A line that was cut short (a full disk, a crash) does not spoil the next.
func TestCutLine(t *testing.T) {
	q, r := Queue{filepath.Join(t.TempDir(), "ship")}, newReceiver(t)
	q.Add(Record{Event: "a"})
	f, _ := os.OpenFile(q.path("queue"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"device":"x","se`)
	f.Close()
	q.Add(Record{Event: "b"})
	if err := run(q, r.dest()); err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(r.got); !bytes.Contains(b, []byte(`"event":"b"`)) {
		t.Errorf("%s", b)
	}
}

// The same in the file for lines that came while the queue was held.
func TestCutLateLine(t *testing.T) {
	q, r := Queue{filepath.Join(t.TempDir(), "ship")}, newReceiver(t)
	q.Add(Record{Event: "a"})
	os.WriteFile(q.path("late"), []byte(`{"event":"cu`), 0o600)
	q.later(Record{Event: "b"})
	if err := run(q, r.dest()); err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(r.got); !bytes.Contains(b, []byte(`"event":"b"`)) {
		t.Errorf("%s", b)
	}
	os.WriteFile(q.path("late"), []byte(`{"event":"cu`), 0o600)
	if err := run(q, r.dest()); err != nil || q.Due() {
		t.Error("a cut line keeps the sender busy", err)
	}
}

// A broken setup is an error people can see, and is not tried all the time.
func TestBrokenSetupShows(t *testing.T) {
	q := Queue{filepath.Join(t.TempDir(), "ship")}
	q.Add(Record{Event: "access", Time: time.Now()})
	err := q.Run(context.Background(), func() (*Dest, error) { return nil, errors.New("no certificates") }, nil, 0)
	x, _ := q.Info()
	if err == nil || x.Error != "no certificates" || x.Backlog != 2 || x.Oldest == nil || q.Due() {
		t.Error(err, x)
	}
}

// While the slow daily sign of life is being made, others can send, and
// nothing is sent any more once sending was switched off.
func TestSwitchedOffDuringHeartbeat(t *testing.T) {
	q, r := Queue{filepath.Join(t.TempDir(), "ship")}, newReceiver(t)
	off := false
	dest := func() (*Dest, error) {
		if off {
			return nil, nil
		}
		return r.dest(), nil
	}
	err := q.Run(context.Background(), dest, func(bool) Record {
		q.Add(Record{Event: "log-to"})
		if err := q.Run(context.Background(), dest, nil, 0); err != nil {
			t.Error("the last word was not sent:", err)
		}
		off = true
		return Record{}
	}, 0)
	b, _ := json.Marshal(r.got)
	if err != nil || !bytes.Contains(b, []byte("log-to")) || bytes.Contains(b, []byte("heartbeat")) {
		t.Errorf("%v %s", err, b)
	}
}

// No level lets out what somebody typed after a program's name.
func TestArgumentsStayHere(t *testing.T) {
	for _, e := range []audit.Entry{
		{Event: "access", Via: "run", Command: "sh -c secret-value"},
		{Event: "access", Via: "run", Command: "secret-value"},
		{Event: "denied", Via: "hook", Command: "sh secret-value", Result: "guard: secret-value 1"},
		{Event: "request", Via: "mcp", Result: "rotation requested: secret-value"},
		{Event: "check", Result: "secret-value1"},
		{Event: "end", Via: "shim", Command: "sh --password=secret-value", Result: "exit 1 secret-value"},
	} {
		b, _ := json.Marshal(From(e, "full", all))
		if bytes.Contains(b, []byte("secret-value")) {
			t.Errorf("%s", b)
		}
		if e.Via == "shim" && (!bytes.Contains(b, []byte(`"program":"sh"`)) || !bytes.Contains(b, []byte(`"result":"exit 1"`))) {
			t.Errorf("%s", b)
		}
	}
	// A key in place of a name, from a project's file or a variable.
	none := func(string) bool { return false }
	b, _ := json.Marshal(From(audit.Entry{Event: "denied", Actor: "secret-value", Client: "secret-value", Tokens: []string{"secret-value"}}, "full", none))
	if bytes.Contains(b, []byte("secret-value")) || !bytes.Contains(b, []byte(`"actor":"another agent"`)) || !bytes.Contains(b, []byte(`["(not stored)"]`)) {
		t.Errorf("%s", b)
	}
	for in, want := range map[[2]string]string{{"approval", "approved: by Ada"}: "approved", {"approval", "asked"}: "asked", {"denied", "approval declined: by Ada"}: "approval: declined", {"denied", "approval by Ada"}: "", {"denied", "paused: all agents"}: "paused: all agents", {"denied", "paused: this conversation"}: "paused: this conversation", {"denied", "paused: something else"}: ""} {
		if r := From(audit.Entry{Event: in[0], Result: in[1]}, "names", all); r.Result != want {
			t.Errorf("%v: %q", in, r.Result)
		}
	}
	if r := From(audit.Entry{Event: "denied", Result: "guard: print-token"}, "names", all); r.Result != "guard: print-token" {
		t.Error(r.Result)
	}
	if r := reason(audit.Entry{Event: "denied", Via: "shim", Result: "paused: this conversation"}); r != "paused" {
		t.Errorf("a pause: %q", r)
	}
}

func TestNamesLevelSaysLittle(t *testing.T) {
	e := audit.Entry{Time: time.Now(), ID: "i", Event: "check", Actor: "human", Client: "Zed", Via: "check", Tokens: []string{"K"}, Command: "curl secret-project", Cwd: "/Users/me/client/secret-project", Parent: "zsh[1]", Result: "valid: authenticated as octocat"}
	b, _ := json.Marshal(From(e, "names", all))
	for _, s := range []string{"octocat", "secret-project", "client", "zsh", "Zed"} {
		if strings.Contains(string(b), s) {
			t.Errorf("%s in %s", s, b)
		}
	}
	if !strings.Contains(string(b), `"result":"valid"`) {
		t.Errorf("%s", b)
	}
	for in, want := range map[string]string{"exit 1, value hidden": "exit 1", "weird /path": ""} {
		if r := From(audit.Entry{Event: "end", Result: in}, "names", all); r.Result != want {
			t.Errorf("%q -> %q", in, r.Result)
		}
	}
	if r := From(audit.Entry{Event: "log-to", Result: "on: https://x"}, "names", all); r.Result != "on" {
		t.Error(r.Result)
	}
	if b, _ := json.Marshal(From(e, "full", all)); !strings.Contains(string(b), "secret-project") {
		t.Errorf("%s", b)
	}
}

func TestSyslog(t *testing.T) {
	r := newReceiver(t) // for its certificate
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: r.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	msgs := make(chan string, 100)
	go func() {
		defer close(msgs)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			for b := bufio.NewReader(c); ; {
				n, err := b.ReadString(' ')
				if err != nil {
					break
				}
				size, _ := strconv.Atoi(strings.TrimSpace(n))
				m := make([]byte, size)
				io.ReadFull(b, m)
				msgs <- string(m)
			}
			c.Close()
		}
	}()
	d := r.dest()
	d.URL = &url.URL{Scheme: "syslog+tls", Host: l.Addr().String()}
	q := Queue{filepath.Join(t.TempDir(), "ship")}
	q.Add(Record{Event: "denied", Time: time.Date(2026, 1, 2, 3, 4, 5, 6e6, time.UTC), Tokens: []string{"K"}})
	if err := run(q, d); err != nil {
		t.Fatal(err)
	}
	x, _ := q.Info()
	l.Close()
	var got []string
	for m := range msgs {
		got = append(got, m)
	}
	want := "<108>1 2026-01-02T03:04:05.006Z " + x.Device + ` ocluso - denied - {"device":"` + x.Device + `","seq":2,`
	if len(got) != 3 || !strings.HasPrefix(got[1], want) || !strings.HasPrefix(got[0], "<109>1 ") {
		t.Errorf("%q", got)
	}
	if err := d.Send(context.Background(), [][]byte{[]byte("{}")}); err == nil {
		t.Error("delivered to nobody")
	}
}

func TestDestinations(t *testing.T) {
	for s, want := range map[string]string{"https://logs.example.com/in": "https://logs.example.com/in", "syslog+tls://logs.example.com": "syslog+tls://logs.example.com:6514", "syslog+tls://l:1514": "syslog+tls://l:1514",
		"http://x": "", "syslog://x": "", "syslog+tls://x/y": "", "https://u:p@x": "", "https://x?y=z": "", "s3://b": "", "": "", "off": ""} {
		u, err := ParseDest(s)
		if (err == nil) != (want != "") || err == nil && u.String() != want {
			t.Errorf("%q: %v %v", s, u, err)
		}
	}
}

// What was queued at level full must not reach somebody who gets names only.
func TestWaitingLinesFollowTheLevel(t *testing.T) {
	r, q := newReceiver(t), Queue{t.TempDir()}
	e := audit.Entry{Time: time.Now(), Event: "end", Tokens: []string{"K"}, Via: "run", Command: "sh secret-plan", Cwd: "/w/secret-plan", Parent: "secret-plan", Result: "exit 3, secret-plan"}
	if err := q.Add(From(e, "full", all)); err != nil {
		t.Fatal(err)
	}
	d := r.dest()
	d.Level = "names"
	if err := q.Run(context.Background(), func() (*Dest, error) { return d, nil }, func(bool) Record { return Record{Version: "1"} }, 0); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r.got)
	if bytes.Contains(b, []byte("secret-plan")) || !bytes.Contains(b, []byte(`"result":"exit 3"`)) || !bytes.Contains(b, []byte(`"version":"1"`)) {
		t.Fatalf("%s", b)
	}
}

// A line the receiver keeps refusing is set aside once a line after it is
// stored, and the heartbeat tells its number. A receiver that refuses
// everything gets nothing set aside.
func TestRefusedLineDoesNotBlock(t *testing.T) {
	q, r := Queue{filepath.Join(t.TempDir(), "ship")}, newReceiver(t)
	poison := func(w http.ResponseWriter, body []byte) bool {
		if bytes.Contains(body, []byte(`"poison"`)) {
			w.WriteHeader(400)
			return true
		}
		return false
	}
	r.badBody = poison
	for _, e := range []string{"a", "b", "c", "poison", "d", "e"} {
		q.Add(Record{Event: e})
	}
	if err := run(q, r.dest()); err != nil {
		t.Fatal(err)
	}
	x, _ := q.Info()
	got := r.seqs()[x.Device]
	var beat Record
	for _, g := range r.got {
		if g.Event == "heartbeat" && g.Refused > 0 {
			beat = g
		}
	}
	if got[5] != 0 || len(got) != int(x.Seq)-1 || beat.Refused != 1 || !slices.Equal(beat.RefusedSeq, []int64{5}) || x.Refused != 1 || x.RefusedWhy == "" || x.Backlog != 0 { // 1 is the device's line
		t.Fatalf("got %v, heartbeat %+v, %+v", got, beat, x)
	}

	// The last line: nothing after it shows that it is the line's fault.
	q.Add(Record{Event: "poison"})
	if err := run(q, r.dest()); err == nil {
		t.Fatal("counted as delivered")
	}
	if x, _ = q.Info(); x.Backlog != 1 || x.Refused != 1 {
		t.Fatalf("%+v", x)
	}
	q.Beat()
	q.Add(Record{Event: "f"})
	if err := run(q, r.dest()); err != nil {
		t.Fatal(err)
	}
	if x, _ = q.Info(); x.Backlog != 0 || x.Refused != 2 {
		t.Fatalf("%+v", x)
	}

	// A receiver that refuses everything: nothing is set aside.
	r.badBody = func(w http.ResponseWriter, _ []byte) bool { w.WriteHeader(400); return true }
	for _, e := range []string{"g", "h", "i"} {
		q.Add(Record{Event: e})
	}
	q.Beat()
	if err := run(q, r.dest()); err == nil {
		t.Fatal("counted as delivered")
	}
	if x, _ = q.Info(); x.Backlog < 3 || x.Refused != 2 {
		t.Fatalf("%+v", x)
	}
}

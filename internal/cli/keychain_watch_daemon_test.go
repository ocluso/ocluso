package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
)

// The root side, run against stand-ins for eslogger: shell scripts that print
// the hand-written fixture, or fail the way eslogger is documented to. No
// eslogger is run here (it needs root and Full Disk Access).

type watchRig struct {
	t      *testing.T
	a      *App
	dir    string // the made-up /var/db/ocluso-watch
	vault  string // the made-up broker plist
	esl    string
	called string // where the stand-in writes the arguments it got
}

func newWatchRig(t *testing.T) *watchRig {
	t.Helper()
	fixture, err := filepath.Abs("../eswatch/testdata/handwritten.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	a, _, _ := testApp(t)
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	root := t.TempDir()
	r := &watchRig{t: t, a: a, dir: filepath.Join(root, "watch"), vault: filepath.Join(root, "com.ocluso.broker.plist"),
		esl: filepath.Join(root, "eslogger"), called: filepath.Join(root, "called")}
	old := keychainWatchDir
	keychainWatchDir = func() string { return r.dir }
	t.Cleanup(func() { keychainWatchDir = old })
	if err := os.WriteFile(r.vault, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	r.stand(`cat ` + shellQuote(fixture))
	return r
}

// stand writes the stand-in eslogger: body after recording its arguments.
func (r *watchRig) stand(body string) {
	r.t.Helper()
	if err := os.WriteFile(r.esl, []byte("#!/bin/sh\necho \"$@\" > "+shellQuote(r.called)+"\n"+body+"\n"), 0o755); err != nil {
		r.t.Fatal(err)
	}
}

func (r *watchRig) run() watchStatus {
	r.t.Helper()
	err := r.a.cmdKeychainWatch([]string{"--eslogger", r.esl, "--vault", r.vault, "--once",
		"--spool", keychainSpool(), "--status", keychainWatchStatus(), "--ocluso-team", "ABCDE12345", "--ocluso-path", "/Users/jane/go/bin/ocluso"})
	if err != nil {
		r.t.Fatal(err)
	}
	var st watchStatus
	b, err := os.ReadFile(keychainWatchStatus())
	if err != nil || json.Unmarshal(b, &st) != nil {
		r.t.Fatalf("status: %v %s", err, b)
	}
	return st
}

func (r *watchRig) spool() (reads, warns []watchRecord) {
	b, _ := os.ReadFile(keychainSpool())
	for _, l := range strings.Split(string(b), "\n") {
		var rec watchRecord
		if json.Unmarshal([]byte(l), &rec) != nil {
			continue
		}
		if rec.Read != nil {
			reads = append(reads, rec)
		} else {
			warns = append(warns, rec)
		}
	}
	return reads, warns
}

// eslogger prints, the watch writes what it finds, and says why it is off
// once eslogger ends.
func TestWatchDaemonReadsEslogger(t *testing.T) {
	r := newWatchRig(t)
	// The fixture has two lines of schema_version 2 near its end: those stop it.
	st := r.run()
	if got, _ := os.ReadFile(r.called); strings.TrimSpace(string(got)) != "exec fork exit" {
		t.Errorf("eslogger was started with %q", got)
	}
	reads, warns := r.spool()
	if st.On || !strings.Contains(st.Reason, "schema_version 2") || len(reads) < 10 || st.Reads != int64(len(reads)) {
		t.Fatalf("status %+v, %d reads", st, len(reads))
	}
	var offs []string
	for _, w := range warns {
		if w.Kind == "off" {
			offs = append(offs, w.Warn)
		}
	}
	if len(offs) != 1 || !strings.Contains(offs[0], "the keychain watch is off: eslogger's output is schema_version 2") {
		t.Errorf("off records: %q", offs)
	}
	// The developer's build at a path anyone could change is no proof.
	unproven := 0
	for _, x := range reads {
		if x.Read.Ocluso == "unproven" {
			unproven++
		}
	}
	if unproven != 2 { // the developer's build, and /tmp/x/ocluso
		t.Errorf("%d unproven", unproven)
	}
	if st.PID != os.Getpid() || st.Version != Version || st.Checked.IsZero() {
		t.Errorf("status: %+v", st)
	}
}

// The ways eslogger can't be had: each is a plain "off: reason", no crash.
func TestWatchDaemonOff(t *testing.T) {
	r := newWatchRig(t)
	r.stand(`echo "eslogger: es_new_client: ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED" >&2; exit 1`)
	if st := r.run(); st.On || !strings.Contains(st.Reason, "no Full Disk Access") || !strings.Contains(st.Reason, "ERR_NOT_PERMITTED") {
		t.Errorf("no FDA: %+v", st)
	}
	r.stand(`echo "eslogger: ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED" >&2; exit 1`)
	if st := r.run(); !strings.Contains(st.Reason, "must run as root") {
		t.Errorf("not root: %+v", st)
	}
	r.stand(`echo "something else broke" >&2; exit 3`)
	if st := r.run(); !strings.Contains(st.Reason, "eslogger stopped (exit status 3): something else broke") {
		t.Errorf("other: %+v", st)
	}
	r.stand(`exit 0`)
	if st := r.run(); st.Reason != "eslogger ended without saying why" {
		t.Errorf("ended: %+v", st)
	}
	r.stand(`printf '{"schema_version":1,"event":'`) // cut short
	if st := r.run(); st.On || st.Reason == "" {
		t.Errorf("cut short: %+v", st)
	}
	os.Remove(r.esl)
	if st := r.run(); !strings.Contains(st.Reason, "there is no eslogger at "+r.esl+": it comes with macOS 13") {
		t.Errorf("missing: %+v", st)
	}
	os.Remove(r.vault)
	if st := r.run(); !strings.Contains(st.Reason, "the Vault isn't installed here") {
		t.Errorf("no vault: %+v", st)
	}
	// Each reason went to the spool once, for one alert each.
	_, warns := r.spool()
	if len(warns) < 7 {
		t.Errorf("%d off records: %+v", len(warns), warns)
	}
	// A schema it doesn't know stops it: reads after that line are not read.
	r = newWatchRig(t)
	r.stand(`echo '{"schema_version":9,"time":"2026-12-21T10:00:00Z","event":{"exit":{}},"process":{"audit_token":{"pid":5},"executable":{"path":"/bin/sh"}}}'
echo '{"schema_version":9,"time":"2026-12-21T10:00:01Z","process":{"audit_token":{"pid":6,"ruid":501},"ppid":1,"executable":{"path":"/bin/zsh"}},"event":{"exec":{"target":{"audit_token":{"pid":7,"ruid":501},"ppid":6,"executable":{"path":"/usr/bin/security"}},"args":["security","dump-keychain","-d"]}}}'
exec sleep 5`)
	began := time.Now()
	st := r.run()
	reads, _ := r.spool()
	if !strings.Contains(st.Reason, "schema_version 9, and this ocluso reads 1") || len(reads) != 0 || time.Since(began) > 4*time.Second {
		t.Errorf("schema 9: %+v, %d reads, %v", st, len(reads), time.Since(began))
	}
}

// broker status: what the status file says, and a daemon that went quiet.
func TestKeychainWatchReport(t *testing.T) {
	r := newWatchRig(t)
	if w := r.a.keychainWatchReport(); w.Installed || !strings.Contains(w.Fix, "--keychain-watch") {
		t.Errorf("not installed: %+v", w)
	}
	if !strings.HasPrefix(watchLine(r.a.keychainWatchReport()), "Keychain watch: not installed") {
		t.Error(watchLine(r.a.keychainWatchReport()))
	}
	now := time.Now().UTC()
	put := func(st watchStatus) {
		b, _ := json.Marshal(st)
		if err := writeRootFile(keychainWatchStatus(), b); err != nil {
			t.Fatal(err)
		}
	}
	put(watchStatus{On: true, Since: now.Add(-time.Hour), Checked: now, Reads: 3})
	if w := r.a.keychainWatchReport(); !w.Installed || !w.On || w.Reads != 3 || !strings.Contains(watchLine(w), "on since") {
		t.Errorf("on: %+v %s", w, watchLine(w))
	}
	put(watchStatus{On: true, Since: now.Add(-time.Hour), Checked: now.Add(-10 * time.Minute)})
	if w := r.a.keychainWatchReport(); w.On || !strings.Contains(w.Reason, "has said nothing since") || !strings.Contains(w.Fix, "kickstart") {
		t.Errorf("stale: %+v", w)
	}
	put(watchStatus{Reason: "eslogger has no Full Disk Access. An administrator gives it", Checked: now})
	if w := r.a.keychainWatchReport(); w.On || w.Fix != "" || !strings.HasPrefix(watchLine(w), "Keychain watch off: eslogger has no Full Disk Access") {
		t.Errorf("off: %+v", w)
	}
}

// An unproven read is ocluso's when the log has a line from that process,
// after it started; a line from an earlier process with the same pid is not.
func TestProvenByLog(t *testing.T) {
	r := newWatchRig(t)
	at := time.Now().UTC().Truncate(time.Second)
	audit.Log(audit.Entry{Time: at.Add(-time.Second), Event: "keychain-own", Actor: "human", Via: "cli", PID: 4242, Extra: true})
	rec := func(pid int, start time.Time) watchRecord {
		x := readRec(os.Getuid(), "find-generic-password", "service ocluso, account K", "/opt/homebrew/bin/ocluso")
		x.Time, x.Read.Time = at, at
		x.Read.Ocluso, x.Read.Reader.PID, x.Read.Reader.Start = "unproven", pid, start
		return x
	}
	other := readRec(os.Getuid(), "find-generic-password", "service X", "/usr/bin/python3")
	kept, proven := provenByLog([]watchRecord{rec(4242, at.Add(-time.Minute)), rec(4242, at.Add(time.Minute)), rec(5151, time.Time{}), other})
	if proven != 1 || len(kept) != 3 || kept[0].Read.Reader.Start != at.Add(time.Minute) || kept[2].Read.Item != "service X" {
		t.Fatalf("proven %d, kept %+v", proven, kept)
	}
	// The ones the log doesn't back are news, and say why.
	logged, told := r.a.tellKeychainReads(kept[:2])
	its := keychainAlerts(t)
	if logged != 2 || told != 1 || len(its) != 1 || !strings.Contains(its[0].Why, "read a keychain item outside ocluso: service ocluso, account K; the program is named ocluso or is at ocluso's path, but ocluso's log has no line from it (pid 4242, started") {
		t.Fatalf("%d %d %+v", logged, told, its)
	}
	if line := alertLine(its[0]); !strings.Contains(line, ", as ") {
		t.Errorf("the alert doesn't name the user: %s", line)
	}
}

// With the watch on, ocluso writes one line before its first read in a
// process; with it off, none.
func TestMarkOwnReads(t *testing.T) {
	r := newWatchRig(t)
	defer func(old func()) { keyring.BeforeRead = old }(keyring.BeforeRead)
	keyring.BeforeRead = r.a.markOwnReads
	count := func() (n int) {
		audit.Each(func(e audit.Entry) {
			if e.Event == "keychain-own" {
				n++
			}
		})
		return n
	}
	ownMarked.Store(false)
	r.a.markOwnReads()
	if count() != 0 {
		t.Fatal("marked with the watch off")
	}
	ownMarked.Store(false)
	if err := writeRootFile(keychainWatchStatus(), []byte(`{"on":true}`)); err != nil {
		t.Fatal(err)
	}
	r.a.markOwnReads()
	r.a.markOwnReads()
	var e audit.Entry
	audit.Each(func(x audit.Entry) {
		if x.Event == "keychain-own" {
			e = x
		}
	})
	if count() != 1 || e.PID != os.Getpid() || len(e.Tokens) != 0 || !e.Extra {
		t.Fatalf("%d lines, %+v", count(), e)
	}
}

// Only a file root alone can change, in folders only root can change, is
// ocluso by its path.
func TestSplitTrust(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "ocluso")
	os.WriteFile(exe, nil, 0o755)
	// A file of the system's that is no link. /usr/bin/true is one on a Mac,
	// and a link to one program that plays many on newer Linux.
	roots := ""
	for _, p := range []string{"/usr/bin/true", "/usr/bin/bash", "/usr/lib/os-release"} {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			if real, err := filepath.EvalSymlinks(p); err == nil && real == p {
				roots = p
				break
			}
		}
	}
	if roots == "" {
		t.Skip("no file here that is known to be root's alone and not a link")
	}
	sure, unproven := splitTrust([]string{roots, exe, "relative/ocluso", "/no/such/file"})
	if len(sure) != 1 || sure[0] != roots || len(unproven) != 3 {
		t.Errorf("sure %v, unproven %v", sure, unproven)
	}
	// A link: what it points to can change.
	link := filepath.Join(dir, "link")
	os.Symlink(roots, link)
	if rootsAlong(link) {
		t.Error("a link is not root's alone")
	}
}

func TestUserName(t *testing.T) {
	if userName(0) != "root" || userName(-1) != "" || userName(2147483000) != "uid 2147483000" {
		t.Errorf("%q %q %q", userName(0), userName(-1), userName(2147483000))
	}
}

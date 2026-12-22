package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/eswatch"
)

func readRec(uid int, verb, item, reader string) watchRecord {
	at := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	return watchRecord{Time: at, Read: &eswatch.Finding{Time: at, Match: eswatch.Match{Tool: "security", Verb: verb, Value: true, Item: item, Dump: verb == "dump-keychain"},
		Args: []string{"security", verb, "-w"}, UID: uid, PID: 7, Reader: eswatch.Proc{PID: 7, Exe: reader, UID: uid}}}
}

func keychainAlerts(t *testing.T) []alerts.Item {
	t.Helper()
	s, err := alerts.Load(alertsFile())
	if err != nil || s == nil {
		t.Fatalf("alerts: %v", err)
	}
	var out []alerts.Item
	for _, it := range s.Items {
		if it.Kind == "keychain" {
			out = append(out, it)
		}
	}
	return out
}

// A program reading an item is news once; a dump each time, counted up.
func TestKeychainReadsNews(t *testing.T) {
	a, _, _ := testApp(t)
	recs := []watchRecord{readRec(501, "find-generic-password", "service A", "/usr/bin/python3"), readRec(501, "dump-keychain", "every item", "/bin/zsh")}
	logged, told := a.tellKeychainReads(recs)
	if logged != 2 || told != 2 {
		t.Fatalf("first: %d %d", logged, told)
	}
	logged, told = a.tellKeychainReads(recs)
	if logged != 2 || told != 1 {
		t.Fatalf("again: %d %d", logged, told)
	}
	its := keychainAlerts(t)
	if len(its) != 2 || its[1].Count != 2 || !strings.Contains(alertLine(its[0]), "python read a keychain item outside ocluso: service A") {
		t.Fatalf("%+v %q", its, alertLine(its[0]))
	}
	// Another program, the same item: news.
	if _, told = a.tellKeychainReads([]watchRecord{readRec(501, "find-generic-password", "service A", "/usr/bin/ruby")}); told != 1 {
		t.Fatal("another program")
	}
}

// Claude Code reading its own login: written down once a day, no alert.
func TestKeychainQuiet(t *testing.T) {
	a, _, _ := testApp(t)
	r := readRec(501, "find-generic-password", "service Claude Code-credentials", "/x/claude")
	r.Read.Quiet = "Claude Code reads its own login"
	r.Read.Reader.TeamID, r.Read.Reader.SigningID = "Q6L2SF6YDW", "com.anthropic.claude-code"
	if logged, told := a.tellKeychainReads([]watchRecord{r, r}); logged != 1 || told != 0 {
		t.Fatalf("%d %d", logged, told)
	}
	a.Now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	if logged, _ := a.tellKeychainReads([]watchRecord{r}); logged != 1 {
		t.Fatal("the next day")
	}
}

func TestKeychainWarnings(t *testing.T) {
	a, _, _ := testApp(t)
	w := func(kind string) watchRecord { return watchRecord{Time: time.Now(), Warn: "x " + kind, Kind: kind} }
	if logged, told := a.tellKeychainReads([]watchRecord{w("malformed"), w("dropped"), w("schema-2"), w("missing-exec"), w("dropped")}); logged != 5 || told != 4 {
		t.Fatalf("%d %d", logged, told)
	}
	its := keychainAlerts(t)
	if len(its) != 3 || its[0].Count != 2 || !strings.HasPrefix(alertLine(its[0]), "The keychain watch may miss reads") {
		t.Fatalf("%+v", its)
	}
}

// The spool is read on from where the last time stopped, also once it moved
// to .1, and a line still being written waits.
func TestCollectSpool(t *testing.T) {
	a, _, _ := testApp(t)
	dir := t.TempDir()
	spool := filepath.Join(dir, "reads.jsonl")
	uid := os.Getuid()
	for _, item := range []string{"service A", "service B"} {
		if err := appendSpool(spool, readRec(uid, "find-generic-password", item, "/usr/bin/python3")); err != nil {
			t.Fatal(err)
		}
	}
	if err := appendSpool(spool, readRec(uid+1, "find-generic-password", "someone else's", "/usr/bin/python3")); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(spool, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"time":"2026-12-21T10:00:00Z","read":{"tool":"sec`) // not done yet
	f.Close()
	logged, _, err := a.collectKeychainReads(spool, false)
	if err != nil || logged != 2 {
		t.Fatalf("first: %d %v", logged, err)
	}
	// It moves to .1 with one more line in it, and a new file starts.
	b, _ := os.ReadFile(spool)
	os.WriteFile(spool, []byte(strings.TrimSuffix(string(b), `{"time":"2026-12-21T10:00:00Z","read":{"tool":"sec`)), 0o644)
	appendSpool(spool, readRec(uid, "find-generic-password", "service C", "/usr/bin/python3"))
	os.Rename(spool, spool+".1")
	appendSpool(spool, readRec(uid, "find-generic-password", "service D", "/usr/bin/python3"))
	logged, told, err := a.collectKeychainReads(spool, false)
	if err != nil || logged != 2 || told != 2 {
		t.Fatalf("after the move: %d %d %v", logged, told, err)
	}
	if logged, _, _ = a.collectKeychainReads(spool, false); logged != 0 {
		t.Fatalf("nothing new: %d", logged)
	}
}

func TestSpoolMustBeRoots(t *testing.T) {
	testApp(t)
	dir := t.TempDir()
	spool := filepath.Join(dir, "reads.jsonl")
	appendSpool(spool, readRec(os.Getuid(), "dump-keychain", "every item", "/bin/zsh"))
	if err := rootsOnly(spool); err == nil || os.Getuid() == 0 {
		t.Fatalf("a file of the person's own: %v", err)
	}
	defer func(u int) { rootUID = u }(rootUID)
	rootUID = os.Getuid() // as if the test ran as root
	os.Chmod(dir, 0o755)
	if err := rootsOnly(spool); err != nil {
		t.Fatal(err)
	}
	os.Chmod(spool, 0o664)
	if err := rootsOnly(spool); err == nil {
		t.Fatal("a file others can write")
	}
}

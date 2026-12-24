package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/redact"
)

func TestLogReadFilterAndMask(t *testing.T) {
	t.Setenv("OCLUSO_NO_SYSLOG", "1")
	dir := t.TempDir()
	SetPath(filepath.Join(dir, "audit.log"))
	secret := "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	Log(Entry{Event: "access", Actor: "claude-code", Via: "shim", Tokens: []string{"GITHUB_TOKEN"},
		Command: "curl -H 'Authorization: Bearer " + secret + "' https://api.github.com"}, redact.Secret{Name: "GITHUB_TOKEN", Value: secret})
	Log(Entry{Event: "denied", Actor: "claude-code", Via: "hook", Command: "echo $GITHUB_TOKEN", Result: "guard: print-token"})
	Log(Entry{Event: "access", Actor: "human", Via: "run", Tokens: []string{"OPENAI_API_KEY"}, Command: "python eval.py --api-key=sk-proj-0123456789abcdef"})

	b, _ := os.ReadFile(Path())
	if strings.Contains(string(b), secret) || strings.Contains(string(b), "sk-proj-0123456789abcdef") {
		t.Fatal("value written to the audit log")
	}
	if fi, _ := os.Stat(Path()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	all, _ := Read(Filter{})
	if len(all) != 3 || all[0].PID == 0 || all[0].Parent == "" || all[0].Cwd == "" {
		t.Fatalf("entries: %+v", all)
	}
	if got, _ := Read(Filter{Token: "GITHUB_TOKEN"}); len(got) != 1 {
		t.Fatalf("token filter: %d", len(got))
	}
	if got, _ := Read(Filter{AgentOnly: true}); len(got) != 2 {
		t.Fatalf("agent filter: %d", len(got))
	}
	if got, _ := Read(Filter{Event: "denied"}); len(got) != 1 || got[0].Command != "echo $GITHUB_TOKEN" {
		t.Fatalf("event filter / env refs must be kept: %+v", got)
	}
	if got, _ := Read(Filter{Since: time.Now().Add(time.Hour)}); len(got) != 0 {
		t.Fatal("since filter")
	}
	if got, _ := Read(Filter{Limit: 1}); len(got) != 1 || got[0].Actor != "human" {
		t.Fatal("limit keeps newest")
	}
}

func TestRotation(t *testing.T) {
	t.Setenv("OCLUSO_NO_SYSLOG", "1")
	dir := t.TempDir()
	SetPath(filepath.Join(dir, "audit.log"))
	big := make([]byte, MaxSize+1)
	for i := range big {
		big[i] = '\n'
	}
	os.WriteFile(Path(), big, 0o600)
	Log(Entry{Event: "access", Actor: "human"})
	if _, err := os.Stat(Path() + ".1"); err != nil {
		t.Fatal("not rotated")
	}
	if got, _ := Read(Filter{}); len(got) != 1 {
		t.Fatalf("got %d", len(got))
	}
}

func TestSystemLogNeverDelays(t *testing.T) {
	start := time.Now()
	atMost(50*time.Millisecond, func() { time.Sleep(5 * time.Second) })
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("waited %s", d)
	}
}

// Many commands see a full file at once: one puts it away, and nothing that
// was kept before gets lost.
func TestRotationKeepsHistory(t *testing.T) {
	t.Setenv("OCLUSO_NO_SYSLOG", "1")
	SetPath(filepath.Join(t.TempDir(), "audit.log"))
	fill := strings.Repeat(strings.Repeat("x", 100<<10)+"\n", MaxSize/(100<<10)+1)
	for round := range keepOld + 2 {
		f, _ := os.OpenFile(Path(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		f.WriteString(fill)
		f.Close()
		var wg sync.WaitGroup
		for i := range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				Log(Entry{Event: "access", ID: fmt.Sprintf("%02d-%02d", round, i), Actor: "codex", Session: fmt.Sprintf("session-%02d", round)})
			}()
		}
		wg.Wait()
	}
	files, _ := filepath.Glob(Path() + "*")
	all, _ := Read(Filter{Old: true})
	if len(files) != keepOld+2 || len(all) < 20*keepOld { // and the lock
		t.Fatalf("%d entries in %v", len(all), files)
	}
	for i := 1; i < len(all); i++ {
		if all[i].ID[:2] < all[i-1].ID[:2] {
			t.Fatalf("%s after %s", all[i].ID, all[i-1].ID)
		}
	}
	if some, _ := Read(Filter{}); len(some) >= len(all)/2 {
		t.Errorf("everyday reading takes %d of %d", len(some), len(all))
	}
	if one, _ := Read(Filter{Old: true, Session: "session-05"}); len(one) != 20 {
		t.Errorf("session: %d", len(one))
	}
	if one, _ := Read(Filter{Old: true, ID: "05-07"}); len(one) != 1 {
		t.Errorf("id: %d", len(one))
	}
}

func TestFilterByKey(t *testing.T) {
	e := Entry{Keys: []Key{{Name: "A", Print: "sha256:x"}, {Name: "B", ID: "AKIA"}}}
	for p, want := range map[string]bool{"": true, "sha256:x": true, "AKIA": true, "y": false} {
		if (Filter{Print: p}).Match(e) != want {
			t.Error(p)
		}
	}
	if (Filter{ID: "a"}).Match(Entry{}) {
		t.Error("entries without an id")
	}
}

// A file seen under two names, as during a rotation, counts once.
func TestEachOlderReadsEachFileOnce(t *testing.T) {
	t.Setenv("OCLUSO_NO_SYSLOG", "1")
	SetPath(filepath.Join(t.TempDir(), "audit.log"))
	day := func(n int) time.Time { return time.Date(2026, 1, n, 0, 0, 0, 0, time.UTC) }
	var b []byte
	for _, d := range []int{2, 3} {
		l, _ := json.Marshal(Entry{Time: day(d), Event: "access"})
		b = append(append(b, l...), '\n')
	}
	os.WriteFile(Path()+".2", b, 0o600)
	if err := os.Link(Path()+".2", Path()+".3"); err != nil {
		t.Fatal(err)
	}
	n := 0
	if err := EachOlder(day(1), day(9), func(Entry) { n++ }); err != nil || n != 2 {
		t.Errorf("%d entries, %v", n, err)
	}
	n = 0
	EachOlder(day(3), day(9), func(Entry) { n++ }) // from: only what is new
	if n != 1 {
		t.Errorf("from day 3: %d entries", n)
	}
}

// Filter.Earlier keeps only what went through on an earlier yes.
func TestEarlierFilter(t *testing.T) {
	t.Setenv("OCLUSO_NO_SYSLOG", "1")
	SetPath(filepath.Join(t.TempDir(), "audit.log"))
	Log(Entry{Event: "access", Actor: "human", Via: "run", Tokens: []string{"A"}, Command: "tofu plan"})
	Log(Entry{Event: "access", Actor: "claude-code", Via: "shim", Tokens: []string{"A"}, Command: "tofu apply", Earlier: "yes for ~/infra, open until 15:04"})
	Log(Entry{Event: "end", Actor: "claude-code", Via: "shim", Tokens: []string{"A"}, Command: "tofu apply", Hosts: []string{"sts.amazonaws.com"},
		Earlier: "yes for AWS's own services, which covers the new host sts.amazonaws.com"})
	got, err := Read(Filter{Earlier: true})
	if err != nil || len(got) != 2 || got[0].Event != "access" || got[1].Event != "end" || got[0].Earlier != "yes for ~/infra, open until 15:04" {
		t.Fatalf("earlier filter: %v %+v", err, got)
	}
	if all, _ := Read(Filter{}); len(all) != 3 || all[0].Earlier != "" {
		t.Fatalf("all: %+v", all)
	}
	if mine, _ := Read(Filter{Earlier: true, AgentOnly: true, Event: "end"}); len(mine) != 1 {
		t.Fatalf("with other filters: %+v", mine)
	}
}

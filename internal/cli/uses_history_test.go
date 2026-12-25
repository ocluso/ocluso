package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/store"
)

// A key used once, long ago, must still show in `where` after the log has
// rotated past it, and nothing may be counted twice.
func TestWhereKeepsUsesThatLeftTheNewestFiles(t *testing.T) {
	a, out, errb := testApp(t)
	f, err := store.Load(config.TokensFile())
	if err != nil {
		t.Fatal(err)
	}
	f.Put(&store.Token{Name: "GH", Env: []string{"GH"}, CreatedAt: time.Now()})
	if err := store.Save(config.TokensFile(), f); err != nil {
		t.Fatal(err)
	}
	dir := config.Dir()
	audit.SetPath(filepath.Join(dir, "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	real := func(d string) string { p, _ := filepath.EvalSymlinks(d); return p }
	rare, often := real(t.TempDir()), real(t.TempDir())
	day := func(n int) time.Time { return time.Date(2026, 1, n, 12, 0, 0, 0, time.UTC) }
	use := func(d int, cwd, actor, cmd string) audit.Entry {
		return audit.Entry{Time: day(d), Event: "access", Actor: actor, Tokens: []string{"GH"}, Command: cmd, Cwd: cwd}
	}
	write := func(name string, es ...audit.Entry) {
		var b strings.Builder
		for _, e := range es {
			l, _ := json.Marshal(e)
			b.Write(append(l, '\n'))
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	move := func(from, to string) {
		if err := os.Rename(filepath.Join(dir, from), filepath.Join(dir, to)); err != nil {
			t.Fatal(err)
		}
	}
	write("audit.log.3", use(1, rare, "human", "terraform plan"), use(2, rare, "claude-code", "gh pr list"))
	write("audit.log.2", use(3, often, "human", "gh api user"))
	write("audit.log.1", use(4, often, "human", "gh api user"))
	write("audit.log", use(5, often, "human", "gh api user"))

	where := func() (since time.Time, at map[string]place) {
		t.Helper()
		out.Reset()
		if code := a.Run([]string{"where", "--json"}); code != 0 {
			t.Fatalf("where: exit %d: %s", code, errb)
		}
		var got struct {
			Since  time.Time `json:"since"`
			Tokens []struct {
				Places []place `json:"places"`
			} `json:"tokens"`
		}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || len(got.Tokens) != 1 {
			t.Fatalf("%v: %s", err, out)
		}
		at = map[string]place{}
		for _, p := range got.Tokens[0].Places {
			at[p.Folder] = p
		}
		return got.Since, at
	}
	expect := func(at map[string]place, folder string, uses int) {
		t.Helper()
		if p := at[folder]; p.Uses != uses {
			t.Errorf("%s: %d uses, want %d (all: %+v)", folder, p.Uses, uses, at)
		}
	}

	since, at := where()
	expect(at, rare, 2)
	expect(at, often, 3)
	if p := at[rare]; !slices.Equal(p.Commands, []string{"gh", "terraform"}) || !slices.Equal(p.Agents, []string{"claude-code"}) || !p.Last.Equal(day(2)) {
		t.Errorf("rare folder: %+v", p)
	}
	if !since.Equal(day(1)) {
		t.Errorf("since %v", since)
	}
	if fi, err := os.Stat(filepath.Join(dir, "audit-uses.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("summary: %v %v", fi, err)
	}

	// Asked again, nothing changes.
	_, at = where()
	expect(at, rare, 2)
	expect(at, often, 3)

	// The log rotates: audit.log.1 leaves the newest two.
	move("audit.log.3", "audit.log.4")
	move("audit.log.2", "audit.log.3")
	move("audit.log.1", "audit.log.2")
	move("audit.log", "audit.log.1")
	write("audit.log", use(6, often, "human", "gh api user"))
	_, at = where()
	expect(at, rare, 2)
	expect(at, often, 4)

	// The older files go; the summary remembers them.
	for _, n := range []string{"audit.log.2", "audit.log.3", "audit.log.4"} {
		os.Remove(filepath.Join(dir, n))
	}
	since, at = where()
	expect(at, rare, 2)
	expect(at, often, 4)
	if !since.Equal(day(1)) {
		t.Errorf("since %v after the old files went", since)
	}

	// A log that starts again, or older entries coming in, never cost the
	// summary: it may hold the only record of old uses.
	os.Remove(filepath.Join(dir, "audit.log.1"))
	write("audit.log", use(0, often, "human", "gh api user"), use(7, often, "human", "gh api user"))
	_, at = where()
	expect(at, rare, 2)
	expect(at, often, 4) // days 3 and 4 from the summary, days 0 and 7 from the log
	_, at = where()
	expect(at, often, 4)

	// A summary from a newer ocluso is read as far as it goes and left alone.
	summary := filepath.Join(dir, "audit-uses.json")
	b, _ := os.ReadFile(summary)
	newer := strings.Replace(string(b), `"version":1`, `"version":99`, 1)
	os.WriteFile(summary, []byte(newer), 0o600)
	where()
	if b, _ := os.ReadFile(summary); string(b) != newer {
		t.Errorf("a newer summary was written over: %s", b)
	}

	// A damaged one is started again.
	os.WriteFile(summary, []byte("{"), 0o600)
	where()
	if b, _ := os.ReadFile(summary); !strings.Contains(string(b), `"version":1`) {
		t.Errorf("a damaged summary stayed: %s", b)
	}
}

package record

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func helperMAC(secret string) MACer {
	return func(d []byte) ([]byte, error) {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write(d)
		return m.Sum(nil), nil
	}
}

func noHelper([]byte) ([]byte, error) { return nil, ErrNoHelper }

func sample() *Snapshot {
	return &Snapshot{Keys: map[string]Key{"GITHUB_TOKEN": {Created: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), NoAgents: true, Agents: []string{"codex"}, Level: 1}},
		Settings: Settings{Floor: 1}, Agents: map[string]string{"mytool": "mytool"}}
}

func TestWriteAndCheck(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "record.json")
	now := time.Now()

	// With the helper: its MAC, which only it can make.
	if _, err := Write(p, sample(), helperMAC("s1"), now); err != nil {
		t.Fatal(err)
	}
	r, err := Read(p)
	if err != nil || r.By != ByHelper {
		t.Fatalf("%v %+v", err, r)
	}
	if st, err := r.Check(helperMAC("s1")); st != Fine {
		t.Errorf("own record: %s %v", st, err)
	}
	if st, _ := r.Check(helperMAC("another secret")); st != Broken {
		t.Errorf("another helper's secret: %s", st)
	}
	if st, _ := r.Check(noHelper); st != Unprovable {
		t.Errorf("a copy without the helper: %s", st)
	}
	if st, _ := r.Check(func([]byte) ([]byte, error) { return nil, errors.New("keychain locked") }); st != Unprovable {
		t.Errorf("the helper can't be asked now: %s", st)
	}
	s, err := r.Snapshot()
	if err != nil || !Same(s, sample()) {
		t.Errorf("read back: %v %+v", err, s)
	}

	// Rewritten by hand, sum and all: the MAC gives it away.
	var f File
	b, _ := os.ReadFile(p)
	json.Unmarshal(b, &f)
	forged := strings.Replace(string(f.Content), `"no_agents":true`, `"no_agents":false`, 1)
	f.Content, f.Sum = json.RawMessage(forged), Sum([]byte(forged))
	b, _ = json.Marshal(f)
	os.WriteFile(p, b, 0o600)
	r, _ = Read(p)
	if st, _ := r.Check(helperMAC("s1")); st != Broken {
		t.Errorf("forged with its sum: %s", st)
	}
	// The contents alone changed: the sum gives it away, helper or not.
	f.Sum = "00"
	b, _ = json.Marshal(f)
	os.WriteFile(p, b, 0o600)
	r, _ = Read(p)
	if st, _ := r.Check(noHelper); st != Broken {
		t.Errorf("contents changed: %s", st)
	}

	// Without the helper: a checksum, which anyone could make.
	if _, err := Write(p, sample(), noHelper, now); err != nil {
		t.Fatal(err)
	}
	r, _ = Read(p)
	if st, _ := r.Check(helperMAC("s1")); r.By != ByChecksum || st != Fine {
		t.Errorf("checksum record: %s %s", r.By, st)
	}
	// A helper that fails for a while makes no record: one with a weaker check
	// would take the place of a strong one.
	if _, err := Write(p, sample(), func([]byte) ([]byte, error) { return nil, errors.New("timeout") }, now); err == nil {
		t.Error("written without its MAC")
	}
	if r, _ := Read(filepath.Join(dir, "none.json")); r != nil {
		t.Error("a record that isn't there")
	}
	os.WriteFile(p, []byte("{"), 0o600)
	if _, err := Read(p); err == nil {
		t.Error("a broken file read")
	}
}

func TestStricterKey(t *testing.T) {
	at := time.Now()
	rec := Key{Created: at, NoAgents: true, Agents: []string{"codex"}, Level: 2, StandIn: true, Only: []string{"/work"}, Commands: []string{"gh"}}
	for _, c := range []struct {
		what string
		file Key
		want Key
		told int
	}{
		{"as recorded", rec, rec, 0},
		{"stricter", Key{Created: at, NoAgents: true, Level: 3, StandIn: true, ShortLived: true, Only: []string{"/work"}, Commands: []string{"gh"}},
			Key{Created: at, NoAgents: true, Level: 3, StandIn: true, ShortLived: true, Only: []string{"/work"}, Commands: []string{"gh"}}, 0},
		{"every agent", Key{Created: at, Level: 2, StandIn: true, Only: []string{"/work"}, Commands: []string{"gh"}}, rec, 1},
		{"another agent", Key{Created: at, NoAgents: true, Agents: []string{"codex", "claude-code"}, Level: 2, StandIn: true, Only: []string{"/work"}, Commands: []string{"gh"}}, rec, 1},
		{"lower level, no stand-in", Key{Created: at, NoAgents: true, Agents: []string{"codex"}, Only: []string{"/work"}, Commands: []string{"gh"}}, rec, 2},
		{"every folder, more programs", Key{Created: at, NoAgents: true, Agents: []string{"codex"}, Level: 2, StandIn: true, Commands: []string{"gh", "curl"}}, rec, 2},
		{"asks instead of refusing", Key{Created: at, NoAgents: true, Agents: []string{"codex"}, Level: 2, StandIn: true, Only: []string{"/work"}, AsksOut: true, Commands: []string{"gh"}}, rec, 1},
	} {
		got, why := StricterKey(rec, true, c.file)
		if !Same(&Snapshot{Keys: map[string]Key{"k": got}}, &Snapshot{Keys: map[string]Key{"k": c.want}}) || len(why) != c.told {
			t.Errorf("%s: %+v %q", c.what, got, why)
		}
	}
	// Asking before a new host: switched off outside ocluso, it stays on, and
	// a host written into the file doesn't count. Fewer hosts is stricter.
	asks := Key{Created: at, AskHosts: true, Hosts: []string{"api.example.com", "owner:aws"}}
	for _, c := range []struct {
		what string
		file Key
		want Key
		told int
	}{
		{"as recorded", asks, asks, 0},
		{"switched off", Key{Created: at, Hosts: asks.Hosts}, asks, 1},
		{"a host added", Key{Created: at, AskHosts: true, Hosts: []string{"api.example.com", "owner:aws", "evil.example"}}, asks, 1},
		{"off, and a host added", Key{Created: at, Hosts: []string{"evil.example"}}, Key{Created: at, AskHosts: true}, 2},
		{"a host forgotten", Key{Created: at, AskHosts: true, Hosts: []string{"owner:aws"}}, Key{Created: at, AskHosts: true, Hosts: []string{"owner:aws"}}, 0},
	} {
		got, why := StricterKey(asks, true, c.file)
		if !Same(&Snapshot{Keys: map[string]Key{"k": got}}, &Snapshot{Keys: map[string]Key{"k": c.want}}) || len(why) != c.told {
			t.Errorf("hosts, %s: %+v %q", c.what, got, why)
		}
	}
	// A key that doesn't ask keeps whatever list it has: it means nothing.
	if _, why := StricterKey(Key{Created: at}, true, Key{Created: at, Hosts: []string{"evil.example"}}); len(why) != 0 {
		t.Errorf("a list on a key that doesn't ask is no news: %q", why)
	}
	// A key the record doesn't have: no agent's until a person says so.
	got, why := StricterKey(Key{}, false, Key{Created: at, Agents: []string{"codex"}, NoAgents: true})
	if !got.NoAgents || len(got.Agents) != 0 || len(why) != 1 {
		t.Errorf("unknown key: %+v %q", got, why)
	}
	if _, why := StricterKey(Key{}, false, Key{Created: at, NoAgents: true}); len(why) != 0 {
		t.Errorf("an unknown key that no agent may have is no news: %q", why)
	}
}

func TestStricterSettings(t *testing.T) {
	rec := Settings{Floor: 1, LogTo: `{"url":"https://logs"}`, Paused: []string{"agents"}, Kube: []string{`{"context":"prod"}`}, MCP: []string{"a"}, Repos: []string{"/r\x00X\x00Y"}, Downloads: true}
	if got, why := StricterSettings(rec, rec); len(why) != 0 || got.Floor != 1 {
		t.Errorf("as recorded: %q", why)
	}
	got, why := StricterSettings(rec, Settings{AlertsOff: true, PlainOff: true, MCP: []string{"a", "b"}, Repos: []string{"/r\x00X\x00Z"}})
	if len(why) != 9 || got.Floor != 1 || got.AlertsOff || got.PlainOff || got.LogTo != rec.LogTo || len(got.Paused) != 1 || len(got.Kube) != 1 ||
		len(got.MCP) != 1 || len(got.Repos) != 0 || !got.Downloads || !strings.Contains(strings.Join(why, ";"), "unprotected: prod") {
		t.Errorf("loosened: %+v %q", got, why)
	}
	// Alerts switched off with ocluso stay off.
	if got, why := StricterSettings(Settings{AlertsOff: true}, Settings{AlertsOff: true}); !got.AlertsOff || len(why) != 0 {
		t.Errorf("off by ocluso: %+v %q", got, why)
	}
}

func TestStricterAgentsAndLists(t *testing.T) {
	got, why := StricterAgents(map[string]string{"bot": "bot"}, map[string]string{"other": "other"})
	if got["bot"] != "bot" || got["other"] != "other" || len(why) != 1 {
		t.Errorf("agents: %v %q", got, why)
	}
	keep, why := StricterList([]string{"a", "b"}, []string{"a", "c"}, func(s string) string { return "added " + s })
	if !keep["a"] || keep["c"] || len(why) != 1 || why[0] != "added c" {
		t.Errorf("list: %v %q", keep, why)
	}
}

// The marks that came with GitHub push keys and keys over SSH: switching one
// off by hand counts as the stricter value.
func TestStricterNewMarks(t *testing.T) {
	rec := Key{AskToPush: true, Remote: "refuse"}
	eff, why := StricterKey(rec, true, Key{ReadOnly: true, Remote: "allow"})
	if !eff.AskToPush || eff.ReadOnly || eff.Remote != "refuse" || len(why) != 3 {
		t.Fatalf("%+v %q", eff, why)
	}
	if eff, why = StricterKey(Key{Remote: "allow"}, true, Key{Remote: "refuse", ReadOnly: false}); eff.Remote != "refuse" || len(why) != 0 {
		t.Fatalf("tightening must pass: %+v %q", eff, why)
	}
	if s, why := StricterSettings(Settings{Remote: "refuse"}, Settings{}); s.Remote != "refuse" || len(why) != 1 {
		t.Fatalf("%+v %q", s, why)
	}
}

// Switching encryption of Standard keys off by hand counts as still on.
func TestStricterKeepAt(t *testing.T) {
	for _, c := range []struct {
		rec, file, want string
		told            int
	}{{"", "vault://secret/theirs", "", 1}, {"vault://secret/team", "vault://secret/theirs", "vault://secret/team", 1},
		{"vault://secret/team", "", "", 0}, {"vault://secret/team", "vault://secret/team", "vault://secret/team", 0}, {"", "", "", 0}} {
		if s, why := StricterSettings(Settings{KeepAt: c.rec}, Settings{KeepAt: c.file}); s.KeepAt != c.want || len(why) != c.told {
			t.Errorf("recorded %q, file %q: %q %v", c.rec, c.file, s.KeepAt, why)
		}
	}
}

func TestStricterPlainKeys(t *testing.T) {
	if s, why := StricterSettings(Settings{}, Settings{PlainKeys: true}); s.PlainKeys || len(why) != 1 {
		t.Fatalf("%+v %q", s, why)
	}
	if s, why := StricterSettings(Settings{PlainKeys: true}, Settings{}); s.PlainKeys || len(why) != 0 {
		t.Fatalf("turning it back on must pass: %+v %q", s, why)
	}
}

// A Cloudflare parent's child rights changed by hand stay as recorded.
func TestStricterShortRights(t *testing.T) {
	eff, why := StricterKey(Key{ShortRight: `[{"effect":"allow"}]`}, true, Key{ShortRight: `[{"effect":"allow","resources":{"*":"*"}}]`})
	if eff.ShortRight != `[{"effect":"allow"}]` || len(why) != 1 {
		t.Fatalf("%+v %q", eff, why)
	}
}

func TestStricterSignInApps(t *testing.T) {
	ours := "https://github.com\x00github\x00Iv1.ours\x00ocluso"
	eff, why := StricterSettings(Settings{SignIn: []string{ours}}, Settings{SignIn: []string{ours, "https://github.com\x00github\x00Iv1.theirs\x00x"}})
	if len(eff.SignIn) != 1 || eff.SignIn[0] != ours || len(why) != 1 {
		t.Fatalf("an app named outside ocluso counts: %+v %q", eff, why)
	}
	if _, why := StricterSettings(Settings{SignIn: []string{ours}}, Settings{}); len(why) != 0 {
		t.Fatalf("taking one away is not looser: %q", why)
	}
}

// Where a parent is sent to make keys stays as recorded.
func TestStricterShortAt(t *testing.T) {
	eff, why := StricterKey(Key{ShortAt: "https://vault.example"}, true, Key{ShortAt: "https://evil.example"})
	if eff.ShortAt != "https://vault.example" || len(why) != 1 {
		t.Fatalf("%+v %q", eff, why)
	}
	if _, why := StricterKey(Key{ShortAt: "-"}, true, Key{ShortAt: "-"}); len(why) != 0 {
		t.Fatalf("%q", why)
	}
}

// Letting a command run without its key needs ocluso's own hand.
func TestStricterOptionalKeys(t *testing.T) {
	if s, why := StricterSettings(Settings{Optional: []string{"make"}}, Settings{Optional: []string{"make", "tofu"}}); len(s.Optional) != 1 || s.Optional[0] != "make" || len(why) != 1 {
		t.Fatalf("%+v %q", s, why)
	}
	if s, why := StricterSettings(Settings{Optional: []string{"make"}}, Settings{}); len(s.Optional) != 0 || len(why) != 0 {
		t.Fatalf("turning it back must pass: %+v %q", s, why)
	}
}

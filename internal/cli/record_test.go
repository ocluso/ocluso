package cli

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/programs"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/record"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// withHelper has the record made with a stand-in for the signed helper's MAC.
func withHelper(t *testing.T, secret string) {
	wasMAC, wasOnly := recordMAC, checksumOnly
	recordMAC = func(d []byte) ([]byte, error) {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write(d)
		return m.Sum(nil), nil
	}
	checksumOnly = func() bool { return false }
	t.Cleanup(func() { recordMAC, checksumOnly = wasMAC, wasOnly })
}

func protectionAlerts(t *testing.T) []alerts.Item {
	t.Helper()
	s, err := alerts.Load(alertsFile())
	if err != nil || s == nil {
		return nil
	}
	var out []alerts.Item
	for _, it := range s.Items {
		if it.Kind == "protection" {
			out = append(out, it)
		}
	}
	return out
}

// editByHand changes tokens.json as a program would, without ocluso.
func editByHand(t *testing.T, fn func(map[string]any)) {
	t.Helper()
	b, err := os.ReadFile(config.TokensFile())
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	json.Unmarshal(b, &doc)
	fn(doc)
	b, _ = json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(config.TokensFile(), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func firstToken(doc map[string]any) map[string]any { return doc["tokens"].([]any)[0].(map[string]any) }

func TestRecordHoldsTokensToIt(t *testing.T) {
	a, _, _ := testApp(t)
	withHelper(t, "secret")
	if err := a.update(func(f *store.File) error {
		f.Put(&store.Token{Name: "PROD", Env: []string{"PROD"}, CreatedAt: time.Now().UTC(), AgentDenied: true, Level: store.LevelAsk})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r, _ := record.Read(recordPath())
	if r == nil || r.By != record.ByHelper {
		t.Fatalf("no record: %+v", r)
	}
	if n := len(protectionAlerts(t)); n != 0 {
		t.Fatalf("ocluso's own writes were told: %d", n)
	}

	// A program opens the key to every agent, and lowers it.
	editByHand(t, func(doc map[string]any) {
		tk := firstToken(doc)
		delete(tk, "agent_denied")
		delete(tk, "level")
	})
	f, err := a.load()
	if err != nil {
		t.Fatal(err)
	}
	if k := f.Get("PROD"); !k.AgentDenied || k.Level != store.LevelAsk {
		t.Errorf("the change counts: %+v", k)
	}
	a.load() // told once, not at every read
	al := protectionAlerts(t)
	if len(al) != 1 || !strings.Contains(al[0].Why, "PROD: it was made open to every AI agent") || !strings.Contains(al[0].Why, "ocluso changes") {
		t.Fatalf("alerts: %+v", al)
	}
	list, _ := outsideChanges()
	if len(list) != 2 {
		t.Errorf("changes: %+v", list)
	}

	// Stricter by hand is anyone's, and no news.
	editByHand(t, func(doc map[string]any) {
		tk := firstToken(doc)
		tk["agent_denied"], tk["level"], tk["stand_in"] = true, "never-handed-out", true
	})
	f, _ = a.load()
	if k := f.Get("PROD"); k.Level != store.LevelNever || !k.StandIn {
		t.Errorf("stricter: %+v", k)
	}
	if n := len(protectionAlerts(t)); n != 1 {
		t.Errorf("stricter was told: %d", n)
	}
	// ocluso's next write records it.
	a.update(func(f *store.File) error { f.Get("PROD").Note = "x"; return nil })
	s := recorded()
	if s.Keys["PROD"].Level != store.LevelRank(store.LevelNever) {
		t.Errorf("not recorded: %+v", s.Keys["PROD"])
	}
}

func TestRecordAcceptAndOlderVersions(t *testing.T) {
	a, out, _ := testApp(t)
	withHelper(t, "secret")
	a.update(func(f *store.File) error {
		f.Put(&store.Token{Name: "K", Env: []string{"K"}, CreatedAt: time.Now().UTC(), AgentDenied: true})
		return nil
	})
	// An older ocluso, which records nothing, gives the key to codex.
	editByHand(t, func(doc map[string]any) { firstToken(doc)["agents_allowed"] = []string{"codex"} })
	if f, _ := a.load(); len(f.Get("K").AgentsAllowed) != 0 {
		t.Fatal("an older version's change counts before it is accepted")
	}
	was := touchHereFn
	defer func() { touchHereFn, askWhoFn = was, askPerson }()
	asked := 0
	touchHereFn = func() error { return nil }
	askWhoFn = func(*App, string, string) error { asked++; return nil }
	if err := a.acceptChanges(); err != nil || asked != 1 {
		t.Fatalf("accept: %v %d", err, asked)
	}
	if !strings.Contains(out.String(), "K: it was given to codex") {
		t.Errorf("said: %s", out)
	}
	if f, _ := a.load(); !contains(f.Get("K").AgentsAllowed, "codex") {
		t.Error("accepted, and it still doesn't count")
	}
	// An agent can't accept.
	b, _, _ := testApp(t)
	b.Agent, b.AgentName = true, "codex"
	if b.acceptChanges() == nil {
		t.Error("an agent accepted")
	}
}

func TestRecordThatDoesntCheckOut(t *testing.T) {
	a, _, _ := testApp(t)
	withHelper(t, "secret")
	a.update(func(f *store.File) error {
		f.Put(&store.Token{Name: "K", Env: []string{"K"}, CreatedAt: time.Now().UTC(), AgentDenied: true})
		return nil
	})
	// The file and the record rewritten together, by a program without the
	// helper's secret.
	editByHand(t, func(doc map[string]any) { delete(firstToken(doc), "agent_denied") })
	s, _ := asIs()
	record.Write(recordPath(), s, func(d []byte) ([]byte, error) { return []byte("not the helper's MAC, 32 bytes.."), nil }, time.Now())
	f, _ := a.load()
	if f.Get("K").AgentDenied {
		t.Fatal("the files agree; only the check value can tell")
	}
	a.Agent, a.AgentName = true, "codex"
	if why := a.barred(f.Get("K")); !strings.Contains(why, "doesn't check out") {
		t.Errorf("an agent gets keys: %q", why)
	}
	// Nothing ocluso writes makes it genuine.
	a.Agent = false
	a.update(func(f *store.File) error { f.Get("K").Note = "n"; f.Get("K").Commands = []string{"gh"}; return nil })
	if st, _ := recordCheck(); st != record.Broken {
		t.Errorf("made genuine: %s", st)
	}
	if al := protectionAlerts(t); len(al) == 0 || !strings.Contains(al[0].Why, "AI agents get no keys") {
		t.Errorf("not told: %+v", al)
	}

	// A record with a checksum only, where every copy of ocluso has the
	// helper: someone else made it.
	record.Write(recordPath(), s, func([]byte) ([]byte, error) { return nil, record.ErrNoHelper }, time.Now())
	if st, _ := recordCheck(); st != record.Broken {
		t.Errorf("checksum where the helper could vouch: %s", st)
	}
	// Gone, while tokens.json says there was one.
	os.Remove(recordPath())
	if st, why := recordCheck(); st != record.Broken || !strings.Contains(why, "gone") {
		t.Errorf("gone: %s %s", st, why)
	}
	a.load()
	if _, err := os.Stat(recordPath()); err == nil {
		t.Error("made again from the files as they are, without a person")
	}
}

func TestRecordWithoutTheHelper(t *testing.T) {
	a, _, _ := testApp(t)
	a.update(func(f *store.File) error {
		f.Put(&store.Token{Name: "K", Env: []string{"K"}, CreatedAt: time.Now().UTC(), AgentDenied: true})
		return nil
	})
	r, _ := record.Read(recordPath())
	if r == nil || r.By != record.ByChecksum {
		t.Fatalf("record: %+v", r)
	}
	// A change to the file alone is still caught.
	editByHand(t, func(doc map[string]any) { delete(firstToken(doc), "agent_denied") })
	if f, _ := a.load(); !f.Get("K").AgentDenied {
		t.Error("a change by hand counts")
	}
	// A copy without the helper doesn't replace a helper's record.
	withHelper(t, "secret")
	os.Remove(recordPath())
	editByHand(t, func(doc map[string]any) {
		firstToken(doc)["agent_denied"] = true
		doc["settings"].(map[string]any)["recorded"] = false
	})
	a.load()
	recordMAC = func([]byte) ([]byte, error) { return nil, record.ErrNoHelper }
	checksumOnly = func() bool { return true }
	a.update(func(f *store.File) error { f.Get("K").Commands = []string{"gh"}; return nil })
	if r, _ := record.Read(recordPath()); r == nil || r.By != record.ByHelper {
		t.Errorf("replaced: %+v", r)
	}
}

func TestRecordOtherFiles(t *testing.T) {
	a, _, _ := testApp(t)
	withHelper(t, "secret")
	writeAgents(addedAgents{Programs: map[string]string{"bot": "bot"}})
	a.load() // makes the record
	// The AI tool you named is removed by hand: it still counts.
	os.WriteFile(agentsFile(), []byte(`{"programs":{}}`), 0o600)
	if s, _ := readAgents(); s.Programs["bot"] != "bot" {
		t.Errorf("agents: %v", s.Programs)
	}
	// A program put in for gh by hand doesn't count.
	programs.Update(programsFile(), func(f *programs.File) {
		f.Programs = append(f.Programs, programs.Program{Command: "gh", Path: "/usr/bin/gh", Real: "/usr/bin/gh", Sum: "aa"})
	})
	b, _ := os.ReadFile(programsFile())
	os.WriteFile(programsFile(), []byte(strings.Replace(string(b), `"programs": [`, `"programs": [{"command":"gh","path":"/tmp/gh","real":"/tmp/gh","sum":"bb"},`, 1)), 0o600)
	pf, _ := programs.Load(programsFile())
	if len(pf.Programs) != 1 || pf.Programs[0].Real != "/usr/bin/gh" {
		t.Errorf("programs: %+v", pf.Programs)
	}
	// A repository approved by hand isn't approved.
	os.WriteFile(config.TrustedProjects(), []byte(`{"projects":{"/r/.ocluso.toml":{"digest":"d","trusted_at":"2026-01-01T00:00:00Z","tokens":["K"]}}}`), 0o600)
	tr, _ := project.LoadTrust(config.TrustedProjects())
	if len(tr.Projects) != 0 {
		t.Errorf("trusted: %v", tr.Projects)
	}
	// What ocluso approves counts.
	project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error {
		tr.Projects["/s/.ocluso.toml"] = project.Grant{Digest: "e", Tokens: []string{"K"}}
		return nil
	})
	tr, _ = project.LoadTrust(config.TrustedProjects())
	if _, ok := tr.Projects["/s/.ocluso.toml"]; !ok || len(tr.Projects) != 1 {
		t.Errorf("ocluso's own approval: %v", tr.Projects)
	}
	if n := len(protectionAlerts(t)); n != 3 {
		t.Errorf("told %d times", n)
	}
}

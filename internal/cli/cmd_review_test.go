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
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestReview(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	a, out, errb := testApp(t)
	a.Now = func() time.Time { return now }
	real := func(d string) string { p, _ := filepath.EvalSymlinks(d); return p }
	quiet, busy := real(t.TempDir()), real(t.TempDir())
	gone := filepath.Join(real(t.TempDir()), "deleted")
	for _, d := range []string{quiet, busy} {
		if err := os.WriteFile(filepath.Join(d, project.FileName), []byte("tokens = [\"OLD\"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error {
		for _, d := range []string{quiet, busy, gone} {
			tr.Projects[filepath.Join(d, project.FileName)] = project.Grant{TrustedAt: ago(100 * day), Tokens: []string{"OLD"}}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	tok := func(name string, created time.Duration) *store.Token {
		return &store.Token{Name: name, Provider: "github", Env: []string{name}, CreatedAt: ago(created)}
	}
	ask := tok("ASKKEY", day)
	ask.Level = store.LevelAsk
	f, _ := store.Load(config.TokensFile())
	for _, tk := range []*store.Token{tok("OLD", 200*day), tok("NEVER", 60*day), tok("FRESH", 5*day), tok("BUSY", 200*day), ask} {
		f.Put(tk)
	}
	if err := store.Save(config.TokensFile(), f); err != nil {
		t.Fatal(err)
	}
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	use := func(at time.Time, who, key, cwd string) audit.Entry {
		return audit.Entry{Time: at, Event: "access", Actor: who, Tokens: []string{key}, Command: "gh pr list", Cwd: cwd}
	}
	var b []byte
	for _, e := range []audit.Entry{
		{Time: ago(120 * day), Event: "add", Actor: "human", Tokens: []string{"OLD"}},
		use(ago(64*day), "human", "OLD", quiet),
		use(ago(40*day), "codex", "BUSY", "/tmp/old"), // over a month ago
		use(ago(3*day), "claude-code", "BUSY", "/private/tmp/claude-501/x"),
		use(ago(2*day), "claude-code", "BUSY", "/tmp/y"),
		use(ago(2*day), "claude-code", "ASKKEY", "/tmp/y"), // asked for Touch ID
		use(ago(time.Hour), "human", "BUSY", busy),
	} {
		l, _ := json.Marshal(e)
		b = append(append(b, l...), '\n')
	}
	if err := os.WriteFile(audit.Path(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, int) {
		out.Reset()
		errb.Reset()
		code := a.Run(args)
		return out.String() + errb.String(), code
	}
	read := func(args ...string) reviewOut {
		t.Helper()
		text, code := run(append([]string{"review", "--json"}, args...)...)
		if code != 0 {
			t.Fatalf("exit %d: %s", code, text)
		}
		var r reviewOut
		if err := json.Unmarshal([]byte(text), &r); err != nil {
			t.Fatalf("%v: %s", err, text)
		}
		return r
	}

	r := read()
	by := map[string]reviewItem{}
	for _, it := range r.Items {
		by[it.Kind+" "+it.What] = it
	}
	want := map[string]string{
		rvApproval + " " + folderLabel(quiet): "Approved in September. No key used there in 64 days.",
		rvFolder + " " + folderLabel(gone):    "Approved in September. The folder is gone.",
		rvKey + " OLD":                        "Added in June. Not used in 64 days. Deleting it here doesn't cancel it at GitHub.",
		rvKey + " NEVER":                      "Added in October. Never used on this Mac.",
		rvScratch + " Claude Code":            "Got keys in temporary folders without asking, 2 times in the last 30 days: BUSY 2×.",
	}
	for k, why := range want {
		it, ok := by[k]
		if !ok {
			t.Errorf("no item %s; have %v", k, by)
			continue
		}
		if !strings.HasPrefix(it.Why, why) {
			t.Errorf("%s: why %q, want %q", k, it.Why, why)
		}
	}
	if len(r.Items) != len(want) {
		t.Errorf("%d items, want %d: %+v", len(r.Items), len(want), r.Items)
	}
	if it := by[rvKey+" OLD"]; it.Command != "ocluso rm OLD" || strings.Join(it.Argv, " ") != "rm OLD --yes" || it.LastUsed == nil || !it.LastUsed.Equal(ago(64*day)) {
		t.Errorf("OLD: %+v", it)
	}
	if it := by[rvApproval+" "+folderLabel(quiet)]; it.Argv[0] != "untrust" || it.Argv[1] != filepath.Join(quiet, project.FileName) {
		t.Errorf("approval: %+v", it)
	}
	if it := by[rvScratch+" Claude Code"]; it.Count != 2 || it.Command != "ocluso lock --scratch --agents" || strings.Join(it.Argv, " ") != "lock --scratch --agents" || it.Action != "Ask each time" || strings.Join(it.Keys, ",") != "BUSY" {
		t.Errorf("scratch: %+v", it)
	}
	if r.LogSince == nil || !r.LogSince.Equal(ago(120*day)) {
		t.Errorf("log since %v", r.LogSince)
	}
	if !r.Due || r.Next == nil || !r.Next.Equal(ago(200*day).AddDate(0, 1, 0)) {
		t.Errorf("before the first review: due %v, next %v", r.Due, r.Next)
	}

	text, _ := run("review")
	for _, s := range []string{"5 things to look at. The review is due.", "Approvals nothing used for 30 days", "ocluso untrust ", "ocluso rm NEVER   or keep: ocluso review --keep key-",
		"Agents getting keys in temporary folders without asking", "ocluso review --done"} {
		if !strings.Contains(text, s) {
			t.Errorf("plain output lacks %q:\n%s", s, text)
		}
	}

	// Agents may look, not decide.
	a.Agent, a.AgentName = true, "codex"
	if _, code := run("review", "--json"); code != 0 {
		t.Errorf("an agent can't read the review")
	}
	for _, args := range [][]string{{"review", "--done"}, {"review", "--keep", by[rvKey+" NEVER"].ID}} {
		if text, code := run(args...); code == 0 || !strings.Contains(text, "not available to AI agents") {
			t.Errorf("%v as an agent: exit %d: %s", args, code, text)
		}
	}
	a.Agent, a.AgentName = false, ""

	if text, code := run("review", "--keep", "key-00000000"); code == 0 || !strings.Contains(text, "no item key-00000000") {
		t.Errorf("keeping what isn't there: exit %d: %s", code, text)
	}
	if text, code := run("review", "--keep", by[rvKey+" NEVER"].ID); code != 0 || !strings.Contains(text, "Kept: NEVER. It stays out of the review until 19 Mar 2027.") {
		t.Errorf("keep: exit %d: %s", code, text)
	}
	if r := read(); r.Kept != 1 || len(r.Items) != 4 {
		t.Errorf("after keep: kept %d, %d items", r.Kept, len(r.Items))
	}
	if r := read("--all"); len(r.Items) != 5 {
		t.Errorf("--all: %d items", len(r.Items))
	} else {
		for _, it := range r.Items {
			if (it.KeptUntil != nil) != (it.What == "NEVER") {
				t.Errorf("--all: %s kept until %v", it.What, it.KeptUntil)
			}
		}
	}

	if text, code := run("review", "--done"); code != 0 || !strings.Contains(text, "The next one is on 19 Jan 2027.") {
		t.Errorf("done: exit %d: %s", code, text)
	}
	if r := read(); r.Due || r.LastDone == nil || !r.LastDone.Equal(now) || !r.Next.Equal(now.AddDate(0, 1, 0)) || r.Kept != 1 {
		t.Errorf("after done: %+v", r)
	}
	// Ninety days on, what was kept comes back, and the review is due again.
	a.Now = func() time.Time { return now.Add(91 * day) }
	if r := read(); r.Kept != 0 || !r.Due {
		t.Errorf("later: kept %d, due %v", r.Kept, r.Due)
	}
	// Once agents ask each time in scratch folders, that item is done.
	if err := writeTimed(timedSettings{AgentsScratch: true}); err != nil {
		t.Fatal(err)
	}
	for _, it := range read().Items {
		if it.Kind == rvScratch {
			t.Errorf("scratch item after ask each time: %+v", it)
		}
	}
}

func TestReviewYoungLog(t *testing.T) {
	// A log that started last week can't tell what is unused for a month.
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	a, out, _ := testApp(t)
	a.Now = func() time.Time { return now }
	f, _ := store.Load(config.TokensFile())
	f.Put(&store.Token{Name: "OLD", Env: []string{"OLD"}, CreatedAt: now.AddDate(-1, 0, 0)})
	if err := store.Save(config.TokensFile(), f); err != nil {
		t.Fatal(err)
	}
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	l, _ := json.Marshal(audit.Entry{Time: now.Add(-7 * 24 * time.Hour), Event: "setup", Actor: "human"})
	if err := os.WriteFile(audit.Path(), append(l, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := a.Run([]string{"review"}); code != 0 || !strings.Contains(out.String(), "Nothing to tidy. The review is due.") {
		t.Errorf("exit %d: %s", code, out)
	}
}

func TestReviewAgents(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	l := &reviewLog{since: now.AddDate(0, -3, 0), actor: map[string]time.Time{"claude-code": now.Add(-64 * 24 * time.Hour), "codex": now.Add(-time.Hour)},
		server: map[string]time.Time{"SENTRY": now.Add(-2 * time.Hour)}}
	apps := map[string]*agentApp{
		"Claude Code":    {tool: "claude", servers: []string{"github"}, keys: map[string]bool{"GH": true}, files: map[string]bool{"/x/.claude.json": true}},
		"Codex":          {tool: "codex"},                                                                                                           // talked to an hour ago
		"Cursor":         {servers: []string{"sentry"}, keys: map[string]bool{"SENTRY": true}, files: map[string]bool{"/x/.cursor/mcp.json": true}}, // its server is busy
		"Claude Desktop": {tool: "claude-desktop"},
	}
	items := agentItems(apps, l, now)
	if len(items) != 2 {
		t.Fatalf("%d items: %+v", len(items), items)
	}
	cc, desk := items[0], items[1]
	if cc.What != "Claude Code" || cc.Who != "claude-code" || cc.Command != "ocluso teardown --only claude" || strings.Join(cc.Argv, " ") != "teardown --only claude --yes" ||
		!strings.Contains(cc.Why, "Its MCP server github can still get GH. No conversation in 64 days. Disconnecting leaves its own MCP servers; remove those in /x/.claude.json.") {
		t.Errorf("Claude Code: %+v", cc)
	}
	if desk.What != "Claude Desktop" || desk.LastUsed != nil || !strings.Contains(desk.Why, "No conversation since 19 Sep 2026, as far back as the log goes.") {
		t.Errorf("Claude Desktop: %+v", desk)
	}
	if actorOf("GitHub Copilot") != "copilot" || actorOf("Gemini CLI") != "gemini-cli" {
		t.Errorf("actorOf")
	}
}

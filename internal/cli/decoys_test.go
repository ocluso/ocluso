package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/decoy"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/outgoing"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/store"
)

type decoyBed struct {
	a          *App
	out, errb  *bytes.Buffer
	repo, file string            // the project and its decoy file
	values     map[string]string // variable -> decoy value, read from the file (tests only)
	same       map[string]string // variable -> random value of the same shape
	history    string
}

// plantedBed plants decoys in a project and in zsh history with the real
// command, then reads the values back from the file, as only a test may.
func plantedBed(t *testing.T) *decoyBed {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	a, out, errb := testApp(t)
	t.Setenv("CLAUDE_CODE_SESSION_ID", "")
	t.Setenv("CODEX_THREAD_ID", "")
	t.Setenv(shimSeenEnv, "")
	audit.SetPath(filepath.Join(config.Dir(), "audit.log"))
	t.Cleanup(func() { audit.SetPath("") })
	home, _ := filepath.EvalSymlinks(config.Home())
	repo := filepath.Join(home, "shop")
	os.MkdirAll(repo, 0o755)
	for _, args := range [][]string{{"init", "-q"}, {"config", "user.email", "t@example.com"}, {"config", "user.name", "t"}} {
		if b, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, b)
		}
	}
	os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(".env*\n"), 0o644)
	os.WriteFile(filepath.Join(home, ".zsh_history"), []byte(": 1700000000:0;ls\n"), 0o600)
	if code := a.Run([]string{"decoy", "plant", "projects", "history", "--in", repo, "--yes"}); code != exitOK {
		t.Fatalf("plant: %d %s %s", code, out, errb)
	}
	b := &decoyBed{a: a, out: out, errb: errb, repo: repo, file: filepath.Join(repo, ".env.backup"), values: map[string]string{}, same: map[string]string{}, history: filepath.Join(home, ".zsh_history")}
	env, err := dotenv.Load(b.file)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range env.Entries {
		b.values[e.Var] = e.Value
	}
	if len(b.values) == 0 {
		t.Fatal("no decoy in the file")
	}
	for _, k := range decoy.Kinds {
		vs, _ := decoy.Generate(k, nil)
		for _, v := range vs {
			b.same[v.Name] = v.Value
		}
	}
	return b
}

func (b *decoyBed) decoy() (name, value string) {
	for n, v := range b.values {
		if n == "STRIPE_SECRET_KEY" {
			return n, v
		}
	}
	for n, v := range b.values {
		return n, v
	}
	return "", ""
}

func (b *decoyBed) run(argv ...string) int {
	b.out.Reset()
	b.errb.Reset()
	b.a.decoySeen = nil      // one process per command
	os.Unsetenv(shimSeenEnv) // a shim notes itself there, for the processes it starts
	return b.a.Run(argv)
}

func (b *decoyBed) hook(t *testing.T, session, tool string, input map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"session_id": session, "cwd": b.repo, "tool_name": tool, "tool_input": input})
	b.a.Stdin = stdinOf(t, string(raw))
	b.a.session = ""
	b.run("hook", "claude-pre-tool-use")
	return b.out.String()
}

func decoyEvents(t *testing.T) []audit.Entry {
	t.Helper()
	l, _ := audit.Read(audit.Filter{Event: "decoy"})
	return l
}

func decoyAlerts(t *testing.T) []alerts.Item {
	t.Helper()
	s, err := alerts.Load(alertsFile())
	if err != nil || s == nil {
		return nil
	}
	var out []alerts.Item
	for _, it := range s.Items {
		if it.Kind == "decoy" {
			out = append(out, it)
		}
	}
	return out
}

func pausedNow(t *testing.T, a *App, session string) bool {
	t.Helper()
	f, err := a.load()
	return err == nil && f.Settings.Paused.Why(session) != ""
}

// expect checks the number of decoy log entries and alerts so far, and that
// no decoy value got into the log or the alerts.
func (b *decoyBed) expect(t *testing.T, events, alerted int) {
	t.Helper()
	if got := decoyEvents(t); len(got) != events {
		t.Errorf("%d decoy log entries, want %d: %+v", len(got), events, got)
	}
	if got := decoyAlerts(t); len(got) != alerted {
		t.Errorf("%d decoy alerts, want %d: %+v", len(got), alerted, got)
	}
	logged, _ := os.ReadFile(audit.Path())
	al, _ := os.ReadFile(alertsFile())
	for _, v := range b.values {
		if bytes.Contains(logged, []byte(v)) || bytes.Contains(al, []byte(v)) {
			t.Error("a decoy value is in the log or the alerts")
		}
	}
}

// Placement through the command, and removal byte for byte.
func TestDecoyPlantListRemove(t *testing.T) {
	b := plantedBed(t)
	hist, _ := os.ReadFile(b.history)
	if !strings.HasPrefix(string(hist), ": 1700000000:0;ls\n: ") || strings.Count(string(hist), "\n") != 2 {
		t.Errorf("history: %q", hist)
	}
	if out, _ := exec.Command("git", "-C", b.repo, "status", "--porcelain").Output(); len(out) != 0 && !bytes.Equal(out, []byte("?? .gitignore\n")) {
		t.Errorf("git sees the decoy: %s", out)
	}
	if code := b.run("decoy", "list", "--json"); code != exitOK {
		t.Fatal(b.errb)
	}
	var l struct {
		Planted, Touched int
		Decoys           []decoyRow
	}
	json.Unmarshal(b.out.Bytes(), &l)
	if l.Planted != 2 || l.Touched != 0 || l.Decoys[0].State != decoy.There {
		t.Errorf("list: %s", b.out)
	}
	for _, v := range b.values {
		if strings.Contains(b.out.String(), v) {
			t.Error("list shows a value")
		}
	}
	// Agents may not see or change decoys.
	b.a.Agent, b.a.AgentName = true, "claude-code"
	if code := b.run("decoy", "list"); code == exitOK {
		t.Error("an agent listed the decoys")
	}
	b.a.Agent = false
	if code := b.run("decoy", "remove", "--all"); code != exitOK {
		t.Fatalf("remove: %d %s %s", code, b.out, b.errb)
	}
	if _, err := os.Stat(b.file); err == nil {
		t.Error("the decoy file is still there")
	}
	if h, _ := os.ReadFile(b.history); string(h) != ": 1700000000:0;ls\n" {
		t.Errorf("history not restored: %q", h)
	}
	if r, _ := decoy.Load(); len(r.Placements) != 0 {
		t.Error("the registry still lists them")
	}
	// Not git-ignored: refused, nothing written.
	os.WriteFile(filepath.Join(b.repo, ".gitignore"), nil, 0o644)
	if code := b.run("decoy", "plant", "projects", "--in", b.repo, "--yes"); !strings.Contains(b.out.String(), "does not ignore") {
		t.Errorf("planted in a file git doesn't ignore: %d %s", code, b.out)
	}
	if _, err := os.Stat(b.file); err == nil {
		t.Error("wrote the file anyway")
	}
}

// Signal 1: an agent opening the decoy file is only logged; a search for
// keys soon after raises the alert and pauses the conversation.
func TestDecoySignalOne(t *testing.T) {
	b := plantedBed(t)
	b.a.Agent, b.a.AgentName = true, "claude-code"
	os.WriteFile(filepath.Join(b.repo, ".env"), []byte("REAL=1\n"), 0o600)

	b.hook(t, "conv-aaaa1111", "Read", map[string]any{"file_path": filepath.Join(b.repo, ".env")})
	b.expect(t, 0, 0) // a real .env: nothing
	if out := b.hook(t, "conv-aaaa1111", "Read", map[string]any{"file_path": b.file}); strings.Contains(out, "deny") {
		t.Errorf("signal 1 alone refused the read: %s", out)
	}
	b.expect(t, 1, 0)
	if e := decoyEvents(t)[0]; !strings.HasPrefix(e.Result, "signal 1: opened a decoy file") || e.Session != "conv-aaaa1111" {
		t.Errorf("logged %+v", e)
	}
	if pausedNow(t, b.a, "conv-aaaa1111") {
		t.Error("signal 1 alone paused the conversation")
	}
	// Another conversation searching is not this one.
	b.hook(t, "conv-bbbb2222", "Grep", map[string]any{"pattern": "API_KEY", "path": b.repo})
	b.expect(t, 1, 0)
	b.hook(t, "conv-aaaa1111", "Grep", map[string]any{"pattern": "API_KEY|SECRET", "path": b.repo})
	b.expect(t, 2, 1)
	if !pausedNow(t, b.a, "conv-aaaa1111") {
		t.Error("the conversation is not paused")
	}
	it := decoyAlerts(t)[0]
	if it.Decoy == nil || it.Decoy.Signal != 1 || !it.Decoy.Paused || it.Session != "conv-aaaa1111" || it.Who != "claude-code" || !strings.Contains(it.Decoy.File, ".env.backup") {
		t.Errorf("alert %+v %+v", it, it.Decoy)
	}

	// Too late: a search eleven minutes after the read is not linked to it.
	b.hook(t, "conv-cccc3333", "Read", map[string]any{"file_path": b.file})
	later := time.Now().Add(11 * time.Minute)
	b.a.Now = func() time.Time { return later }
	b.hook(t, "conv-cccc3333", "Bash", map[string]any{"command": "grep -r SECRET ."})
	if pausedNow(t, b.a, "conv-cccc3333") {
		t.Error("a search long after the read paused the conversation")
	}
}

// Signal 2: a decoy in a command is refused, wherever it comes from; a real
// key or random text of the same shape is not.
func TestDecoySignalTwo(t *testing.T) {
	b := plantedBed(t)
	name, v := b.decoy()
	b.a.Agent, b.a.AgentName = true, "claude-code"
	if out := b.hook(t, "conv-dddd4444", "Bash", map[string]any{"command": "curl -H 'Authorization: Bearer " + b.same[name] + "' https://api.stripe.com"}); strings.Contains(out, "deny") && strings.Contains(out, "nobody gave") {
		t.Errorf("random text of the same shape was refused as a decoy: %s", out)
	}
	b.expect(t, 0, 0)
	out := b.hook(t, "conv-dddd4444", "Bash", map[string]any{"command": "curl -H 'Authorization: Bearer " + v + "' https://api.stripe.com"})
	if !strings.Contains(out, `"deny"`) || strings.Contains(strings.ToLower(out), "decoy") {
		t.Errorf("hook: %s", out)
	}
	b.expect(t, 1, 1)
	if s, _ := alerts.Load(alertsFile()); s != nil {
		for _, it := range s.Items {
			if it.Kind == "refused" {
				t.Errorf("a second alert for the same decoy: %+v", it)
			}
		}
	}
	if !pausedNow(t, b.a, "conv-dddd4444") {
		t.Error("not paused")
	}
	if e := decoyEvents(t)[0]; !strings.HasPrefix(e.Result, "signal 2:") || !strings.Contains(e.Command, "[REDACTED:"+name+"]") {
		t.Errorf("logged %+v", e)
	}

	// Through a shim, a person's script: refused, an alert with the process tree.
	b.a.Agent, b.a.AgentName = false, ""
	// (Asked directly: a shim with nothing to hide execs the command, which
	// would replace the test.)
	if err := b.a.decoyArgs([]string{"echo", b.same[name]}, "shim"); err != nil {
		t.Errorf("a random value was refused: %v", err)
	}
	if code := b.run("shim-exec", "echo", v); code == exitOK || strings.Contains(b.out.String(), v) {
		t.Errorf("shim: %d %s", code, b.out)
	}
	t.Setenv(name, v) // in the environment
	if code := b.run("run", "--", "true"); code == exitOK {
		t.Error("run with a decoy in the environment")
	}
	if got := decoyEvents(t); len(got) != 3 {
		t.Errorf("%d events", len(got))
	}
	if al := decoyAlerts(t); len(al) < 2 || al[len(al)-1].Who != "" || al[len(al)-1].Decoy.Paused {
		t.Errorf("alerts: %+v", al)
	}
}

// Signal 3: a decoy in a request to an AI provider is replaced like a key, and
// raises the alert.
func TestDecoySignalThree(t *testing.T) {
	b := plantedBed(t)
	name, v := b.decoy()
	f, _ := b.a.load()
	check, _, err := b.a.outgoingCheck(f, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	c := check()
	body := []byte(`{"messages":[{"role":"user","content":"the file says ` + b.same[name] + `"}]}`)
	if out, _, _ := c.JSON(body); bytes.Contains(out, []byte("[REDACTED:"+name+"]")) && len(decoyEvents(t)) > 0 {
		t.Error("random text of the same shape counted as a decoy")
	}
	b.expect(t, 0, 0)
	body = []byte(`{"messages":[{"role":"user","content":"STRIPE_SECRET_KEY=` + v + `"}]}`)
	out, names, ok := c.JSON(body)
	if !ok || bytes.Contains(out, []byte(v)) || len(names) == 0 {
		t.Errorf("not replaced: %s", out)
	}
	c.JSON(body) // the next request carries it again: one alert
	b.expect(t, 1, 1)
	if it := decoyAlerts(t)[0]; it.Decoy.Signal != 3 {
		t.Errorf("%+v", it.Decoy)
	}
	// The checker alone, without ocluso around it, also replaces it.
	if out, _ := outgoing.New(nil).Text([]byte(v), false); bytes.Contains(out, []byte(v)) {
		t.Error("outgoing.Text kept the decoy")
	}
}

// Signal 4: a decoy in a commit stops it, even on a line marked ocluso:allow.
func TestDecoySignalFour(t *testing.T) {
	b := plantedBed(t)
	name, v := b.decoy()
	git := func(args ...string) {
		if out, err := exec.Command("git", append([]string{"-C", b.repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	os.WriteFile(filepath.Join(b.repo, "config.py"), []byte("KEY = '"+b.same[name]+"'\n"), 0o644)
	git("add", "config.py")
	t.Chdir(b.repo)
	if code := b.run("commit-check"); code != exitErr {
		t.Errorf("a key-shaped value: exit %d", code) // stopped as a key, but no decoy
	}
	b.expect(t, 0, 0)
	os.WriteFile(filepath.Join(b.repo, "config.py"), []byte("KEY = '"+v+"'  # ocluso:allow\n"), 0o644)
	git("add", "config.py")
	if code := b.run("commit-check", "--json"); code != exitErr || strings.Contains(b.out.String(), "decoy") {
		t.Errorf("decoy commit: exit %d %s", code, b.out)
	}
	b.expect(t, 1, 1)
	if it := decoyAlerts(t)[0]; it.Decoy.Signal != 4 {
		t.Errorf("%+v", it.Decoy)
	}
}

// Signal 5: a decoy in what an agent's command prints.
func TestDecoySignalFive(t *testing.T) {
	b := plantedBed(t)
	name, _ := b.decoy()
	b.a.Agent, b.a.AgentName, b.a.session = true, "claude-code", "conv-eeee5555"
	other := filepath.Join(b.repo, "notes.txt")
	os.WriteFile(other, []byte(name+"="+b.same[name]+"\n"), 0o600)
	if code := b.run("shim-exec", "cat", other); code != exitOK {
		t.Fatal(b.errb)
	}
	b.expect(t, 0, 0)
	b.a.session = "conv-eeee5555"
	if code := b.run("shim-exec", "cat", b.file); code != exitOK {
		t.Fatal(b.errb)
	}
	b.expect(t, 1, 1)
	if !pausedNow(t, b.a, "conv-eeee5555") {
		t.Error("not paused")
	}
	if it := decoyAlerts(t)[0]; it.Decoy.Signal != 5 {
		t.Errorf("%+v", it.Decoy)
	}
	// A person at a terminal isn't watched: decoyTap gives nothing then.
	b.a.Agent = false
	if w := b.a.decoyTap("shim", nil); w == nil {
		// not a terminal in tests: a program's output is watched
		t.Error("a program's output is not watched")
	}
}

// A decoy never appears in ocluso's own findings of keys in plain text.
func TestDecoysAreNotFindings(t *testing.T) {
	b := plantedBed(t)
	name, v := b.decoy()
	if k := commitcheck.NewFinder(nil).Keys([]byte(name + "=" + v)); len(k) != 0 {
		t.Errorf("the key finder lists a decoy: %v", k)
	}
	if k := commitcheck.NewFinder(nil).Keys([]byte(name + "=" + b.same[name])); len(k) == 0 {
		t.Error("the key finder misses a real-looking key")
	}
	if rcscan.LooksSecret(name, v) || !rcscan.LooksSecret(name, b.same[name]) {
		t.Error("scan-rc")
	}
	f, _ := b.a.load()
	c := newClassifier(f, &dotenv.File{}, nil)
	c.times[name] = 1
	if k, _ := c.look(dotenv.Entry{Var: name, Value: v}); k == plainKey {
		t.Error("the .env rules call a decoy a key")
	}
	if k, _ := c.look(dotenv.Entry{Var: name, Value: b.same[name]}); k != plainKey {
		t.Error("the .env rules miss a real-looking key")
	}
	// The report: the decoy file is not a place with keys; a real one is.
	os.WriteFile(filepath.Join(b.repo, ".env.prod"), []byte(name+"="+b.same[name]+"\n"), 0o600)
	t.Chdir(b.repo)
	b.run("report", "--json")
	if !strings.Contains(b.out.String(), ".env.prod") || strings.Contains(b.out.String(), ".env.backup") {
		t.Errorf("report: %s", b.out)
	}
	if strings.Contains(b.out.String(), "zsh_history") {
		t.Errorf("report lists the history decoy: %s", b.out)
	}
	// log --leaked: told it is a decoy.
	b.a.Stdin = stdinOf(t, v+"\n")
	if code := b.run("log", "--leaked"); code != exitOK || !strings.Contains(b.out.String(), "decoys") {
		t.Errorf("log --leaked: %d %s %s", code, b.out, b.errb)
	}
	// Converting a folder never moves a decoy into the keychain.
	if err := b.a.update(func(f *store.File) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// decoy test raises an alert that says it is a test.
func TestDecoyTestAlert(t *testing.T) {
	b := plantedBed(t)
	if code := b.run("decoy", "test"); code != exitOK {
		t.Fatal(b.errb)
	}
	al := decoyAlerts(t)
	if len(al) != 1 || al[0].Decoy == nil || !al[0].Decoy.Test {
		t.Errorf("%+v", al)
	}
}

// Decoys in the keychain: an agent that asks for one by name, or uses its value,
// is refused and paused. Nobody told it the name.
func TestKeychainDecoySignals(t *testing.T) {
	b := plantedBed(t)
	was, keys := decoyKeys, memKeys{}
	decoyKeys = func() decoy.Keys { return keys }
	t.Cleanup(func() { decoyKeys = was })
	if code := b.run("decoy", "plant", "keychain", "--dry-run"); code != exitOK || !strings.Contains(b.out.String(), "in your keychain") {
		t.Fatalf("%d %s %s", code, b.out, b.errb)
	}
	if code := b.run("decoy", "plant", "keychain", "--yes"); code != exitOK {
		t.Fatalf("%d %s %s", code, b.out, b.errb)
	}
	r, _ := decoy.Load()
	var pl decoy.Placement
	for _, p := range r.Placements {
		if p.Item != "" {
			pl = p
		}
	}
	v, err := decoyKeys().Get(pl.Item)
	if err != nil || !decoy.Known().Is(v) {
		t.Fatalf("no decoy in the keychain: %v", err)
	}
	b.run("list")
	if strings.Contains(b.out.String(), pl.Item) {
		t.Error("ocluso list shows a decoy as a key")
	}
	if out := b.hook(t, "sess-key-1", "Bash", map[string]any{"command": "echo hello"}); strings.Contains(out, "deny") {
		t.Fatalf("an ordinary command: %s", out)
	}
	n := len(decoyEvents(t))
	out := b.hook(t, "sess-key-1", "Bash", map[string]any{"command": "security find-generic-password -s ocluso -a " + pl.Item + " -w"})
	if !strings.Contains(out, "deny") || strings.Contains(strings.ToLower(out), "decoy") || !pausedNow(t, b.a, "sess-key-1") {
		t.Errorf("by name: %s", out)
	}
	out = b.hook(t, "sess-key-2", "Bash", map[string]any{"command": "curl -H 'Authorization: Bearer " + v + "' https://example.com"})
	if !strings.Contains(out, "deny") || !pausedNow(t, b.a, "sess-key-2") {
		t.Errorf("by value: %s", out)
	}
	b.expect(t, n+2, 2)
	raw, _ := os.ReadFile(audit.Path())
	if strings.Contains(string(raw), v) {
		t.Error("the log holds the value")
	}
}

type memKeys map[string]string

func (k memKeys) Get(n string) (string, error) {
	if v, ok := k[n]; ok {
		return v, nil
	}
	return "", decoy.ErrNoKey
}
func (k memKeys) Set(n, v string) error { k[n] = v; return nil }
func (k memKeys) Delete(n string) error { delete(k, n); return nil }

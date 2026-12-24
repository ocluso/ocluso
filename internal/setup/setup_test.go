package setup

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// existing user config that must survive setup+teardown byte-for-byte.
var userFiles = map[string]string{
	".zshrc": "export PATH=\"$HOME/bin:$PATH\"\nalias k=kubectl", // no trailing newline
	".claude/settings.json": `{
    "model": "opus",
    "permissions": {
        "allow": ["Bash(make test)"]
    },
    "hooks": {
        "PreToolUse": [
            {"matcher": "Edit", "hooks": [{"type": "command", "command": "~/bin/lint-hook"}]}
        ]
    },
    "env": {"FOO": "bar"}
}
`,
	".claude/CLAUDE.md":    "# My global rules\n\n- be terse\n",
	".claude.json":         "{\n  \"numStartups\": 12,\n  \"mcpServers\": {\n    \"other\": {\n      \"command\": \"x\"\n    }\n  },\n  \"projects\": {}\n}",
	".codex/config.toml":   "model = \"o4\"\n\n[mcp_servers.other]\ncommand = \"y\"\n",
	".cursor/mcp.json":     "{\n  \"mcpServers\": {}\n}\n",
	".config/unrelated.rc": "keep me\n",
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if strings.HasPrefix(rel, ".config/ocluso") {
			return nil // ocluso's own state (manifest, backups) is not user config
		}
		if d.IsDir() {
			out[rel+"/"] = ""
			return nil
		}
		b, _ := os.ReadFile(p)
		out[rel] = string(b)
		return nil
	})
	return out
}

func newHome(t *testing.T) (string, Options) {
	home := t.TempDir()
	for p, c := range userFiles {
		full := filepath.Join(home, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte(c), 0o644)
	}
	return home, Options{Home: home, ConfigDir: filepath.Join(home, ".config", "ocluso"),
		Bin: "/opt/tw/bin/ocluso", Shell: "/bin/zsh", Only: Components, Now: time.Unix(1700000000, 0)}
}

func diffKeys(a, b map[string]string) []string {
	var d []string
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			d = append(d, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			d = append(d, k)
		}
	}
	sort.Strings(d)
	return d
}

func TestSetupIsIdempotentAndFullyReversible(t *testing.T) {
	home, o := newHome(t)
	before := snapshot(t, home)

	changes, err := PlanSetup(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) == 0 {
		t.Fatal("expected changes")
	}
	for _, c := range changes {
		if c.Diff == "" {
			t.Errorf("no diff shown for %s", c.Path)
		}
	}
	// Planning alone must not touch anything.
	if d := diffKeys(before, snapshot(t, home)); len(d) > 0 {
		t.Fatalf("plan modified files: %v", d)
	}
	if err := Apply(o, changes, true); err != nil {
		t.Fatal(err)
	}
	after := snapshot(t, home)

	// Existing settings kept.
	s := after[".claude/settings.json"]
	for _, want := range []string{`"model": "opus"`, `"Bash(make test)"`, `~/bin/lint-hook`, `"FOO": "bar"`, `hook claude-pre-tool-use`, `hook claude-session-start`, `hook claude-session-end`, `"OCLUSO_AGENT": "claude-code"`} {
		if !strings.Contains(s, want) {
			t.Errorf("settings.json missing %s:\n%s", want, s)
		}
	}
	if !strings.Contains(s, "\n    \"model\"") {
		t.Errorf("4-space indentation not preserved:\n%s", s)
	}
	if strings.Index(s, "lint-hook") > strings.Index(s, "claude-pre-tool-use") {
		t.Error("user's hook should stay first")
	}
	if !strings.Contains(after[".zshrc"], "alias k=kubectl\n\n# >>> ocluso >>>") {
		t.Errorf("zshrc block: %q", after[".zshrc"])
	}
	if !strings.Contains(after[".claude.json"], `"other"`) || !strings.Contains(after[".claude.json"], `"ocluso"`) || !strings.Contains(after[".claude.json"], `"numStartups": 12`) {
		t.Errorf(".claude.json: %s", after[".claude.json"])
	}
	if !strings.Contains(after[".codex/config.toml"], "[mcp_servers.other]") || !strings.Contains(after[".codex/config.toml"], "[mcp_servers.ocluso]") {
		t.Error("codex config")
	}
	if _, ok := after[".claude/skills/ocluso/SKILL.md"]; !ok {
		t.Error("skill not installed")
	}
	if _, ok := after[".cursor/hooks.json"]; !ok {
		t.Error("cursor hooks not installed")
	}

	// Idempotent.
	again, err := PlanSetup(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		for _, c := range again {
			t.Errorf("second setup wants to change %s:\n%s", c.Path, c.Diff)
		}
	}

	// Fully reversible with one command.
	down, err := PlanTeardown(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(o, down, false); err != nil {
		t.Fatal(err)
	}
	if d := diffKeys(before, snapshot(t, home)); len(d) > 0 {
		for _, k := range d {
			t.Errorf("after teardown %s differs:\n--- before\n%s\n--- after\n%s", k, before[k], snapshot(t, home)[k])
		}
	}
	if more, _ := PlanTeardown(o); len(more) != 0 {
		t.Errorf("teardown not idempotent: %d changes", len(more))
	}
}

func TestTeardownKeepsLaterUserEdits(t *testing.T) {
	home, o := newHome(t)
	ch, _ := PlanSetup(o)
	if err := Apply(o, ch, true); err != nil {
		t.Fatal(err)
	}
	// The user edits files after setup.
	zshrc := filepath.Join(home, ".zshrc")
	b, _ := os.ReadFile(zshrc)
	os.WriteFile(zshrc, append(b, []byte("export EDITOR=vim\n")...), 0o644)
	sp := filepath.Join(home, ".claude", "settings.json")
	sb, _ := os.ReadFile(sp)
	os.WriteFile(sp, []byte(strings.Replace(string(sb), `"opus"`, `"sonnet"`, 1)), 0o644)

	down, _ := PlanTeardown(o)
	if err := Apply(o, down, false); err != nil {
		t.Fatal(err)
	}
	z, _ := os.ReadFile(zshrc)
	if string(z) != userFiles[".zshrc"]+"\nexport EDITOR=vim\n" {
		t.Errorf("zshrc: %q", z)
	}
	s, _ := os.ReadFile(sp)
	if strings.Contains(string(s), "ocluso") || !strings.Contains(string(s), `"sonnet"`) || !strings.Contains(string(s), "lint-hook") {
		t.Errorf("settings after teardown:\n%s", s)
	}
}

func TestTeardownWithoutManifest(t *testing.T) {
	home, o := newHome(t)
	ch, _ := PlanSetup(o)
	Apply(o, ch, true)
	os.Remove(filepath.Join(o.ConfigDir, "setup-manifest.json"))
	down, err := PlanTeardown(o)
	if err != nil {
		t.Fatal(err)
	}
	Apply(o, down, false)
	snap := snapshot(t, home)
	for p, c := range snap {
		if strings.Contains(c, "ocluso") {
			t.Errorf("%s still mentions ocluso", p)
		}
	}
	if snap[".claude/CLAUDE.md"] != userFiles[".claude/CLAUDE.md"] {
		t.Errorf("CLAUDE.md: %q", snap[".claude/CLAUDE.md"])
	}
}

func TestFreshHomeCreatesAndRemovesFiles(t *testing.T) {
	home := t.TempDir()
	o := Options{Home: home, ConfigDir: filepath.Join(home, ".config", "ocluso"), Bin: "/x/ocluso",
		Shell: "/bin/bash", Only: []string{"shell", "claude"}, Now: time.Now()}
	before := snapshot(t, home)
	ch, err := PlanSetup(o)
	if err != nil {
		t.Fatal(err)
	}
	Apply(o, ch, true)
	if _, err := os.Stat(filepath.Join(home, ".bashrc")); err != nil {
		t.Fatal("bashrc not created")
	}
	down, _ := PlanTeardown(o)
	Apply(o, down, false)
	if d := diffKeys(before, snapshot(t, home)); len(d) > 0 {
		t.Fatalf("leftovers: %v", d)
	}
}

func TestOrderedJSONRoundTrip(t *testing.T) {
	in := "{\n  \"z\": 1,\n  \"a\": [\n    1.50,\n    \"<b>&\\u2028\"\n  ],\n  \"m\": {},\n  \"n\": null\n}"
	v, err := ParseJSON([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	out := string(MarshalJSON(v, "  "))
	if !strings.HasPrefix(out, "{\n  \"z\": 1,\n  \"a\": [\n    1.50,") || !strings.Contains(out, "<b>&") {
		t.Fatalf("got %s", out)
	}
}

// A file with inconsistent indentation (like a hand-edited mcp.json) must get
// ONLY our additions - no reformatting - and teardown must restore it exactly
// even without a manifest or backup.
func TestJSONEditsAreByteExact(t *testing.T) {
	home := t.TempDir()
	orig := "{\n  \"mcpServers\": {\n    \"a\": { \"url\": \"x\" }\n  },\n  \"oddly\": {\n      \"indented\": true\n    },\n\"supabase\": {\"key\": \"eyJhbGciOiJIUzI1NiJ9.c2VjcmV0c2VjcmV0.c2lnbmF0dXJl\"}\n}"
	p := filepath.Join(home, ".cursor", "mcp.json")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte(orig), 0o644)
	o := Options{Home: home, ConfigDir: filepath.Join(home, ".config", "ocluso"), Bin: "/x/ocluso", Shell: "/bin/zsh", Only: []string{"cursor"}, Now: time.Now()}
	ch, err := PlanSetup(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range ch {
		if c.Path != p {
			continue
		}
		for _, l := range strings.Split(c.Diff, "\n") {
			// The only allowed change to an existing line is the comma JSON needs.
			if strings.HasPrefix(l, "-") && !strings.HasPrefix(l, "---") && !strings.Contains(c.Diff, "\n+"+l[1:]+",\n") {
				t.Errorf("setup diff reformats a line: %q", l)
			}
		}
		if strings.Contains(c.Diff, "eyJhbGciOiJIUzI1NiJ9") {
			t.Error("diff printed a secret from the user's file")
		}
	}
	Apply(o, ch, true)
	got, _ := os.ReadFile(p)
	if !strings.Contains(string(got), "\"oddly\": {\n      \"indented\": true\n    },") {
		t.Errorf("unrelated formatting changed:\n%s", got)
	}
	os.Remove(filepath.Join(o.ConfigDir, "setup-manifest.json")) // force structural removal
	down, _ := PlanTeardown(o)
	Apply(o, down, false)
	after, _ := os.ReadFile(p)
	if string(after) != orig {
		t.Errorf("not restored byte-exactly:\n%s", after)
	}
}

func TestDiffHunksAndMasking(t *testing.T) {
	var a []string
	for i := 0; i < 60; i++ {
		a = append(a, fmt.Sprintf("line %d", i))
	}
	a[30] = `  "api_key": "abcdef0123456789",`
	b := append([]string{"NEW TOP"}, a...)
	b = append(b, "NEW BOTTOM")
	d := unifiedDiff("f", strings.Join(a, "\n")+"\n", strings.Join(b, "\n")+"\n", true)
	if strings.Count(d, "@@ -") != 2 {
		t.Errorf("expected 2 separate hunks:\n%s", d)
	}
	if strings.Contains(d, "line 30") || strings.Contains(d, "abcdef0123456789") || strings.Contains(d, "line 20") {
		t.Errorf("diff shows far-away context:\n%s", d)
	}
	if m := maskSecrets(`  "api_key": "abcdef0123456789",`); strings.Contains(m, "abcdef") {
		t.Error(m)
	}
	if m := maskSecrets(`export GITHUB_TOKEN=ghp_abcdefghijklmnop`); strings.Contains(m, "ghp_abc") {
		t.Error(m)
	}
	if m := maskSecrets(`"command": "/x/ocluso hook claude-pre-tool-use"`); m != `"command": "/x/ocluso hook claude-pre-tool-use"` {
		t.Error(m)
	}
}

func TestMaskSecretsLeavesExamplesAlone(t *testing.T) {
	// Documentation that mentions tokens is shown as written.
	same := []string{
		"3. Several tokens: `ocluso run -t AWS_ACCESS_KEY_ID -t AWS_SECRET_ACCESS_KEY -- aws sts get-caller-identity`",
		"   `ocluso run -t OPENAI_API_KEY -- sh -c 'curl -s https://api.openai.com/v1/models -H \"Authorization: Bearer $OPENAI_API_KEY\" | jq .data[0].id'`",
		`curl -H "Authorization: Bearer ${GITHUB_TOKEN}" https://api.github.com/user`,
		"The token: `GITHUB_TOKEN` is injected as `$GITHUB_TOKEN`.",
		`"matcher": "Bash|Read|Grep|Write|Edit|MultiEdit",`,
	}
	for _, l := range same {
		if m := maskSecrets(l); m != l {
			t.Errorf("changed an example:\n  %s\n  %s", l, m)
		}
	}
	// Real values stay hidden, including after an auth scheme and inside a code span.
	hide := map[string]string{
		`"args": ["--header", "Authorization: Bearer abcdef0123456789xyz"]`: "abcdef0123456789xyz",
		`Authorization: Basic dXNlcjpodW50ZXIyaHVudGVyMg==`:                 "dXNlcjpodW50ZXIy",
		"password: `hunter2hunter2`":                                        "hunter2hunter2",
		"Several tokens: `ghp_abcdefghijklmnopqrstuvwxyz0123456789` works":  "ghp_abcdefghijkl",
		`  "SUPABASE_SERVICE_KEY": "s3rv1cer0lev4lue-not-a-known-shape"`:    "s3rv1cer0lev4lue",
		`api_token = 'abcdef0123456789'`:                                    "abcdef0123456789",
		"token: Bearer":                                                     "", // nothing to hide, must not panic
	}
	for l, secret := range hide {
		m := maskSecrets(l)
		if secret != "" && (strings.Contains(m, secret) || !strings.Contains(m, "hidden by ocluso")) {
			t.Errorf("not hidden:\n  %s\n  %s", l, m)
		}
	}
	// The scheme word stays readable so the line still makes sense.
	if m := maskSecrets(`Authorization: Bearer abcdef0123456789xyz`); !strings.HasPrefix(m, "Authorization: Bearer •••") {
		t.Errorf("scheme should be kept: %s", m)
	}
}

// A terminal the user left out is not connected by a plain setup, is not
// called missing, and comes back when they ask for it by name.
func TestTerminalLeftOut(t *testing.T) {
	home, o := newHome(t)
	rc := filepath.Join(home, ".zshrc")
	before, _ := os.ReadFile(rc)

	o.Only = nil               // a plain `ocluso setup`: what is found here
	o.Skip = []string{"shell"} // --agents-only, or that answer
	changes, err := PlanSetup(o)
	if err != nil || len(changes) == 0 {
		t.Fatalf("plan: %v, %d changes", err, len(changes))
	}
	for _, c := range changes {
		if c.Component == "shell" {
			t.Fatalf("the shell is planned though it is left out: %s", c.Path)
		}
	}
	if err := Apply(o, changes, true); err != nil {
		t.Fatal(err)
	}
	if err := SetSkip(o, "shell", true); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.ReadFile(rc); string(now) != string(before) {
		t.Fatalf("the shell file changed:\n%s", now)
	}

	o.Skip = nil // a plain `ocluso setup`, later
	if !LeftOut(o, "shell") || Wanted(o)["shell"] {
		t.Fatalf("the choice was not kept: left out %v, wanted %v", LeftOut(o, "shell"), Wanted(o)["shell"])
	}
	if st := Status(o); st["shell"] != "left out" || st["claude"] != "set up" {
		t.Fatalf("status: shell %q, claude %q", st["shell"], st["claude"])
	}
	if changes, err := PlanSetup(o); err != nil || len(changes) != 0 {
		t.Fatalf("a plain setup wants to change %d files: %v", len(changes), err)
	}

	only := o // `ocluso setup --only shell`
	only.Only = []string{"shell"}
	changes, err = PlanSetup(only)
	if err != nil || len(changes) == 0 {
		t.Fatalf("asked for by name, the shell must be planned: %v", err)
	}
	if err := Apply(only, changes, true); err != nil {
		t.Fatal(err)
	}
	if err := SetSkip(o, "shell", false); err != nil {
		t.Fatal(err)
	}
	if LeftOut(o, "shell") || !Wanted(o)["shell"] || Status(o)["shell"] != "set up" {
		t.Fatalf("the shell did not come back: left out %v, status %q", LeftOut(o, "shell"), Status(o)["shell"])
	}
	if err := SetSkip(o, "shell", false); err != nil { // said twice: nothing to do
		t.Fatal(err)
	}
}

// Without a record there is nothing to take a choice out of, and none is made.
func TestSetSkipWithoutManifest(t *testing.T) {
	_, o := newHome(t)
	o.Only = nil
	if err := SetSkip(o, "shell", false); err != nil {
		t.Fatal(err)
	}
	if m, _ := LoadManifest(o); m != nil {
		t.Fatal("a record was made for no choice")
	}
	if err := SetSkip(o, "shell", true); err != nil {
		t.Fatal(err)
	}
	if !LeftOut(o, "shell") || Status(o)["shell"] != "left out" {
		t.Fatalf("the choice was not kept: status %q", Status(o)["shell"])
	}
}

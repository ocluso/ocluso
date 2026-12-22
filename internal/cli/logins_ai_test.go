package cli

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The logins of opencode, OpenClaw and Hermes are found in their own files,
// a database read in parts included, and nothing else is counted.
func TestAILoginsMore(t *testing.T) {
	home := t.TempDir()
	for _, v := range []string{"XDG_DATA_HOME", "OPENCODE_DB", "OPENCLAW_STATE_DIR", "HERMES_HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME"} {
		t.Setenv(v, "")
	}
	t.Setenv("HOME", home)
	write := func(p string, b []byte) {
		p = filepath.Join(home, p)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fake := func(s string) string { return "zz-" + s + strings.Repeat("x", 20) }

	// A database bigger than one part, with a login across the border of two
	// parts, one in the -wal file, and a conversation that only mentions keys.
	db := make([]byte, 8<<20+64<<10+300) // the first part is 8 MiB and the 64 KiB kept from it
	for i := range db {
		db[i] = 'a' + byte(i%7)
	}
	row := `{"type":"oauth","methodID":"oauth","refresh":"` + fake("ocrefresh") + `","access":"` + fake("ocaccess") + `","expires":1}`
	copy(db[8<<20+64<<10-40:], row)
	copy(db[100:], `{"type":"text","text":"the key field holds it","key":"not-a-secret-at-all"}`)
	write(".local/share/opencode/opencode.db", db)
	write(".local/share/opencode/opencode.db-wal", []byte(`xx{"type":"key","key":"`+fake("ockey")+`"}xx`))
	write(".local/share/opencode/auth.json", []byte(`{"openai":{"type":"api","key":"`+fake("oclegacy")+`"}}`))

	write(".openclaw/state/openclaw.sqlite", []byte(`junk{"version":1,"profiles":{"anthropic:default":{"provider":"anthropic","type":"api_key","key":"`+fake("clawkey")+`"},`+
		`"openai:default":{"type":"oauth","provider":"openai","access":"`+fake("clawaccess")+`","refresh":"`+fake("clawrefresh")+`"}}}junk{"key":"agents.defaults.model.primary"}`))
	write(".openclaw/agents/main/agent/openclaw-agent.sqlite", []byte(`{"profiles":{"x:default":{"token":"`+fake("clawtoken")+`","type":"token","provider":"x"}}}`))
	write(".openclaw/agents/main/agent/auth-profiles.json", []byte(`{"anthropic":{"apiKey":"`+fake("clawflat")+`"}}`))
	write(".openclaw/agents/empty/agent/openclaw-agent.sqlite", []byte(`{"profiles":{}}`))

	write(".hermes/auth.json", []byte(`{"providers":{"nous":{"access_token":"`+fake("haccess")+`","refresh_token":"`+fake("hrefresh")+`","agent_key":"`+fake("hagent")+`"}}}`))
	write(".hermes/.env", []byte("# keys\nOPENROUTER_API_KEY="+fake("henv")+"\nBROWSER_SESSION_TIMEOUT=300000000\nWEB_TOOLS_DEBUG=false\nANTHROPIC_API_KEY=\n"))
	write(".hermes/profiles/work/.env", []byte("export GITHUB_TOKEN='"+fake("hwork")+"'\n"))

	got := map[string][]string{}
	for _, l := range aiLogins() {
		if len(l.why) > 300 {
			t.Errorf("%s: the app shows 300 characters, this is %d: %s", l.path, len(l.why), l.why)
		}
		if v := l.values(); len(v) > 0 {
			rel, _ := filepath.Rel(home, l.path)
			sort.Strings(v)
			got[l.tool+" "+rel] = v // once each, also where parts of a database overlap
		}
	}
	want := map[string][]string{
		"opencode .local/share/opencode/opencode.db":                 {fake("ockey"), fake("ocrefresh")},
		"opencode .local/share/opencode/auth.json":                   {fake("oclegacy")},
		"openclaw .openclaw/state/openclaw.sqlite":                   {fake("clawkey"), fake("clawrefresh")},
		"openclaw .openclaw/agents/main/agent/openclaw-agent.sqlite": {fake("clawtoken")},
		"openclaw .openclaw/agents/main/agent/auth-profiles.json":    {fake("clawflat")},
		"hermes .hermes/auth.json":                                   {fake("hagent"), fake("hrefresh")},
		"hermes .hermes/.env":                                        {fake("henv")},
		"hermes .hermes/profiles/work/.env":                          {fake("hwork")},
	}
	if len(got) != len(want) {
		t.Errorf("found %v", got)
	}
	for k, w := range want {
		if strings.Join(got[k], " ") != strings.Join(w, " ") {
			t.Errorf("%s: got %v, want %v", k, got[k], w)
		}
	}

	// Their own folders.
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("OPENCLAW_STATE_DIR", filepath.Join(home, "claw"))
	t.Setenv("HERMES_HOME", "~/h")
	write("data/opencode/auth.json", []byte(`{"anthropic":{"type":"oauth","refresh":"`+fake("x1")+`","access":"a","expires":1}}`))
	write("claw/state/openclaw.sqlite", []byte(`"refresh":"`+fake("x2")+`"`))
	write("h/auth.json", []byte(`{"access_token":"`+fake("x3")+`"}`))
	n := 0
	for _, l := range aiLogins() {
		if len(l.values()) > 0 {
			n++
			if !strings.HasPrefix(l.path, filepath.Join(home, "data")) && !strings.HasPrefix(l.path, filepath.Join(home, "claw")) && !strings.HasPrefix(l.path, filepath.Join(home, "h")+"/") &&
				!strings.Contains(l.path, ".claude") && !strings.Contains(l.path, ".codex") && !strings.Contains(l.path, ".gemini") {
				t.Errorf("not in its own folder: %s", l.path)
			}
		}
	}
	if n != 3 {
		t.Errorf("own folders: %d found", n)
	}
}

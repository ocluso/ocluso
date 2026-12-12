package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type viewed struct {
	Kind  string
	Total int
	Focus *struct{ From, To int }
	Lines []struct {
		N    int
		Text string
	}
	Changes []struct {
		What   string
		Change changed
	}
}

type changed struct {
	Added, Removed int
	Lines          []struct {
		Op       string
		Old, New int
		Text     string
	}
}

// side is the file before ("-") or after ("+") a change.
func (c changed) side(op string) string {
	var b strings.Builder
	for _, l := range c.Lines {
		if l.Op == " " || l.Op == op {
			b.WriteString(l.Text + "\n")
		}
	}
	return b.String()
}

func TestViewFiles(t *testing.T) {
	s := newSandbox(t)
	var keys []string
	key := func(prefix string, n int) string {
		k := randomToken(prefix, n)
		keys = append(keys, k)
		return k
	}
	show := func(args ...string) (v viewed, raw string) {
		t.Helper()
		out, errb, code := s.tw("", nil, append(append([]string{"view"}, args...), "--json")...)
		must(t, code == 0 && json.Unmarshal([]byte(out), &v) == nil, "view %v: %s%s", args, out, errb)
		return v, out
	}
	clean := func(what, out string) {
		t.Helper()
		for _, k := range keys {
			must(t, !strings.Contains(out, k) && !strings.Contains(out, k[len(k)-12:]), "%s shows a key", what)
		}
	}
	write := func(p, text string) string {
		p = filepath.Join(s.home, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(text), 0o600)
		return p
	}

	// One server of a settings file, as the app's page for it asks.
	codex := write(".codex/config.toml", "model = \"gpt-5\"\n\n[mcp_servers.node_repl]\ncommand = \"node\"\nargs = [\"repl.js\"]\n\n[mcp_servers.x]\ncommand = \"npx\"\n[mcp_servers.x.env]\nPLAIN = \""+key("", 30)+"\"\n")
	v, raw := show(codex, "--server", "node_repl")
	clean("config.toml", raw)
	must(t, v.Kind == "config" && v.Total == 10 && v.Focus != nil && v.Focus.From == 3 && v.Focus.To == 5 && v.Lines[3].Text == "command = \"node\"", "config.toml: %s", raw)
	out, _, code := s.tw("", nil, "view", codex, "--server", "node_repl")
	must(t, code == 0 && strings.Contains(out, "repl.js") && !strings.Contains(out, "npx"), "one server: %s", out)

	// Moving a key out of an MCP server: before and after, first as a plan.
	cursor := write(".cursor/mcp.json", "{\n  \"mcpServers\": {\n    \"linear\": {\n      \"command\": \"npx\",\n      \"args\": [\"-y\", \"linear-mcp\"],\n      \"env\": {\n        \"LINEAR_API_KEY\": \""+key("lin_api_", 40)+"\"\n      }\n    }\n  }\n}\n")
	was, _ := os.ReadFile(cursor)
	type moved struct {
		Files []struct {
			File   string
			Change changed
		}
	}
	var plan, done moved
	out, errb, code := s.tw("", nil, "mcp-keys", "move", "linear", "--dry-run", "--json")
	must(t, code == 0 && json.Unmarshal([]byte(out), &plan) == nil && len(plan.Files) == 1, "plan: %s%s", out, errb)
	clean("the plan", out)
	now, _ := os.ReadFile(cursor)
	must(t, string(now) == string(was), "the plan changed the file")
	out, errb, code = s.tw("", nil, "mcp-keys", "move", "linear", "--yes", "--json")
	must(t, code == 0 && json.Unmarshal([]byte(out), &done) == nil && len(done.Files) == 1, "move: %s%s", out, errb)
	clean("the move", out)
	now, _ = os.ReadFile(cursor)
	after := plan.Files[0].Change.side("+")
	same := func(shown string) bool { // but for the test's random folder names, which look like keys
		a, b := strings.Split(shown, "\n"), strings.Split(string(now), "\n")
		for i := range a {
			if len(a) != len(b) || a[i] != b[i] && !strings.Contains(a[i], "/••••••••/") {
				return false
			}
		}
		return true
	}
	must(t, same(after) && done.Files[0].Change.side("+") == after, "the plan is not what happened:\n%s\n%s", after, now)
	must(t, strings.Contains(plan.Files[0].Change.side("-"), "\"LINEAR_API_KEY\": \"••••••••\""), "before: %s", plan.Files[0].Change.side("-"))
	v, raw = show(cursor)
	clean("the record", raw)
	must(t, len(v.Changes) == 1 && strings.Contains(v.Changes[0].What, "linear") && v.Changes[0].Change.side("+") == after, "record: %s", raw)

	// The same for a .env file, where a line can be left out.
	env := write("app/.env", "PORT=3000\n# note\nOPENAI_API_KEY="+key("sk-proj-", 48)+"\nSTRIPE_KEY="+key("sk_live_", 30)+"\n")
	var conv struct {
		Files []struct{ Change *changed }
	}
	out, errb, code = s.tw("", nil, "convert", env, "--dry-run", "--json", "--only", "STRIPE_KEY")
	must(t, code == 0 && json.Unmarshal([]byte(out), &conv) == nil && conv.Files[0].Change != nil, "convert plan: %s%s", out, errb)
	clean("the convert plan", out)
	c := conv.Files[0].Change
	must(t, c.Added == 1 && c.Removed == 1 && strings.Contains(c.side("+"), "PORT=3000") && strings.Contains(c.side("+"), "STRIPE_KEY=ocluso://") && strings.Contains(c.side("+"), "OPENAI_API_KEY=••••••••"), "convert plan: %+v", c)
	_, errb, code = s.tw("", nil, "convert", env, "--yes", "--json")
	must(t, code == 0, "convert: %s", errb)
	v, raw = show(env)
	clean(".env afterwards", raw)
	must(t, len(v.Changes) == 1 && v.Changes[0].Change.Added == 2 && v.Kind == "env", "record: %s", raw)
	out, _, _ = s.tw("", nil, "view", env, "--changes")
	must(t, strings.Contains(out, "- STRIPE_KEY=••••••••") && strings.Contains(out, "+ STRIPE_KEY=ocluso://"), "--changes: %s", out)
	clean("--changes", out)

	// By another name it is still the same file.
	os.Symlink(filepath.Dir(env), filepath.Join(s.home, "linked"))
	v, _ = show(filepath.Join(s.home, "linked", ".env"))
	must(t, len(v.Changes) == 1, "through a link: %d changes", len(v.Changes))

	// Not a file whose keys can't be found, not a pipe, not for an agent.
	pem := write("id_rsa", key("", 60)+"\n")
	out, errb, code = s.tw("", nil, "view", pem)
	must(t, code != 0 && strings.Contains(errb, "doesn't show it"), "a key file: %s%s", out, errb)
	clean("the refusal", out+errb)
	s.run(s.home, "", s.env(), "mkfifo", filepath.Join(s.home, "pipe.env"))
	_, errb, code = s.tw("", nil, "view", filepath.Join(s.home, "pipe.env"))
	must(t, code != 0 && strings.Contains(errb, "not an ordinary file"), "a pipe: %s", errb)
	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "view", env)
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "an agent: %s", errb)

	for _, k := range keys { // nothing that was kept holds a key
		filepath.Walk(filepath.Join(s.home, ".config", "ocluso", "changes"), func(p string, fi os.FileInfo, _ error) error {
			if b, err := os.ReadFile(p); err == nil {
				must(t, !strings.Contains(string(b), k), "%s holds a key", p)
			}
			return nil
		})
	}
}

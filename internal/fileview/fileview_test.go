package fileview

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func random(r *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alnum[r.Intn(len(alnum))]
	}
	return string(b)
}

// Each § is replaced by several kinds of value; none may be seen after Blank.
var hiding = map[Kind][]string{
	Env: {
		"API_KEY=§", "export API_KEY='§'", `DB_PASS="§"`, "# OLD_TOKEN=§", "PLAIN=§", "SOMETHING = § # note",
		"DATABASE_URL=postgres://app:§@db.example.com/app", "REDIS=redis://:§@cache:6379", "X=https://example.com/hook?sig=§",
		"PEM=\"-----BEGIN PRIVATE KEY-----\n§\n-----END PRIVATE KEY-----\"", "MULTI=\"one\n§\nthree\"", "BROKEN=\"§\n§", "A: §", "§", "X=\"a\"§", "X='a' §", "X=a § b",
		"LIST=chrome,§", "LIST=§,chrome", `J='["chrome","§"]'`, `J='{"a":{"b":"§"}}'`, `J='{"password":"§","x":1}'`, `J='["password","§"]'`, `J="{\\"token\\":\\"§\\"}"`, `J='{"a": "§'`,
	},
	Shell: {
		"export GITHUB_TOKEN=§", "GITHUB_TOKEN=\"§\" gh pr list", "alias d='STRIPE_SECRET=§ deploy'", "curl -H 'Authorization: Bearer §' https://x.example", "#export OPENAI_API_KEY=§",
		"set -gx MY_TOKEN §", "set -x DB_PASSWORD \"§\"", "mysql --password=§", "tool --api-key §", "curl -u me:§ https://x.example", "git clone https://me:§@github.com/a/b", "export dbPassword=§", "k=$(tool --api-key §)", "`tool --token §`", "x;tool --token=§", "TOKEN=abc\"§\"", "TOKEN=\"a\"'§'b", "TOKEN='§",
	},
	Config: {
		`{"mcpServers":{"a":{"command":"npx","env":{"ANYTHING":"§"}}}}`, "{\n \"env\": {\n  \"PLAIN\": \"§\",\n  \"B\": \"c\"\n }\n}", `{"headers":{"X-Custom":"§"}}`, `{"headers":["X-Custom: §"]}`,
		`{"args":["--api-key","§"]}`, "{\"args\":[\n  \"--token\",\n  \"§\"\n]}", `{"args":["--token=§"]}`, `{"apiKey":"§"}`, `{"x":1, "password": "§"}`, `{"url":"https://x.example/mcp?api_key=§"}`, `{"url":"https://u:§@x.example/"}`,
		"[mcp_servers.a.env]\nPLAIN = \"§\"\nB = '§'", "[mcp_servers.a]\nenv = { PLAIN = \"§\", B = \"x\" }", "[a]\nbearer_token = \"§\"", "[a]\nargs = [\"--key\", \"§\"]", "# api_key = \"§\"", "[a.http_headers]\n\"X-Y\" = \"§\"", "[a]\npassword = \"\"\"\n§\n\"\"\"",
		"extensions:\n  a:\n    envs:\n      PLAIN: §\n      B: \"§\"\n    cmd: npx", "password: §", "- token: §", "env:\n  - PLAIN=§\n  - B=c", "//registry.npmjs.org/:_authToken=§", "_password = §", `// "token": "§"`, "slack: https://hooks.slack.com/services/§/§",
		`api_keys = ["a", "§"]`, "{\"tokens\": [\n  \"§\"\n]}", "tokens:\n  - §\n  - b\nname: x", "credentials:\n  user: me\n  other: §", "password: |\n  §\nname: x", "env:\n  - §", "headers = [§, b]",
		"[a.env]\nJ = '[{\"name\":\"mail\",\"key\":\"§\"}]'", "[a.env]\nJ = '[{\"name\":\"mail\",\"id\":\"§\"}]'", "[a.env]\nJ = \"a,§\"", "[a.env]\nJ = '{\"§\":1}'", "env:\n  A: chrome,§",
		`{"authorization":"Basic §"}`, `{"mcpServers":{"a":{"env":{"A":"b","C":"§`,
	},
}

func TestBlankHides(t *testing.T) {
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	values := []func() string{
		func() string { return random(r, 40) },
		func() string { return "sk-ant-api03-" + random(r, 60) },
		func() string { return "ghp_" + random(r, 36) },
		func() string { return fmt.Sprintf("%016x%016x", r.Uint64(), r.Uint64()) },
		func() string { return "Tr0ub4dor" + random(r, 3) },
		func() string { return "correcthorse" + random(r, 4) },
	}
	for kind, forms := range hiding {
		for _, form := range forms {
			for i := 0; i < 60; i++ {
				key := values[i%len(values)]()
				src := "# a comment\n" + strings.ReplaceAll(form, "§", key) + "\nafter = true\n"
				if !strings.Contains(src, key) {
					t.Fatalf("test is wrong: %q", form)
				}
				got := Blank(kind, src, nil)
				if strings.Contains(got, key) || strings.Contains(got, key[len(key)/2:]) {
					t.Errorf("%s: %q shows a %d-letter value:\n%s", kind, form, len(key), strings.ReplaceAll(got, key, "<<SHOWN>>"))
					break
				}
				if strings.Count(got, "\n") != strings.Count(src, "\n") {
					t.Errorf("%s: %q changed the number of lines", kind, form)
					break
				}
			}
		}
	}
}

func TestBlankShows(t *testing.T) {
	for kind, lines := range map[Kind][]string{
		Env:   {"PORT=3000", "DEBUG=true", "NODE_ENV=production", "API_KEY=ocluso://API_KEY", "HOST=localhost:8080", "# a comment about keys", "", "URL=https://api.example.com/v1", "DIR=/usr/local/bin", "B=$A", "BROWSERS=chrome,firefox", "X=a, b, c", "MODE=\"dark blue\""},
		Shell: {"export PATH=\"$HOME/bin:$PATH\"", "alias ll='ls -la'", "plugins=(git docker)", "source ~/.config/ocluso/shell/init.sh", "export EDITOR=vim", "if [ -f ~/.fzf.zsh ]; then source ~/.fzf.zsh; fi", "export GITHUB_TOKEN=\"$X\"", "export GH_TOKEN=${OTHER}"},
		Config: {`tokens = ["GITHUB_TOKEN", "STRIPE_KEY", "AWS_S3_KEY"]`, `env = ["LOG_LEVEL"]`, "env = { BACKENDS = \"chrome,iab\" }", "env = { SERVICES = '[{\"name\":\"computer-use\",\"path\":\"/Applications/A.app\",\"on\":true,\"port\":4100}]' }", "permissions:", "  - read", "[mcp_servers.node_repl]", "command = \"node\"", "args = [\"repl.js\"]", "startup_timeout_sec = 120", "model = \"gpt-5-codex\"", `  "command": "npx",`, `  "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me/code"],`,
			`  "env": {"LINEAR_API_KEY": "{{ocluso:LINEAR_API_KEY}}", "LOG_LEVEL": "info"}`, `"max_tokens": 4096,`, `"token_limit": 200000`, "approval_policy = \"on-request\"", "env:", "  LOG_LEVEL: debug", `"url": "https://mcp.linear.app/mcp"`, "args: [mcp-run, --, npx]",
			`"headers": {"Authorization": "Bearer {{ocluso:LINEAR}}"}`, `"headers": {"Authorization": "Bearer ${TOKEN}"}`, `bearer_token_env_var = "GITHUB_TOKEN"`},
	} {
		for _, l := range lines {
			if got := Blank(kind, l+"\n", nil); got != l+"\n" {
				t.Errorf("%s: hid something in %q: %q", kind, l, got)
			}
		}
	}
}

// What is an ordinary word can still be a secret where its place says so.
func TestBlankPlainWords(t *testing.T) {
	for _, src := range []string{
		`J='{"password":"hunter"}'`, `J='["password","hunter"]'`, `J='["--token","hunter"]'`, `J='{"a":[{"secret":"hunter"}]}'`, `J="{\"password\":\"hunter\"}"`, "PASSWORD=hunter,two", "L=password,hunter",
		"L=hunter,able,baker,candy,delta,eagle,fable,giant,habit,ideal,jolly,kiosk", `J='["hunter","able","baker","candy","delta","eagle","fable","giant","habit","ideal","jolly","kiosk"]'`,
	} {
		for _, k := range []Kind{Env, Config} {
			s := src
			if k == Config {
				s = "[a.env]\n" + strings.Replace(src, "=", " = ", 1)
			}
			if got := Blank(k, s+"\n", nil); strings.Contains(got, "hunter") {
				t.Errorf("%s: shown: %s", k, got)
			}
		}
	}
}

func TestBlankKnown(t *testing.T) {
	src := "{\"note\": \"plain words\", \"b\": \"say \\\"hi\\\" now\"}\n"
	got := Blank(Config, src, []string{"plain words", `say "hi" now`})
	if got != "{\"note\": \""+Dots+"\", \"b\": \""+Dots+"\"}\n" {
		t.Fatal(got)
	}
}

// What is hidden is the value: the name beside it says which key it was.
func TestBlankKeepsNames(t *testing.T) {
	key := "sk-proj-" + random(rand.New(rand.NewSource(2)), 48)
	for kind, form := range map[Kind]string{Env: "OPENAI_API_KEY=§ # mine", Shell: "export OPENAI_API_KEY=\"§\"", Config: `  "OPENAI_API_KEY": "§",`} {
		if got, want := Blank(kind, strings.Replace(form, "§", key, 1), nil), strings.Replace(form, "§", Dots, 1); got != want && kind != Env || kind == Env && !strings.HasPrefix(got, "OPENAI_API_KEY="+Dots) {
			t.Errorf("%s: %q, not %q", kind, got, want)
		}
	}
}

// A key can look like a flag inside: "-…Pw…" was taken for --password, and
// the next line for its value.
func TestBlankFlagInsideKey(t *testing.T) {
	key := "sk-proj-lJfuPj9yg5je0vqa5FfNEYSO4c4APwV0Jo85QuL27go4VeF7"
	for _, next := range []string{"STRIPE_KEY=ocluso://STRIPE_KEY", "PORT=3000"} {
		src := "OPENAI_API_KEY=" + key + "\n" + next + "\n"
		if got, want := Blank(Env, src, nil), "OPENAI_API_KEY="+Dots+"\n"+next+"\n"; got != want {
			t.Errorf("%q, not %q", got, want)
		}
	}
}

func TestKindOf(t *testing.T) {
	for p, want := range map[string]Kind{"/a/.env": Env, ".env.local": Env, "prod.env": Env, "~/.zshrc": Shell, "x/config.fish": Shell, ".mcp.json": Config, "config.toml": Config, ".npmrc": Config,
		"id_rsa": "", "key.pem": "", ".netrc": "", "credentials": "", "notes.txt": "", "x.p8": "", "~/.vault-token": ""} {
		if got := KindOf(p); got != want {
			t.Errorf("%s: %q, not %q", p, got, want)
		}
	}
}

func TestDiffAndRecords(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	key := random(r, 40)
	before := "{\n  \"a\": 1,\n  \"env\": {\"K\": \"" + key + "\"},\n  \"z\": 2\n}\n"
	after := "{\n  \"a\": 1,\n  \"env\": {\"K\": \"{{ocluso:K}}\"},\n  \"new\": true,\n  \"z\": 2\n}\n"
	c := Diff(Config, before, after, []string{key})
	var s strings.Builder
	for _, l := range c.Lines {
		fmt.Fprintf(&s, "%s%d,%d %s\n", l.Op, l.Old, l.New, strings.TrimSpace(l.Text))
	}
	want := " 1,1 {\n 2,2 \"a\": 1,\n-3,0 \"env\": {\"K\": \"" + Dots + "\"},\n+0,3 \"env\": {\"K\": \"{{ocluso:K}}\"},\n+0,4 \"new\": true,\n 4,5 \"z\": 2\n 5,6 }\n"
	if s.String() != want || c.Added != 2 || c.Removed != 1 {
		t.Fatalf("got:\n%s\nwant:\n%s", s.String(), want)
	}
	// A key replaced by another is a change, though both show as dots.
	if c := Diff(Env, "A_TOKEN="+key+"\n", "A_TOKEN="+random(r, 40)+"\n", nil); c.Added != 1 || c.Removed != 1 {
		t.Fatalf("%+v", c)
	}

	long := strings.Repeat("x = 1\n", 6000)
	if c := Diff(Config, long, long+"y = 2\n", nil); len(c.Lines) != around+1 || c.Lines[around].New != 6001 {
		t.Fatalf("a long file: %d lines", len(c.Lines))
	}

	dir := filepath.Join(t.TempDir(), "changes")
	at := time.Now()
	for i := 0; i < perFile+5; i++ {
		if err := Save(dir, Record{At: at.Add(time.Duration(i) * time.Second), File: "/a/mcp.json", What: fmt.Sprint(i), Change: c}); err != nil {
			t.Fatal(err)
		}
	}
	Save(dir, Record{At: at, File: "/b/.env", What: "other", Change: c})
	got := Records(dir, "/a/mcp.json")
	if len(got) != perFile || got[0].What != fmt.Sprint(perFile+4) || len(Records(dir, "/b/.env")) != 1 || len(Records(dir, "/c")) != 0 {
		t.Fatalf("%d records, the first %v", len(got), got[0].What)
	}
	names, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, n := range names {
		b, _ := os.ReadFile(n)
		fi, _ := os.Stat(n)
		if strings.Contains(string(b), key) || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: holds the key, or others can read it (%v)", n, fi.Mode())
		}
	}
}

// However a file is cut up, its lines stay as many, and Blank ends.
func FuzzBlank(f *testing.F) {
	for k, forms := range hiding {
		for _, s := range forms {
			f.Add(string(k), s)
		}
	}
	f.Fuzz(func(t *testing.T, k, s string) {
		kind := Kind(k)
		if kind != Env && kind != Shell && kind != Config {
			kind = Config
		}
		if strings.Count(Blank(kind, s, nil), "\n") != strings.Count(strings.ToValidUTF8(s, "\uFFFD"), "\n") {
			t.Fatalf("lines changed: %q", s)
		}
		Diff(kind, s, s+"\nx", nil)
	})
}

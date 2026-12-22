package setup

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/commitcheck"
)

func TestFindKeys(t *testing.T) {
	hit := map[[2]string]string{ // {name, text}: expected keys
		{"GITHUB_TOKEN", "abcd1234efgh5678"}:      "abcd1234efgh5678",
		{"MINIMAX_API_KEY", "abcd1234efgh"}:       "abcd1234efgh",
		{"MYSQL_PASS", "Hunter!hunter"}:           "Hunter!hunter",
		{"AUTH_HEADER", "Bearer qwerty123456789"}: "qwerty123456789",
		{"OPENAPI_MCP_HEADERS", `{"Authorization": "Bearer ntn_1234567890abcdef", "V": "2022-06-28"}`}: "ntn_1234567890abcdef",
		{"DATABASE_URI", "postgresql://u:p4ssw0rd@db.x.io/a"}:                                          "p4ssw0rd",
		{"access-token", "sbp_0123456789abcdef0123"}:                                                   "sbp_0123456789abcdef0123",
		{"", "--password=password1"}:                                                                   "password1",
		{"", "BRAVE_API_KEY=abcd1234efgh"}:                                                             "abcd1234efgh",
		{"", "https://mcp.exa.ai/mcp?exaApiKey=abcd-1234-efgh&x=1"}:                                    "abcd-1234-efgh",
		{"header", "x-api-key: abcd1234efgh"}:                                                          "abcd1234efgh",
		{"", "A=xoxb-1234567890-abcdef B=xapp-1234567890-abcdef srv"}:                                  "xoxb-1234567890-abcdef|xapp-1234567890-abcdef",
	}
	for in, want := range hit {
		var got []string
		for _, f := range findKeys(in[0], in[1]) {
			got = append(got, in[1][f.start:f.end])
		}
		if strings.Join(got, "|") != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
	for _, in := range [][2]string{
		{"PGPASSWORD", "postgres"}, {"SECRETS_BACKEND", "keychain"}, {"TOKEN_STORAGE", "filesystem"}, {"API_KEY_HEADER", "X-Api-Key"},
		{"GOOGLE_APPLICATION_CREDENTIALS", "creds/service1.json"}, {"MAX_TOKENS", "16000000"}, {"TOKEN_PATH", "/a/b/c/d1"}, {"API_KEY", "${env:API_KEY1}"},
		{"API_KEY", "YOUR_API_KEY_1"}, {"API_KEY", "{{ocluso:API_KEY}}"}, {"API_KEY", "xxxxxxxxxxxx"}, {"TOKEN_URL", "https://example.com/x1"},
		{"primary-key", "customer_id1"}, {"key", "certs/server1.key"}, {"no-token", "my-project-dir1"}, {"", "/Users/me/sk-learn-tools-2024/index.js"},
		{"", "@x/task-manager-something-2"}, {"", "postgresql://postgres:postgres@localhost/db"}, {"LOG_LEVEL", "debug-verbose1"},
	} {
		if f := findKeys(in[0], in[1]); len(f) > 0 {
			t.Errorf("not a key: %q -> %q", in, in[1][f[0].start:f[0].end])
		}
	}
}

func TestMoveMCP(t *testing.T) {
	src := `{
    "mcpServers": {
        "a": {
            "command": "npx",   "args": ["-y", "srv", "--api-key=zzzz9999yyyy", "--port", 3000],
            "env": { "npm_config_//r/:_authToken": "abcd\/1234efgh", "AWS_SESSION_TOKEN": "${env:X}", "LOG": "1" }
        },
        "noargs": {"command": "srv", "env": {"A_KEY": "zzzz9999yyyy"}},
        "nullargs": {"command": "srv", "args": null, "env": {"A_KEY": "zzzz9999yyyy"}},
        "remote": {"url": "https://x.dev/mcp", "headers": {"Authorization": "Bearer qwerty123456789"}},
        "line": {"command": "cd /x && npx y", "env": {"API_KEY": "abcd1234efgh5678"}},
        "twice": {"command": "a", "command": "b", "env": {"API_KEY": "abcd1234efgh5678"}},
        "mine": {"command": "/bin/ocluso", "args": ["run", "--token", "GITHUB_TOKEN1", "--", "srv"]}
    },
    "other":   [1,2 , 3]
}
`
	servers, err := scanMCP("f", src)
	if err != nil {
		t.Fatal(err)
	}
	var move []MCPServer
	var keep []string
	tokens := map[string]string{"zzzz9999yyyy": "Z", "abcd/1234efgh": "N"}
	for _, s := range servers {
		if s.Reason == "" {
			move = append(move, s)
		} else {
			keep = append(keep, s.Name)
		}
	}
	if len(move) != 3 || strings.Join(keep, ",") != "remote,line,twice" {
		t.Fatalf("move %d keep %v", len(move), keep)
	}
	out, err := MoveMCP(src, "/bin/ocluso", []string{"mcp-run", "--"}, move, tokens)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer(
		`"command": "npx",   "args": ["-y", "srv", "--api-key=zzzz9999yyyy", "--port", 3000]`, `"command": "/bin/ocluso",   "args": ["mcp-run", "--", "npx", "-y", "srv", "--api-key={{ocluso:Z}}", "--port", 3000]`,
		`"abcd\/1234efgh"`, `"{{ocluso:N}}"`,
		`"noargs": {"command": "srv", "env": {"A_KEY": "zzzz9999yyyy"}}`, `"noargs": {"command": "/bin/ocluso", "args": ["mcp-run", "--", "srv"], "env": {"A_KEY": "{{ocluso:Z}}"}}`,
		`"nullargs": {"command": "srv", "args": null, "env": {"A_KEY": "zzzz9999yyyy"}}`, `"nullargs": {"command": "/bin/ocluso", "args": ["mcp-run", "--", "srv"], "env": {"A_KEY": "{{ocluso:Z}}"}}`,
	).Replace(src)
	if out != want || !json.Valid([]byte(out)) {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
	// A key added later is moved without wrapping the server twice.
	out = strings.Replace(out, `"LOG": "1"`, `"LOG": "1", "B_SECRET": "bbbb2222cccc"`, 1)
	again, _ := scanMCP("f", out)
	out, err = MoveMCP(out, "/other/ocluso", []string{"mcp-run", "--"}, again[:1], map[string]string{"bbbb2222cccc": "B"})
	if err != nil || strings.Count(out, "mcp-run") != 3 || !strings.Contains(out, `"B_SECRET": "{{ocluso:B}}"`) {
		t.Errorf("second move: %v\n%s", err, out)
	}
	if _, err := MoveMCP(strings.Replace(src, "zzzz9999yyyy", "zzzz9999yyy0", 1), "/b", nil, move, tokens); err == nil {
		t.Error("a changed entry must be refused")
	}
	for _, bad := range []string{"{ // c\n}", `{"mcpServers":{},"mcpServers":{}}`} {
		if _, err := scanMCP("f", bad); err == nil {
			t.Errorf("must be reported: %s", bad)
		}
	}
}

// A key is sure only when its value has a known format.
func TestMCPPossible(t *testing.T) {
	lin := "lin_api_" + strings.Repeat("aB3dE5gH7j", 4)
	src := `{"mcpServers":{"a":{"command":"srv","env":{"LINEAR_API_KEY":"` + lin + `","OTHER_API_KEY":"abcd1234efgh5678","DB":"postgresql://u:p4ssw0rd@db.x.io/a"}}}}`
	servers, err := scanMCP("f", src)
	if err != nil || len(servers) != 1 {
		t.Fatal(servers, err)
	}
	got := map[string]string{}
	for _, k := range servers[0].Keys {
		got[k.Name] = k.Possible
	}
	if len(got) != 3 || got["LINEAR_API_KEY"] != "" || got["OTHER_API_KEY"] != commitcheck.ByName || got["DB_password"] != commitcheck.InAddress {
		t.Fatalf("%v", got)
	}
}

package setup

import (
	"strings"
	"testing"
)

func TestMCPLines(t *testing.T) {
	toml := "model = \"x\"\n\n[mcp_servers.a]\ncommand = \"a\"\n\n[mcp_servers.a.env]\nK = \"v\"\n\n# about b\n[mcp_servers.\"b c\"]\ncommand = \"b\"\n[other]\nx = 1\n"
	claude := "{\n  \"projects\": {\n    \"/p\": {\n      \"mcpServers\": {\n        \"a\": {\n          \"command\": \"in-p\"\n        }\n      }\n    }\n  },\n  \"mcpServers\": {\n    \"a\": {\"command\": \"mine\"},\n    \"z\": {}\n  }\n}\n"
	for _, c := range []struct{ path, src, name, folder, first, last string }{
		{"config.toml", toml, "a", "", "[mcp_servers.a]", "K = \"v\""},
		{"config.toml", toml, "b c", "", "[mcp_servers.\"b c\"]", "command = \"b\""},
		{"config.toml", toml, "nope", "", "", ""},
		{"/h/.claude.json", claude, "a", "", "\"a\": {\"command\": \"mine\"},", "\"a\": {\"command\": \"mine\"},"},
		{"/h/.claude.json", claude, "a", "/p", "\"a\": {", "}"},
		{"/h/.claude.json", claude, "z", "/p", "", ""},
		{"settings.jsonc", "{\n // mine\n \"context_servers\": {\n  \"q\": {\n   \"x\": 1, // y\n  },\n },\n}\n", "q", "", "\"q\": {", "},"},
		{"opencode.json", "{\n\"mcp\": {\n\"servers\": {\n\"o\": {\n}\n}\n}\n}\n", "o", "", "\"o\": {", "}"},
		{"config.yaml", "a: 1\nextensions:\n  dev:\n    cmd: x\n    envs:\n      A: b\n  next:\n    cmd: y\n", "dev", "", "dev:", "A: b"},
		{"x.json", "{ broken", "a", "", "", ""},
	} {
		from, to, ok := MCPLines(c.path, c.src, c.name, c.folder)
		if ok != (c.first != "") {
			t.Errorf("%s %s: found %v", c.path, c.name, ok)
			continue
		}
		if !ok {
			continue
		}
		ls := strings.Split(c.src, "\n")
		if strings.TrimSpace(ls[from-1]) != c.first || strings.TrimSpace(ls[to-1]) != c.last {
			t.Errorf("%s %s: lines %d-%d, %q to %q", c.path, c.name, from, to, ls[from-1], ls[to-1])
		}
	}
}

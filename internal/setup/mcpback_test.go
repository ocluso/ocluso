package setup

import (
	"strings"
	"testing"
)

func TestPutBackMCP(t *testing.T) {
	launch := []string{"mcp-run", "--home=/h", "--"}
	const key, odd = "tok_Qm4zR7tLw2vB8nC5pD3kX9sH6", `a"b\c<&`
	for _, c := range []struct{ src, want string }{
		{`{"mcpServers": {"a": {"command": "npx", "args": ["-y", "srv", "--api-key", "KEY"], "env": {"X_TOKEN": "KEY", "MODE": "1"}}, "b": {"command": "y"}}}`, ""},
		{"{\n  \"projects\": {\"/p\": {\"mcpServers\": {\n    \"a\": {\n      \"command\": \"srv\",\n      \"args\": [\n        \"--\",\n        7\n      ],\n      \"env\": {\"API_KEY\": \"KEY\"}\n    }}}}\n}\n", ""},
		{`{"mcpServers": {"a": {"command": "srv", "args": [], "env": {"API_KEY": "KEY"}}}}`, ""},
		// Without a list of arguments before, there is an empty one now.
		{`{"mcpServers": {"a": {"command": "srv", "env": {"API_KEY": "KEY"}}}}`, `{"mcpServers": {"a": {"command": "srv", "args": [], "env": {"API_KEY": "KEY"}}}}`},
	} {
		in := func(s string) string { return strings.ReplaceAll(s, `"KEY"`, quoteJSON(key)) }
		src := in(c.src)
		found, err := scanMCP("f", src)
		if err != nil || len(found) != 1 {
			t.Fatalf("%v %v", found, err)
		}
		moved, err := MoveMCP(src, "/bin/ocluso", launch, found, map[string]string{key: "K"})
		if err != nil || strings.Contains(moved, key) {
			t.Fatalf("%v %s", err, moved)
		}
		back, err := WrappedServers("f", moved)
		if err != nil || len(back) != 1 || back[0].Name != "a" {
			t.Fatalf("%v %v", back, err)
		}
		if ls := Launches(moved, back...); len(ls) != 1 || strings.Join(PlaceholdersOf(ls[0].Argv, ls[0].Env), " ") != "K" {
			t.Errorf("placeholders: %v", ls)
		}
		want := src
		if c.want != "" {
			want = in(c.want)
		}
		if got, err := PutBackMCP(moved, back, map[string]string{"K": key}); err != nil || got != want {
			t.Errorf("%v\n got %s\nwant %s", err, got, want)
		}
		if got, err := PutBackMCP(moved, back, map[string]string{"K": odd}); err != nil || got != strings.ReplaceAll(want, quoteJSON(key), quoteJSON(odd)) {
			t.Errorf("%v\n got %s", err, got) // as JSON writes it, not as it is
		}
		if got, err := PutBackMCP(moved, back, nil); err == nil || got != "" {
			t.Error("written without the key")
		}
		// A placeholder where none belongs must not be left for the app to read.
		if _, err := PutBackMCP(strings.Replace(moved, `"a": {`, `"a": {"cwd": "{{ocluso:K}}", `, 1), back, map[string]string{"K": key}); err == nil {
			t.Error("a placeholder is left")
		}
	}
}

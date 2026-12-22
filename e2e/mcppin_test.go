package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// npxHas makes npx's cache hold a package.
func (s *sandbox) npxHas(name, version string) {
	s.write(filepath.Join(".npm", "_npx", "abc123", "node_modules", name, "package.json"), `{"name":"`+name+`","version":"`+version+`"}`)
}

type pinOut struct {
	Servers []struct {
		Server, File, From, To string
		NeedsApproval          bool `json:"needs_approval"`
	}
	Files []struct {
		File   string
		Change struct{ Added, Removed int }
	}
}

func TestMCPKeysPin(t *testing.T) {
	s := newSandbox(t)
	s.npxHas("@acme/mcp", "0.6.2")
	v := randomToken("", 30) + "1a"
	// Odd layout, and characters that a JSON writer would change.
	src := "{\"mcpServers\" : {\n\t\"github\": {\"args\": [ \"-y\",   \"@acme/mcp@latest\", \"--note\", \"a\\u0026b <c>\"],\n\t \"command\": \"npx\", \"env\": {\"ONE_API_KEY\": \"" + v + "\"}},\n" +
		"  \"flag\": {\"command\": \"npx\", \"args\": [\"-y\", \"--package=@acme/mcp\", \"acme\"]},\n  \"new\": {\"command\": \"npx\", \"args\": [\"@acme/new\"]},\n" +
		"  \"py\": {\"command\": \"uvx\", \"args\": [\"acme-py\"]}, \"local\": {\"command\": \"node\", \"args\": [\"x.js\"]}}}\n\n"
	cfg := s.write(".cursor/mcp.json", src)
	_, errb, code := s.tw("", nil, "mcp-keys", "move", "github", "--yes")
	must(t, code == 0, "move: %s", errb)
	moved := s.read(".cursor/mcp.json")

	_, _, code = s.tw("", []string{"CLAUDECODE=1"}, "mcp-keys", "pin", "github", "--yes")
	must(t, code != 0 && s.read(".cursor/mcp.json") == moved, "an agent changed the file")
	_, errb, code = s.tw("", nil, "mcp-keys", "pin", "github")
	must(t, code != 0 && strings.Contains(errb, "--yes"), "must ask: %s", errb)
	for name, why := range map[string]string{"nope": "no server called", "new": "Write one by hand", "py": "acme-py==1.2.3", "local": "doesn't download"} {
		_, errb, code = s.tw("", nil, "mcp-keys", "pin", name, "--yes")
		must(t, code == 1 && strings.Contains(errb, why), "%s: %d %s", name, code, errb)
	}
	_, _, code = s.tw("", nil, "mcp-keys", "pin", "--yes")
	must(t, code == 64 || code == 2, "without a name: %d", code)

	var o pinOut
	out, errb, code := s.tw("", nil, "mcp-keys", "pin", "github", "--dry-run", "--json")
	must(t, code == 0 && json.Unmarshal([]byte(out), &o) == nil && len(o.Servers) == 1 && len(o.Files) == 1 && s.read(".cursor/mcp.json") == moved, "dry run: %d %s%s", code, out, errb)
	x := o.Servers[0]
	must(t, x.Server == "github" && x.File == cfg && x.From == "@acme/mcp@latest" && x.To == "@acme/mcp@0.6.2" && x.NeedsApproval, "dry run: %+v", x)

	o = pinOut{}
	out, errb, code = s.tw("", nil, "mcp-keys", "pin", "github", "--yes", "--json")
	must(t, code == 0 && json.Unmarshal([]byte(out), &o) == nil && len(o.Servers) == 1 && o.Servers[0].NeedsApproval && len(o.Files) == 1 && o.Files[0].File == cfg, "pin: %d %s%s", code, out, errb)
	must(t, s.read(".cursor/mcp.json") == strings.Replace(moved, `"@acme/mcp@latest"`, `"@acme/mcp@0.6.2"`, 1), "more than one argument changed: %s", s.read(".cursor/mcp.json"))

	// The approval was for the other command.
	var doc struct {
		S map[string]struct {
			Command string
			Args    []string
			Env     map[string]string
		} `json:"mcpServers"`
	}
	json.Unmarshal([]byte(s.read(".cursor/mcp.json")), &doc)
	os.WriteFile(filepath.Join(s.fakebin, "npx"), []byte("#!/bin/sh\necho started \"$2\"\n"), 0o755)
	g := doc.S["github"]
	start := func() (string, string, int) {
		return s.run(s.home, "", s.env("ONE_API_KEY="+g.Env["ONE_API_KEY"]), g.Command, g.Args...)
	}
	_, errb, code = start()
	must(t, code != 0 && strings.Contains(errb, "mcp-keys approve"), "started without approval: %s", errb)
	_, errb, code = s.tw("", nil, "mcp-keys", "approve", "--yes")
	must(t, code == 0, "approve: %s", errb)
	out, errb, _ = start()
	must(t, strings.Contains(out, "started @acme/mcp@0.6.2"), "after approval: %s%s", out, errb)

	// Again: it is exact already.
	out, _, code = s.tw("", nil, "mcp-keys", "pin", "github", "--yes")
	must(t, code == 0 && strings.Contains(out, "already starts an exact version"), "again: %s", out)
	out, _, code = s.tw("", nil, "mcp-keys", "pin", "github", "--yes", "--json")
	must(t, code == 0 && out == `{"files":[],"servers":[]}`+"\n", "again: %s", out)

	// In a flag, in a file of a project, and without a key: nothing to approve.
	other := s.write("proj/.mcp.json", `{"mcpServers": {"flag": {"command": "npx", "args": ["-y", "--package=@acme/mcp", "acme"]}}}`)
	out, errb, code = s.tw("", nil, "mcp-keys", "pin", "flag", "--file", other, "--yes")
	must(t, code == 0 && !strings.Contains(out, "approve") && strings.Contains(s.read("proj/.mcp.json"), `["-y", "--package=@acme/mcp@0.6.2", "acme"]`), "flag: %s%s", out, errb)
	must(t, strings.Contains(s.read(".cursor/mcp.json"), `"--package=@acme/mcp"`), "another file was changed")

	os.Chmod(other, 0o400)
	s.npxHas("@acme/mcp", "0.6.3")
	ro := s.write("ro/.mcp.json", `{"mcpServers": {"flag": {"command": "npx", "args": ["@acme/mcp"]}}}`)
	os.Chmod(ro, 0o400)
	_, errb, code = s.tw("", nil, "mcp-keys", "pin", "flag", "--file", ro, "--yes")
	must(t, code != 0 && strings.Contains(errb, "read-only") && strings.Contains(s.read("ro/.mcp.json"), `["@acme/mcp"]`), "read-only: %s", errb)
	loose := s.write("loose/.mcp.json", "{\"mcpServers\": {\"flag\": {\"command\": \"npx\", \"args\": [\"@acme/mcp\"]}}} // mine\n")
	_, errb, code = s.tw("", nil, "mcp-keys", "pin", "flag", "--file", loose, "--yes")
	must(t, code != 0 && strings.Contains(errb, "not plain JSON"), "comments: %s", errb)
	s.assertNoLeak(v)
}

func TestIntegrationsPackage(t *testing.T) {
	s := newSandbox(t)
	s.npxHas("@acme/mcp", "0.6.2")
	secret := randomToken("ghp_", 36)
	s.write(".cursor/mcp.json", `{"mcpServers": {
"open": {"command": "npx", "args": ["-y", "@acme/mcp"]},
"exact": {"command": "npx", "args": ["-y", "@acme/mcp@0.5.0"]},
"through": {"command": "`+twBin+`", "args": ["mcp-run", "--home=/x", "--", "npx", "-y", "@acme/mcp@^0.6"]},
"hand": {"command": "ocluso", "args": ["run", "-t", "K", "--", "uvx", "acme-py"]},
"address": {"command": "npx", "args": ["-y", "git+https://`+secret+`@example.com/acme/mcp"]},
"local": {"command": "node", "args": ["server.js"]},
"far": {"url": "https://mcp.example.com"}}}`)
	out, errb, code := s.tw("", nil, "integrations", "--json")
	var d struct {
		Servers []struct {
			Server  string
			Package *struct {
				Spec, Pin string
				Pinned    bool
			}
		} `json:"mcp_servers"`
	}
	must(t, code == 0 && json.Unmarshal([]byte(out), &d) == nil && len(d.Servers) == 7, "integrations: %d %s%s", code, out, errb)
	got := map[string]string{}
	for _, x := range d.Servers {
		if x.Package != nil {
			got[x.Server] = x.Package.Spec + "|" + map[bool]string{true: "pinned", false: "open"}[x.Package.Pinned] + "|" + x.Package.Pin
		}
	}
	for name, want := range map[string]string{"open": "@acme/mcp|open|@acme/mcp@0.6.2", "exact": "@acme/mcp@0.5.0|pinned|", "through": "@acme/mcp@^0.6|open|@acme/mcp@0.6.2", "hand": "acme-py|open|", "local": "", "far": ""} {
		must(t, got[name] == want, "%s: got %q, want %q", name, got[name], want)
	}
	must(t, strings.HasSuffix(got["address"], "|open|"), "address: %q", got["address"])
	must(t, strings.Contains(out, `"pinned": false`), "pinned must always be there: %s", out)
	s.assertNoLeakIn(secret)
}

func TestDoctorProgress(t *testing.T) {
	s := newSandbox(t)
	s.tw(randomToken("", 30), nil, "add", "K")
	plain, _, want := s.tw("", nil, "doctor", "--json")
	out, errb, code := s.tw("", nil, "doctor", "--json", "--progress")
	must(t, code == want, "exit code %d, want %d: %s", code, want, errb)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	last := len(lines) - 1
	for i, l := range lines[:last] {
		var p struct {
			Done, Of int
			Title    string
		}
		must(t, json.Unmarshal([]byte(l), &p) == nil && p.Done == i && p.Of == last && p.Title != "" && strings.HasPrefix(l, `{"done":`), "line %d of %d: %s", i, last, l)
	}
	var a, b any
	must(t, json.Unmarshal([]byte(plain), &a) == nil && json.Unmarshal([]byte(lines[last]), &b) == nil, "last line: %s", lines[last])
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	must(t, last > 10 && string(x) == string(y), "the result differs:\n%s\n%s", x, y)
	must(t, strings.HasPrefix(plain, "{\n  \"checks\": ["), "plain --json changed: %s", plain)

	_, errb, code = s.tw("", nil, "doctor", "--progress")
	must(t, code != 0 && strings.Contains(errb, "--json"), "without --json: %d %s", code, errb)

	s.write(".config/ocluso/tokens.json", "{broken")
	out, _, code = s.tw("", nil, "doctor", "--json", "--progress")
	must(t, code == 2 && strings.Contains(out, "it can't be read") && strings.Contains(out, `{"done":0,"of":8,`), "a damaged list: %d %s", code, out)
}

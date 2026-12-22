package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An AI tool ocluso doesn't know counts as you. The trace says what started a
// command, and once the tool is named, what is off-limits to agents is so for it.
func TestNameAnAITool(t *testing.T) {
	s := newSandbox(t)
	v := randomToken("ghp_", 36)
	_, errb, code := s.tw(v, nil, "add", "SECRET_KEY", "--no-agents")
	must(t, code == 0, "add: %s", errb)
	tool := filepath.Join(s.home, "bin", "newagent")
	os.MkdirAll(filepath.Dir(tool), 0o755)
	os.WriteFile(tool, []byte("#!/bin/sh\n"+twBin+" run -t SECRET_KEY -- true\necho done $?\n"), 0o755)
	out, _, _ := s.run(s.home, "", s.env(), tool)
	must(t, strings.Contains(out, "done 0"), "unknown, so it counts as a person: %s", out)

	var log struct {
		Entries []struct{ Ref, Event, Actor string }
	}
	out, _, _ = s.tw("", nil, "log", "--json", "--event", "access")
	must(t, json.Unmarshal([]byte(out), &log) == nil && len(log.Entries) == 1 && log.Entries[0].Actor == "human", "log: %s", out)
	out, _, _ = s.tw("", nil, "log", "--trace", log.Entries[0].Ref)
	must(t, strings.Contains(out, "started by newagent") && strings.Contains(out, "ocluso agents add newagent"), "trace: %s", out)
	var tr struct {
		Started []string `json:"started_by"`
		Unknown string
	}
	out, _, _ = s.tw("", nil, "log", "--trace", log.Entries[0].Ref, "--json")
	must(t, json.Unmarshal([]byte(out), &tr) == nil && tr.Unknown == "newagent" && len(tr.Started) > 0 && tr.Started[0] == "newagent", "trace --json: %s", out)

	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "agents", "add", "newagent")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "an agent: %s", errb)
	for _, bad := range []string{"zsh", "Terminal", "node", "npm"} {
		_, errb, code = s.tw("", nil, "agents", "add", bad)
		must(t, code != 0, "%s was marked: %s", bad, errb)
	}
	out, errb, code = s.tw("", nil, "agents", "add", tool)
	must(t, code == 0 && strings.Contains(out, "newagent"), "add: %s %s", out, errb)
	// Whoever runs the tests may be an agent too: the nearest one counts.
	var env []string
	for _, kv := range s.env() {
		if !strings.HasPrefix(kv, "OCLUSO_TEST_IGNORE_PARENTS=") {
			env = append(env, kv)
		}
	}
	out, errb, _ = s.run(s.home, "", env, tool)
	must(t, !strings.Contains(out, "done 0") && strings.Contains(errb, "off-limits to AI agents"), "named, and it still got the key: %s %s", out, errb)
	out, _, _ = s.tw("", nil, "log", "--json", "--event", "denied")
	must(t, strings.Contains(out, `"actor": "newagent"`), "log after: %s", out)
	out, _, _ = s.tw("", nil, "agents")
	must(t, strings.Contains(out, "newagent"), "list: %s", out)

	// A name in the shared variable is enough by itself, and can't take another's place.
	_, errb, code = s.tw("", []string{"AI_AGENT=brand-new"}, "run", "-t", "SECRET_KEY", "--", "true")
	must(t, code != 0 && strings.Contains(errb, "off-limits to AI agents"), "AI_AGENT: %s", errb)
	_, errb, code = s.tw("", nil, "agents", "remove", "newagent")
	must(t, code == 0, "remove: %s", errb)
	s.assertNoLeak(v)
}

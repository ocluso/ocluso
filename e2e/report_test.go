package e2e

import (
	"strings"
	"testing"
)

func TestReport(t *testing.T) {
	s := newSandbox(t)
	out, errb, code := s.run(s.home, "", s.env(), twBin, "report")
	must(t, code == 0 && strings.Contains(out, "No keys found in plain text"), "clean: %s %s", out, errb)

	gh, st, mcp, npm := randomToken("ghp_", 35)+"1", randomToken("sk_"+"test_", 30)+"2", randomToken("zz", 34)+"3", randomToken("np", 34)+"4"
	s.put(".bashrc", "export GITHUB_TOKEN="+gh+"\n")
	s.put(".bash_history", "ls\ncurl -H 'Authorization: Bearer "+gh+"' x\n")
	s.put(".cursor/mcp.json", `{"mcpServers":{"linear":{"command":"x","env":{"LINEAR_API_KEY":"`+mcp+`"}}}}`)
	s.put(".npmrc", "//r/:_authToken="+npm+"\n//q/:_authToken=${NPM_TOKEN}\n")
	s.put("app/.env", "PORT=3000\nSTRIPE_KEY="+st+"\n")
	before := text(s.home + "/.bashrc")
	out, errb, code = s.run(s.home+"/app", "", s.env("GITHUB_TOKEN="+gh), twBin, "report")
	t.Log(out)
	must(t, code == 0 && strings.HasPrefix(out, "2 keys in plain text, in 4 places"), "the same key counts once: %s %s", out, errb)
	// A value with no known format is a possible key, apart and not counted.
	must(t, strings.Contains(out, "\nPossible keys: 2 (not counted)\n") && strings.Contains(out, "STRIPE_KEY (random, no known format)") &&
		strings.Contains(out, "linear: LINEAR_API_KEY (random, no known format)") && !strings.Contains(out, "MCP server settings"), "possible: %s", out)
	js, _, _ := s.run(s.home+"/app", "", s.env("GITHUB_TOKEN="+gh), twBin, "report", "--json")
	share, _, _ := s.run(s.home+"/app", "", s.env("GITHUB_TOKEN="+gh), twBin, "report", "--share")
	must(t, strings.Contains(js, `"total":2`) && strings.Contains(js, `"possible_keys":2`) && strings.Contains(js, `{"place":"env_files","where":"~/app/.env","names":["STRIPE_KEY"],"keys":1,"why":"random, no known format"}`) &&
		strings.HasPrefix(share, "2 API keys") && !strings.Contains(share, "GITHUB_TOKEN"), "%s %s", js, share)
	for _, v := range []string{gh, st, mcp, npm} {
		must(t, !strings.Contains(out+errb+js+share, v), "printed a value")
	}
	must(t, text(s.home+"/.bashrc") == before, "changed a file")
	_, _, code = s.run(s.home, "", s.env("CLAUDECODE=1"), twBin, "report")
	must(t, code != 0, "agents may not ask")
}

// Keys that no export sets are still keys.
func TestReportFindsKeysInFunctions(t *testing.T) {
	s := newSandbox(t)
	a, b, c := randomToken("ghp_", 35)+"1", randomToken("glpat"+"-", 20)+"2", randomToken("ghp_", 35)+"3"
	s.put(".bashrc", "deploy() { GITHUB_TOKEN="+a+" ./deploy; }\nalias gl=\"GITLAB_TOKEN="+b+" glab\"\ncurl -H 'Authorization: Bearer "+c+"' x\n")
	out, errb, code := s.run(s.home, "", s.env(), twBin, "report")
	must(t, code == 0 && strings.HasPrefix(out, "3 keys in plain text"), "report: %s %s", out, errb)
	out += startYes(t, s, s.home)
	must(t, strings.Contains(out, "~/.bashrc:1, inside a function"), "start: %s", out)
	for _, v := range []string{a, b, c} {
		must(t, strings.Contains(text(s.home+"/.bashrc"), v) && !strings.Contains(out, v), "moved or shown")
	}
}

// A key that only its name says is one is listed apart, and not counted,
// until ocluso knows its value.
func TestReportPossibleKeys(t *testing.T) {
	s := newSandbox(t)
	v := randomToken("", 32)
	s.put(".zshrc", "export INTERNAL_API_KEY="+v+"\n")
	out, errb, code := s.run(s.home, "", s.env(), twBin, "report")
	must(t, code == 0 && strings.HasPrefix(out, "No sure keys found in plain text.\n") && strings.Contains(out, "Possible keys: 1 (not counted)") &&
		strings.Contains(out, "~/.zshrc                     INTERNAL_API_KEY (random, no known format)") && !strings.Contains(out, "Shell files"), "possible: %s %s", out, errb)
	out, _, _ = s.run("/", "", s.env(), twBin, "report", "--summary")
	must(t, strings.HasPrefix(out, "plain-text keys: 0,") && strings.Contains(out, "possible keys (not counted): 1"), "summary: %s", out)

	s.tw(v, nil, "add", "INTERNAL_API_KEY")
	out, errb, code = s.run(s.home, "", s.env(), twBin, "report")
	must(t, code == 0 && strings.HasPrefix(out, "1 key in plain text, in 1 place") && strings.Contains(out, "Shell files: 1") && !strings.Contains(out, "Possible keys"), "stored: %s %s", out, errb)
	must(t, !strings.Contains(out+errb, v), "printed a value")
}

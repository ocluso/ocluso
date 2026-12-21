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
	must(t, code == 0 && strings.HasPrefix(out, "4 keys in plain text, in 6 places"), "the same key counts once: %s %s", out, errb)
	js, _, _ := s.run(s.home+"/app", "", s.env("GITHUB_TOKEN="+gh), twBin, "report", "--json")
	share, _, _ := s.run(s.home+"/app", "", s.env("GITHUB_TOKEN="+gh), twBin, "report", "--share")
	must(t, strings.Contains(js, `"total":4`) && strings.HasPrefix(share, "4 API keys") && !strings.Contains(share, "GITHUB_TOKEN"), "%s %s", js, share)
	for _, v := range []string{gh, st, mcp, npm} {
		must(t, !strings.Contains(out+errb+js+share, v), "printed a value")
	}
	must(t, text(s.home+"/.bashrc") == before, "changed a file")
	_, _, code = s.run(s.home, "", s.env("CLAUDECODE=1"), twBin, "report")
	must(t, code != 0, "agents may not ask")
}

// A project's own MCP settings are read too, as `integrations` reads them.
func TestReportProjectMCP(t *testing.T) {
	s := newSandbox(t)
	key := randomToken("ghp_", 35) + "1"
	s.put("app/.mcp.json", `{"mcpServers":{"github":{"command":"npx","args":["-y","x"],"env":{"GITHUB_PERSONAL_ACCESS_TOKEN":"`+key+`"}}}}`)
	out, errb, code := s.run(s.home+"/app", "", s.env(), twBin, "report")
	must(t, code == 0 && strings.HasPrefix(out, "1 key in plain text") && strings.Contains(out, ".mcp.json"), "a project's .mcp.json: %s %s", out, errb)
	js, _, _ := s.run(s.home+"/app", "", s.env(), twBin, "report", "--json")
	must(t, strings.Contains(js, `"total":1`) && !strings.Contains(out+js, key), "%s", js)
	// The same file is not counted twice when the user's own settings name it.
	out, _, _ = s.run(s.home, "", s.env(), twBin, "report")
	must(t, !strings.Contains(out, "2 keys"), "counted twice: %s", out)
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

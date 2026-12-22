package e2e

import (
	"os"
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

// Everything small in ~/.aws, and temporary keys apart, by profile.
func TestReportAWSFiles(t *testing.T) {
	s := newSandbox(t)
	id := func(p string) string { return p + strings.ToUpper(randomToken("", 16)) }
	a, b, tmp, bare := randomToken("zz", 38), randomToken("zz", 38), randomToken("zz", 38), randomToken("zz", 38)
	s.put(".aws/credentials", "[default]\naws_access_key_id = "+id("AKIA")+"\naws_secret_access_key = "+a+"\n[prod]\naws_access_key_id = "+id("AKIA")+"\naws_secret_access_key = "+b+
		"\n[work]\naws_access_key_id = "+id("ASIA")+"\naws_secret_access_key = "+tmp+"\naws_session_token = "+randomToken("zz", 120)+"\n")
	old := s.put(".aws/old_secret", bare+"\n")
	os.Chmod(old, 0o644)
	s.put(".aws/old_id", id("AKIA")+"\n")
	out, errb, code := s.run(s.home, "", s.env(), twBin, "report")
	t.Log(out)
	must(t, code == 0 && strings.HasPrefix(out, "3 keys in plain text, in 1 place"), "temporary keys count apart: %s %s", out, errb)
	must(t, strings.Contains(out, "AWS keys in ~/.aws: 3\n  ~/.aws/credentials           profiles default, prod\n    Fix: ocluso logins move aws\n"), "by profile: %s", out)
	must(t, strings.Contains(out, "~/.aws/old_secret            AWS secret key, alone in its file\n    Other users of this computer can read it. Keep them out: chmod 600 ~/.aws/old_secret\n"), "bare file: %s", out)
	must(t, strings.Contains(out, "Temporary AWS keys, which end by themselves: 1\n  ~/.aws/credentials           profile work\n"), "temporary: %s", out)
	js, _, _ := s.run(s.home, "", s.env(), twBin, "report", "--json")
	must(t, strings.Contains(js, `"fix_command":"rm ~/.aws/old_secret"`) && strings.Contains(js, `"fix_command":"ocluso logins move aws"`), "fix_command: %s", js)
	sum, _, _ := s.run(s.home, "", s.env(), twBin, "report", "--summary", "--json")
	must(t, strings.Contains(js, `"total":3`) && strings.Contains(js, `"id":"aws_temporary"`) && strings.Contains(js, `"temporary":true`) && strings.Contains(js, `"others_can_read":true`), "json: %s", js)
	must(t, strings.Contains(sum, `"plain_text_keys":3`) && strings.Contains(sum, `"aws_temporary":1`) && !strings.Contains(sum, "old_secret"), "summary: %s", sum)
	for _, v := range []string{a, b, tmp, bare} {
		must(t, !strings.Contains(out+errb+js+sum, v), "printed a value")
	}

	// ocluso's own decoy is no key, and its profile is not named.
	_, errb, code = s.tw("", nil, "decoy", "plant", "aws", "--yes")
	must(t, code == 0 && strings.Contains(s.read(".aws/credentials"), "[prod-admin-old]"), "plant: %s", errb)
	out, _, _ = s.run(s.home, "", s.env(), twBin, "report")
	must(t, strings.HasPrefix(out, "3 keys in plain text") && !strings.Contains(out, "prod-admin-old"), "decoy: %s", out)
}

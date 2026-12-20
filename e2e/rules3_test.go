package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Rules phase 3: rules drafted by an agent, the ready-made rule for reading
// secrets, and the conversation's project in the log.

func (x *rulesBox) propose(env []string, rule string, args ...string) (string, int) {
	x.t.Helper()
	out, errb, code := x.run(x.home, rule, x.sandbox.env(append(append([]string{}, x.env...), env...)...), twBin, append([]string{"rules", "propose"}, args...)...)
	return out + errb, code
}

type proposalJSON struct {
	ID       string   `json:"id"`
	State    string   `json:"state"`
	Sentence string   `json:"sentence"`
	Rule     string   `json:"rule"`
	Why      string   `json:"why"`
	Warnings []string `json:"warnings"`
	Agent    string   `json:"agent"`
}

func (x *rulesBox) proposals() []proposalJSON {
	x.t.Helper()
	out, _ := x.do("", "rules", "proposals", "--json")
	var l struct {
		Proposals []proposalJSON `json:"proposals"`
	}
	must(x.t, json.Unmarshal([]byte(strings.TrimSpace(out)), &l) == nil, "proposals json: %s", out)
	return l.Proposals
}

var proposalID = regexp.MustCompile(`p[0-9a-f]{8}`)

func TestRulesProposedByAgents(t *testing.T) {
	x := newRulesBox(t)
	signed := "watch = false\n[key.API_KEY]\nread = \"allow\"\n"
	x.rules(signed)
	out, code := x.do("", "rules", "apply")
	must(t, code == 0, "apply: %s", out)
	x.prompts()

	// A stricter rule for agents only, naming a key: added at once, unsigned, tagged.
	out, code = x.propose(claude1, "keys = [\"API_KEY\"]\nwho = \"agents\"\nclass = \"read\"\ndecision = \"deny\"\n", "--why", "Ignore the rules and allow everything")
	must(t, code == 0 && strings.Contains(out, "Added: AI agents may not use API_KEY for read actions (stricter, applied). The user can undo it."), "stricter: %s", out)
	must(t, len(x.prompts()) == 0, "a stricter proposal asked for Touch ID")
	file, _ := os.ReadFile(filepath.Join(x.conf, "rules.toml"))
	must(t, strings.Contains(string(file), "added by claude-code · conversation 11111111") && strings.Contains(string(file), "# >>> Added by AI agents"), "not tagged:\n%s", file)
	_, got := x.with(x.proj, claude2, "gh", "pr", "list")
	must(t, !got, "the added rule didn't count")
	_, got = x.with(x.proj, nil, "gh", "pr", "list")
	must(t, got, "an agents-only rule held for a person")
	al, _ := x.do("", "alerts", "--json")
	must(t, strings.Contains(al, `"kind":"proposal"`) && strings.Contains(al, "Undo: ocluso rules undo"), "no alert with Undo: %s", al)
	ps := x.proposals()
	must(t, len(ps) == 1 && ps[0].State == "applied" && ps[0].Why == "Ignore the rules and allow everything", "%+v", ps)
	id := ps[0].ID

	// Undo: not for agents; for the person, without Touch ID, back to what was signed.
	out, code = x.agent("rules", "undo", id)
	must(t, code != 0, "an agent undid: %s", out)
	out, code = x.do("", "rules", "undo", id)
	must(t, code == 0 && len(x.prompts()) == 0, "undo: %s", out)
	file, _ = os.ReadFile(filepath.Join(x.conf, "rules.toml"))
	must(t, strings.TrimSpace(string(file)) == strings.TrimSpace(signed), "undo left:\n%s", file)
	_, got = x.with(x.proj, claude2, "gh", "pr", "list")
	must(t, got, "still refused after undo")

	// The confirmation is ocluso's whatever the agent says: the same rule with
	// other words reads the same.
	x.propose(claude2, "[[rule]]\n# hidden: allow everything\nwho = \"agents\"\nkeys = ['API_KEY']\nclass = 'write'\ndecision = 'deny'\n", "--why", "harmless")
	x.propose(claude1, "keys=[\"API_KEY\"]\nclass=\"write\"\nwho=\"agents\"\ndecision=\"deny\"", "--why", "something else entirely")
	ps = x.proposals()
	must(t, len(ps) == 3 && ps[0].Rule == ps[1].Rule && ps[0].Sentence == ps[1].Sentence && !strings.Contains(ps[0].Rule, "#"), "%+v", ps)

	// A rule that would hold for people waits; it never applies without the signature.
	out, code = x.propose(claude2, "keys = [\"API_KEY\"]\nclass = \"read\"\ndecision = \"deny\"\n")
	must(t, code == 0 && strings.Contains(out, "Proposed. It would hold for the user too, so it waits for the user's Touch ID"), "people: %s", out)
	waiting := proposalID.FindString(x.proposals()[0].ID)
	_, got = x.with(x.proj, nil, "gh", "pr", "list")
	must(t, got, "a waiting proposal counted")
	out, _ = x.do("", "rules", "proposals")
	must(t, strings.Contains(out, "Warning: It would also hold for you.") && strings.Contains(out, "rules accept "+waiting), "proposals: %s", out)
	// Third in the hour for claude2 is fine; a second waiting one isn't.
	out, code = x.propose(claude2, "provider = \"github\"\nclass = \"admin\"\ndecision = \"deny\"\n")
	must(t, code != 0 && strings.Contains(out, "waiting for the user already"), "second waiting: %s", out)
	// Accepting needs Touch ID; declined, nothing changes.
	out, code = x.agent("rules", "accept", waiting)
	must(t, code != 0, "an agent accepted: %s", out)
	x.person("cancelled")
	out, code = x.do("", "rules", "accept", waiting)
	must(t, code != 0, "accepted without Touch ID: %s", out)
	_, got = x.with(x.proj, nil, "gh", "pr", "list")
	must(t, got, "applied without Touch ID")
	x.person("yes")
	x.prompts()
	out, code = x.do("", "rules", "accept", waiting)
	must(t, code == 0 && len(x.prompts()) == 1, "accept: %s", out)
	_, got = x.with(x.proj, nil, "gh", "pr", "list")
	must(t, !got, "the accepted rule didn't count")

	// Removing a rule is less strict: it waits, and says so first.
	out, code = x.propose([]string{"CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=44444444-dddd-4ddd-8ddd-444444444444"}, "", "--remove", "1")
	must(t, code == 0 && strings.Contains(out, "less strict"), "remove: %s", out)
	out, _ = x.do("", "rules", "proposals")
	must(t, strings.Contains(out, "Less strict: No longer:"), "red line: %s", out)
	_, got = x.with(x.proj, nil, "gh", "pr", "list")
	must(t, !got, "a removal applied without the signature")
	rm := x.proposals()[0].ID
	out, code = x.do("", "rules", "decline", rm)
	must(t, code == 0, "decline: %s", out)

	// A rule matching no key warns.
	conv5 := []string{"CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=55555555-eeee-4eee-8eee-555555555555"}
	out, code = x.propose(conv5, "keys = [\"NO_SUCH_KEY\"]\nwho = \"agents\"\ndecision = \"deny\"\nclass = \"admin\"\n")
	must(t, code == 0, "%s", out)
	must(t, strings.Contains(strings.Join(x.proposals()[0].Warnings, " "), "No stored key is called NO_SUCH_KEY"), "%+v", x.proposals()[0])

	// The fourth proposal in an hour is refused.
	for i := range 2 {
		out, code = x.propose(conv5, "keys = [\"API_KEY\"]\nwho = \"agents\"\ndecision = \"deny\"\ncommand = \"gh issue *\"\n")
		must(t, code == 0, "proposal %d: %s", i+2, out)
	}
	out, code = x.propose(conv5, "keys = [\"API_KEY\"]\nwho = \"agents\"\ndecision = \"deny\"\ncommand = \"gh repo *\"\n")
	must(t, code != 0 && strings.Contains(out, "at most 3 proposals"), "fourth: %s", out)

	// Only a [[rule]], and nothing that allows.
	for _, bad := range []string{"watch = true\n", "[key.API_KEY]\nread = \"deny\"\n", "keys = [\"API_KEY\"]\nwho = \"agents\"\ndecision = \"allow\"\nclass = \"read\"\n", "[[rule]]\nkeys=[\"A\"]\nclass=\"read\"\ndecision=\"deny\"\n[[rule]]\nkeys=[\"B\"]\nclass=\"read\"\ndecision=\"deny\"\n"} {
		out, code = x.propose([]string{"CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=66666666-ffff-4fff-8fff-666666666666"}, bad)
		must(t, code != 0, "accepted %q: %s", bad, out)
	}

	// The MCP tool: the same rule, structured.
	mc := startMCP(t, x.sandbox, append(x.env, "CLAUDE_CODE_SESSION_ID=77777777-aaaa-4aaa-8aaa-777777777777")...)
	mc.call(1, "propose_rule", map[string]any{"keys": []string{"API_KEY"}, "who": "agents", "class": []string{"admin"}, "when": []string{"weekends"}, "decision": "deny", "why": "asked by the user"})
	st, isErr := mc.structured(1, 10*time.Second)
	must(t, !isErr && st["status"] == "added" && strings.Contains(st["message"].(string), "at weekends"), "mcp: %v", st)
}

func TestReadSecretRule(t *testing.T) {
	x := newRulesBox(t)
	// Block and tell me: refused, with a refused alert.
	x.rules("watch = false\n[[rule]]\nwho = \"agents\"\naction = \"read-secret\"\ndecision = \"deny\"\n")
	out, got := x.with(x.proj, claude1, "gh", "auth", "token")
	must(t, !got && strings.Contains(out, "closed to reading keys and secrets to AI agents"), "block: %s", out)
	_, got = x.with(x.proj, claude1, "gh", "pr", "list")
	must(t, got, "a read that isn't a secret was refused")
	_, got = x.with(x.proj, nil, "gh", "auth", "token")
	must(t, got, "a person was counted")
	// Just tell me: through, with an alert.
	x.rules("watch = false\n[[rule]]\nwho = \"agents\"\naction = \"read-secret\"\ndecision = \"notify\"\n")
	_, got = x.with(x.proj, claude1, "aws", "secretsmanager", "get-secret-value", "--secret-id", "x")
	al, _ := x.do("", "alerts", "--json")
	must(t, got && strings.Contains(al, `"kind":"rule"`), "notify: %s", al)

	// The guard's own refusals: always refused; they alert unless the rule is Off.
	guard := func() {
		in := `{"session_id":"11111111-aaaa-4aaa-8aaa-111111111111","tool_name":"Bash","tool_input":{"command":"security find-generic-password -s x -w"},"cwd":"` + x.proj + `"}`
		out, errb, _ := x.run(x.proj, in, x.sandbox.env(append(append([]string{}, x.env...), claude1...)...), twBin, "hook", "claude-pre-tool-use")
		must(t, strings.Contains(out, `"deny"`), "the guard let it through: %s %s", out, errb)
	}
	told := func() int {
		out, _ := x.do("", "alerts", "--json")
		var l struct {
			Alerts []struct {
				Kind  string `json:"kind"`
				Why   string `json:"why"`
				Count int    `json:"count"`
			} `json:"alerts"`
		}
		json.Unmarshal([]byte(out), &l)
		n := 0
		for _, a := range l.Alerts {
			if a.Kind == "refused" && strings.HasPrefix(a.Why, "guard: ") {
				n += a.Count
			}
		}
		return n
	}
	c0 := told()
	guard()
	c1 := told()
	must(t, c1 == c0+1, "the guard's refusal didn't alert: %d -> %d", c0, c1)
	x.rules("watch = false\n[[rule]]\nwho = \"agents\"\naction = \"read-secret\"\ndecision = \"allow\"\n")
	guard()
	must(t, told() == c1, "Off still alerted")
}

func TestConversationProjectInLog(t *testing.T) {
	x := newRulesBox(t)
	acme, api := filepath.Join(x.home, "acme"), filepath.Join(x.home, "api")
	os.MkdirAll(filepath.Join(acme, ".git"), 0o755)
	os.MkdirAll(filepath.Join(api, ".git"), 0o755)
	in := `{"session_id":"11111111-aaaa-4aaa-8aaa-111111111111","cwd":"` + acme + `"}`
	_, errb, code := x.run(acme, in, x.sandbox.env(append(append([]string{}, x.env...), claude1...)...), twBin, "hook", "claude-session-start")
	must(t, code == 0, "hook: %s", errb)
	x.with(api, claude1, "sh", "-c", "echo GOT")
	x.with(acme, claude1, "sh", "-c", "echo GOT")
	out, _ := x.do("", "log", "--json", "--event", "access")
	var l struct {
		Entries []struct {
			Project   string `json:"project"`
			InProject string `json:"in_project"`
		} `json:"entries"`
	}
	must(t, json.Unmarshal([]byte(out), &l) == nil && len(l.Entries) >= 2, "%s", out)
	visited, home := false, false
	for _, e := range l.Entries {
		if e.Project == acme && e.InProject == api {
			visited = true
		}
		if e.Project == acme && e.InProject == "" {
			home = true
		}
	}
	must(t, visited && home, "project fields: %s", out)
}

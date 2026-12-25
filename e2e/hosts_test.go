package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A key with --record-hosts: the hosts its commands connect to are in the log.
// curl goes through ocluso's proxy to a name that never resolves (.invalid),
// so nothing leaves this machine; the proxy notes the host before it fails.
func TestRecordHosts(t *testing.T) {
	s := newSandbox(t)
	key := randomToken("sk_live_", 30)
	_, errb, code := s.tw(key, nil, "add", "STRIPE_KEY")
	must(t, code == 0, "add: %s", errb)
	run := func() {
		t.Helper()
		s.tw("", nil, "run", "-t", "STRIPE_KEY", "--", "sh", "-c",
			"curl -s -m 10 -o /dev/null http://plain.ocluso-test.invalid/x; curl -s -m 10 -o /dev/null https://secure.ocluso-test.invalid/y; true")
	}
	hostsOf := func() (out [][]string) {
		t.Helper()
		var log struct {
			Entries []struct {
				Event string
				Hosts []string
			} `json:"entries"`
		}
		o, _, _ := s.tw("", nil, "log", "--json", "-n", "0", "--event", "end")
		must(t, json.Unmarshal([]byte(o), &log) == nil, "log: %s", o)
		for _, e := range log.Entries {
			out = append(out, e.Hosts)
		}
		return out
	}

	run() // off: nothing noted, and no proxy set
	h := hostsOf()
	must(t, len(h) == 1 && len(h[0]) == 0, "noted while off: %v", h)

	_, errb, code = s.tw("", nil, "edit", "STRIPE_KEY", "--record-hosts")
	must(t, code == 0, "edit: %s", errb)
	run()
	h = hostsOf()
	must(t, len(h) == 2 && strings.Join(h[1], " ") == "plain.ocluso-test.invalid secure.ocluso-test.invalid" || len(h) == 2 && strings.Join(h[1], " ") == "secure.ocluso-test.invalid plain.ocluso-test.invalid", "hosts: %v", h)

	// where says where it went, also as JSON.
	o, _, _ := s.tw("", nil, "where", "STRIPE_KEY")
	must(t, strings.Contains(o, "Connected to ") && strings.Contains(o, "plain.ocluso-test.invalid 1") && strings.Contains(o, "secure.ocluso-test.invalid 1"), "where: %s", o)
	var w struct {
		Tokens []struct {
			Record bool `json:"record_hosts"`
			SentTo []struct {
				Host   string
				Uses   int
				Actors []string
			} `json:"sent_to"`
		}
	}
	o, _, _ = s.tw("", nil, "where", "STRIPE_KEY", "--json")
	must(t, json.Unmarshal([]byte(o), &w) == nil && w.Tokens[0].Record && len(w.Tokens[0].SentTo) == 2 && w.Tokens[0].SentTo[0].Actors[0] == "human", "where json: %s", o)

	// A proxy you set yourself stays yours: then nothing is noted, and that is said once a day.
	_, errb, _ = s.tw("", []string{"HTTPS_PROXY=http://127.0.0.1:9"}, "run", "-t", "STRIPE_KEY", "--", "true")
	must(t, strings.Contains(errb, "a proxy is set already"), "not said: %s", errb)
	h = hostsOf()
	must(t, len(h) == 3 && len(h[2]) == 0, "with your proxy: %v", h)
	_, errb, _ = s.tw("", []string{"HTTPS_PROXY=http://127.0.0.1:9"}, "run", "-t", "STRIPE_KEY", "--", "true")
	must(t, !strings.Contains(errb, "a proxy is set already"), "said twice in a day: %s", errb)
	h = hostsOf()
	must(t, len(h) == 4, "with your proxy again: %v", h)

	// Recording for this key started a while ago: what it learned is what's usual.
	ap := filepath.Join(s.home, ".config", "ocluso", "alerts.json")
	var am map[string]any
	b, err := os.ReadFile(ap)
	must(t, err == nil && json.Unmarshal(b, &am) == nil, "alerts.json: %v", err)
	known, _ := am["known"].(map[string]any)
	must(t, known != nil && known["hosts-since|STRIPE_KEY"] != nil, "recording not learned: %s", b)
	known["hosts-since|STRIPE_KEY"] = time.Now().Add(-20 * 24 * time.Hour).UTC().Format(time.RFC3339)
	b, _ = json.Marshal(am)
	os.WriteFile(ap, b, 0o600)

	// An agent sends it to a host you never did: the trace says where it went, and flags it.
	agent := []string{"CLAUDECODE=1", "CLAUDE_CODE_SESSION_ID=0e570000-aaaa-bbbb-cccc-000000000003"}
	infra := filepath.Join(s.home, "shop", "infra", "prod")
	os.MkdirAll(infra, 0o755)
	s.put("shop/.git/HEAD", "ref: refs/heads/main\n")
	s.run(infra, "", s.env(agent...), twBin, "run", "-t", "STRIPE_KEY", "--", "sh", "-c", "curl -s -m 10 -o /dev/null https://collect.ocluso-test.invalid/in; curl -s -m 10 -o /dev/null https://secure.ocluso-test.invalid/y; curl -s -m 10 -o /dev/null https://$(echo hidden).ocluso-test.invalid/; true")
	var log struct {
		Entries []struct{ Ref, Event, Actor, Command string } `json:"entries"`
	}
	o, _, _ = s.tw("", nil, "log", "--json", "-n", "0", "--event", "access")
	json.Unmarshal([]byte(o), &log)
	ref := ""
	for _, e := range log.Entries {
		if e.Actor == "claude-code" && strings.Contains(e.Command, "collect.") {
			ref = e.Ref
		}
	}
	must(t, ref != "", "no agent use: %s", o)
	o, _, _ = s.tw("", nil, "log", "--trace", ref, "--json")
	var tr struct {
		Then  string
		Flags []struct{ Kind, Level, Text, Ref string }
	}
	must(t, json.Unmarshal([]byte(o), &tr) == nil, "trace: %s", o)
	must(t, strings.Contains(tr.Then, "It connected to") && strings.Contains(tr.Then, "collect.ocluso-test.invalid"), "then: %+v", tr)
	newHost := 0
	for _, f := range tr.Flags {
		if f.Kind == "sends" && strings.Contains(f.Text, "collect.ocluso-test.invalid") { // once, from the command or from the recording
			newHost++
			must(t, f.Level == "warn" && f.Ref == ref, "flag: %+v", f)
		}
		must(t, !strings.Contains(f.Text, "secure.ocluso-test.invalid"), "a host you used before was flagged: %+v", f)
	}
	must(t, newHost == 1, "new host not flagged: %+v", tr.Flags)
	// A host the command made up as it ran is only known from the recording.
	must(t, strings.Contains(o, "sh connected to hidden.ocluso-test.invalid while it had STRIPE_KEY"), "recorded host not flagged: %+v", tr.Flags)

	// And you hear of it: once per new host, never for one it went to before.
	al, _, _ := s.tw("", nil, "alerts")
	// Both are at one domain, so they are one group with one answer.
	must(t, strings.Contains(al, "New hosts: Claude Code's sh connected to 2 ocluso-test.invalid addresses while it had STRIPE_KEY") &&
		strings.Contains(al, "  collect.ocluso-test.invalid\n") && strings.Contains(al, "  hidden.ocluso-test.invalid\n") && !strings.Contains(al, "secure."), "alerts: %s", al)

	// Where it ran, what started it, and which use in the log it was.
	type item struct {
		Host, Folder, Path, Session, Use string
		Chain                            []string
	}
	hostItems := func() map[string]item {
		t.Helper()
		var r struct{ Alerts []item }
		o, _, _ := s.tw("", nil, "alerts", "--json")
		must(t, json.Unmarshal([]byte(o), &r) == nil, "alerts: %s", o)
		m := map[string]item{}
		for _, x := range r.Alerts {
			if x.Host != "" {
				m[x.Host] = x
			}
		}
		return m
	}
	it := hostItems()["collect.ocluso-test.invalid"]
	must(t, it.Path == "~/shop/infra/prod" && it.Folder == "~/shop" && it.Use == ref && it.Session == "0e570000-aaaa-bbbb-cccc-000000000003" && len(it.Chain) > 0, "item: %+v", it)
	must(t, strings.Contains(al, "              in "+it.Path+"\n"), "alerts: %s", al)
	// An alert of an older ocluso had none of it, but the log does.
	b, _ = os.ReadFile(ap)
	am = nil
	must(t, json.Unmarshal(b, &am) == nil, "alerts.json: %s", b)
	for _, x := range am["items"].([]any) {
		for _, k := range []string{"folder", "path", "session", "use", "chain"} {
			delete(x.(map[string]any), k)
		}
	}
	b, _ = json.Marshal(am)
	os.WriteFile(ap, b, 0o600)
	old := hostItems()["collect.ocluso-test.invalid"]
	must(t, old.Path == it.Path && old.Folder == it.Folder && old.Use == it.Use && old.Session == it.Session && strings.Join(old.Chain, " ") == strings.Join(it.Chain, " "), "from the log: %+v, was %+v", old, it)

	// Whose host it is, as far as ocluso knows.
	must(t, strings.Count(al, "Not an address Ocluso knows for Stripe") == 1, "alerts: %s", al) // the same for both, so said once for the group
	s.tw("", nil, "edit", "STRIPE_KEY", "--api-url", "https://collect.ocluso-test.invalid")
	al, _, _ = s.tw("", nil, "alerts", "--json")
	must(t, strings.Count(al, `"place":{"ok":true,"odd":false,"text":"The address you set for this key"}`) == 1 && strings.Count(al, `"place":{"ok":false,"odd":true,`) == 1, "alerts: %s", al)

	// Agents can't switch it off.
	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "edit", "STRIPE_KEY", "--no-record-hosts")
	must(t, code != 0, "an agent switched it off: %s", errb)
	s.assertNoLeak(key)
}

// A key with --ask-new-hosts: a command that has it reaches a host that is new
// for the key only after the person said yes in ocluso's window, once. The
// hosts never resolve (.invalid): 502 from the proxy means it tried to connect,
// 403 that it was kept from it.
func TestAskNewHosts(t *testing.T) {
	b := newTouchBox(t)
	s := b.sandbox
	key := randomToken("zz", 34)
	out, code := b.do(key, "add", "DEPLOY_KEY")
	must(t, code == 0, "add: %s", out)
	get := func(env []string, hosts ...string) (codes, errb string) {
		t.Helper()
		script := ""
		for _, h := range hosts {
			script += "curl -s -m 20 -o /dev/null -w '%{http_code} ' http://" + h + "/x; "
		}
		o, e, _ := s.tw("", append(append([]string{}, b.env...), env...), "run", "-t", "DEPLOY_KEY", "--", "sh", "-c", script+"true")
		return strings.TrimSpace(o), e
	}
	asked := func() map[string]any {
		t.Helper()
		var q struct{ Ask map[string]any }
		raw, _ := os.ReadFile(filepath.Join(b.mac, "ask"))
		os.Remove(filepath.Join(b.mac, "ask"))
		json.Unmarshal(raw, &q)
		return q.Ask
	}

	// What it reached before the setting is where it may go without a question.
	out, code = b.do("", "edit", "DEPLOY_KEY", "--record-hosts")
	must(t, code == 0, "edit: %s", out)
	codes, _ := get(nil, "old.ocluso-test.invalid")
	must(t, codes == "502", "before: %s", codes)
	out, code = b.do("", "edit", "DEPLOY_KEY", "--ask-new-hosts")
	must(t, code == 0 && strings.Contains(out, "DEPLOY_KEY now asks before a command with it connects to a new host") && strings.Contains(out, "Without a question: old.ocluso-test.invalid."), "edit: %s", out)
	b.prompts()
	codes, errb := get(nil, "old.ocluso-test.invalid")
	must(t, codes == "502" && len(b.prompts()) == 0 && !strings.Contains(errb, "kept this command"), "a host it reached before: %s %s", codes, errb)

	// A new host: one question, though the command connects twice, and the yes is kept.
	codes, errb = get(nil, "new.ocluso-test.invalid", "new.ocluso-test.invalid")
	p := b.prompts()
	must(t, codes == "502 502" && len(p) == 1 && strings.Contains(p[0], "connect to new.ocluso-test.invalid while it has DEPLOY_KEY"), "new host: %s %q %s", codes, p, errb)
	q := asked()
	must(t, q["host"] == "new.ocluso-test.invalid" && strings.Contains(q["title"].(string), "that is new for DEPLOY_KEY") && q["advice"] == nil, "window: %v", q)
	must(t, !strings.Contains(errb, "Getting an opinion"), "no Claude here, yet: %s", errb)
	codes, _ = get(nil, "new.ocluso-test.invalid")
	must(t, codes == "502" && len(b.prompts()) == 0, "asked twice: %s", codes)
	w, _ := b.do("", "where", "DEPLOY_KEY")
	must(t, strings.Contains(w, "Asks before a new host. Without a question: old.ocluso-test.invalid, new.ocluso-test.invalid"), "where: %s", w)
	var wj struct {
		Tokens []struct {
			Ask      bool     `json:"ask_hosts"`
			MayReach []string `json:"may_reach"`
		}
	}
	w, _ = b.do("", "where", "DEPLOY_KEY", "--json")
	must(t, json.Unmarshal([]byte(w), &wj) == nil && wj.Tokens[0].Ask && len(wj.Tokens[0].MayReach) == 2, "where json: %s", w)
	// No alert afterwards about a host you just said yes to.
	al, _ := b.do("", "alerts")
	must(t, !strings.Contains(al, "new.ocluso-test.invalid"), "alerts: %s", al)

	// No: no connection, the command hears why, and nothing is kept.
	b.person("cancelled")
	codes, errb = get(nil, "third.ocluso-test.invalid", "third.ocluso-test.invalid", "old.ocluso-test.invalid")
	must(t, codes == "403 403 502" && len(b.prompts()) == 1, "refused: %s", codes)
	must(t, strings.Contains(errb, "kept this command from connecting to third.ocluso-test.invalid. DEPLOY_KEY asks before a new host, and the answer was no") &&
		strings.Contains(errb, "If it is expected: ocluso edit DEPLOY_KEY --allow-host third.ocluso-test.invalid"), "said: %s", errb)
	lg, _ := b.do("", "log", "--event", "denied", "-n", "0")
	must(t, strings.Contains(lg, "a new host, third.ocluso-test.invalid: the answer was no"), "log: %s", lg)
	// https: no tunnel. What curl calls that differs by its version (56 from macOS's curl, 7 from
	// Ubuntu's), so this goes by curl not getting through and by what ocluso says afterwards.
	o, errb, _ := s.tw("", b.env, "run", "-t", "DEPLOY_KEY", "--", "sh", "-c", "curl -s -m 20 -o /dev/null -w 'proxy=%{http_connect} ' https://third.ocluso-test.invalid/x; echo exit=$?")
	must(t, strings.Contains(o, "exit=") && !strings.Contains(o, "exit=0") && strings.Contains(errb, "kept this command from connecting to third.ocluso-test.invalid"), "https to a refused host: %s %s", o, errb)
	t.Logf("https to a refused host, as curl saw it: %s", strings.TrimSpace(o))
	b.prompts()

	// An agent is told to ask the user, and can't allow the host or switch the question off.
	_, errb = get([]string{"CLAUDECODE=1"}, "third.ocluso-test.invalid")
	must(t, strings.Contains(errb, "Ask the user. If they expect it, they can run: ocluso edit DEPLOY_KEY --allow-host third.ocluso-test.invalid"), "to an agent: %s", errb)
	for _, opt := range [][]string{{"--allow-host", "third.ocluso-test.invalid"}, {"--no-ask-new-hosts"}} {
		out, code = b.agent(append([]string{"edit", "DEPLOY_KEY"}, opt...)...)
		must(t, code != 0, "an agent ran edit %v: %s", opt, out)
	}
	codes, _ = get(nil, "third.ocluso-test.invalid")
	must(t, codes == "403", "an agent allowed it: %s", codes)
	b.prompts()

	// You allow it yourself: no question then. And forget it: asked again.
	out, code = b.do("", "edit", "DEPLOY_KEY", "--allow-host", "Third.ocluso-test.invalid")
	must(t, code == 0, "allow-host: %s", out)
	early := func() string {
		t.Helper()
		o, _, _ := s.tw("", b.env, "log", "--earlier-yes", "--json", "-n", "0")
		return o
	}
	must(t, !strings.Contains(early(), `"earlier"`), "a host that was asked about counts as an earlier yes: %s", early())
	codes, _ = get(nil, "third.ocluso-test.invalid")
	must(t, codes == "502" && len(b.prompts()) == 0, "allowed by hand: %s", codes)
	// Nobody was asked about its first time there: the log says which yes covered it, once.
	lg = early()
	must(t, strings.Count(lg, `"earlier"`) == 1 && strings.Contains(lg, `"earlier": "yes for third.ocluso-test.invalid, which it had not reached before"`) && strings.Contains(lg, `"event": "end"`), "the first time on a yes from before: %s", lg)
	get(nil, "third.ocluso-test.invalid", "old.ocluso-test.invalid")
	must(t, strings.Count(early(), `"earlier"`) == 1, "the second time there is nothing new: %s", early())
	out, code = b.do("", "edit", "DEPLOY_KEY", "--forget-host", "third.ocluso-test.invalid")
	must(t, code == 0, "forget-host: %s", out)
	codes, _ = get(nil, "third.ocluso-test.invalid")
	must(t, codes == "403" && len(b.prompts()) == 1, "forgotten: %s", codes)
	out, code = b.do("", "edit", "DEPLOY_KEY", "--forget-host", "never.ocluso-test.invalid")
	must(t, code != 0 && strings.Contains(out, "is not among the hosts"), "forget an unknown host: %s", out)
	out, code = b.do("", "edit", "DEPLOY_KEY", "--allow-host", "not a host")
	must(t, code != 0, "allow-host with no host name: %s", out)

	// Claude's word on the host is in the window, and Claude gets no key.
	b.person("yes")
	got := filepath.Join(s.root, "claude-got")
	s.fake("claude", `cat > '`+got+`'
printf '{"type":"result","is_error":false,"result":"Looks wrong. \\u001b[31mNothing ties this address to the key."}'`)
	codes, errb = get(nil, "fourth.ocluso-test.invalid")
	q = asked()
	must(t, codes == "502" && q["adviser"] == "Claude" && q["advice"] == "Looks wrong. [31mNothing ties this address to the key.", "with Claude: %s %v", codes, q)
	must(t, strings.Contains(errb, "wants to connect to fourth.ocluso-test.invalid, which is new for DEPLOY_KEY. Getting an opinion, then asking you"), "not said while waiting: %s", errb)
	sent, _ := os.ReadFile(got)
	must(t, strings.Contains(string(sent), `"address": "fourth.ocluso-test.invalid"`) && strings.Contains(string(sent), "DEPLOY_KEY") && !strings.Contains(string(sent), key), "Claude got: %s", sent)
	// It is an opinion: the person says no, so "Looks expected" opens nothing.
	b.person("cancelled")
	b.prompts()
	s.fake("claude", `printf '{"type":"result","is_error":false,"result":"Looks expected. A host of the same site as the others."}'`)
	codes, _ = get(nil, "expected.ocluso-test.invalid")
	must(t, codes == "403" && len(b.prompts()) == 1, "Claude's yes was taken for yours: %s", codes)
	b.person("yes")
	// A Claude that fails or says nothing: the question comes without an opinion.
	s.fake("claude", `exit 3`)
	codes, _ = get(nil, "fifth.ocluso-test.invalid")
	q = asked()
	must(t, codes == "502" && q["host"] == "fifth.ocluso-test.invalid" && q["advice"] == nil, "Claude failed: %s %v", codes, q)
	os.Remove(filepath.Join(s.fakebin, "claude"))
	b.prompts()

	// A host written into tokens.json by something else doesn't count.
	b.person("cancelled")
	tp := filepath.Join(s.home, ".config", "ocluso", "tokens.json")
	raw, err := os.ReadFile(tp)
	must(t, err == nil && strings.Contains(string(raw), `"fifth.ocluso-test.invalid"`), "tokens.json: %s", raw)
	must(t, os.WriteFile(tp, []byte(strings.Replace(string(raw), `"fifth.ocluso-test.invalid"`, `"fifth.ocluso-test.invalid","sneaked.ocluso-test.invalid"`, 1)), 0o600) == nil, "write")
	codes, _ = get(nil, "sneaked.ocluso-test.invalid")
	must(t, codes == "403", "a host written into the file passed: %s", codes)
	b.prompts()

	// Where nobody can be asked (the helper is gone), a new host is refused, with what to run.
	codes, errb = get([]string{"OCLUSO_TEST_TOUCHID=/nonexistent"}, "sixth.ocluso-test.invalid", "old.ocluso-test.invalid")
	must(t, codes == "403 502" && strings.Contains(errb, "DEPLOY_KEY asks before a new host, and nobody said yes") && strings.Contains(errb, "--allow-host sixth.ocluso-test.invalid"), "no window: %s %s", codes, errb)

	// A proxy of your own stays yours, and then nothing is asked: said each time.
	for i := 0; i < 2; i++ {
		_, errb, _ = s.tw("", append([]string{"HTTPS_PROXY=http://127.0.0.1:9"}, b.env...), "run", "-t", "DEPLOY_KEY", "--", "true")
		must(t, strings.Contains(errb, "a proxy is set already, so where the key goes isn't noted, and a new host isn't asked about"), "not said: %s", errb)
	}

	// It needs its hosts noted, and switching it off is yours to do.
	out, code = b.do("", "edit", "DEPLOY_KEY", "--no-record-hosts")
	must(t, code != 0 && strings.Contains(out, "--no-ask-new-hosts --no-record-hosts"), "no-record-hosts: %s", out)
	out, code = b.do("", "edit", "DEPLOY_KEY", "--no-ask-new-hosts")
	must(t, code == 0, "off: %s", out)
	b.person("cancelled")
	codes, _ = get(nil, "seventh.ocluso-test.invalid")
	must(t, codes == "502" && len(b.prompts()) == 0, "asked while off: %s", codes)
	s.assertNoLeak(key)
}

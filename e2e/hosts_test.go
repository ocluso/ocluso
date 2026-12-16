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

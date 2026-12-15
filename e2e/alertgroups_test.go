package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Many new hosts of one program with one key at one company are one group,
// with one answer that also covers that company's services from now on.
func TestAlertGroups(t *testing.T) {
	s := newSandbox(t)
	v := randomToken("ghp_", 36)
	_, errb, code := s.tw(v, nil, "add", "GITHUB_TOKEN")
	must(t, code == 0, "add: %s", errb)
	at := time.Now().UTC()
	item := func(id, from, host string) map[string]any {
		at = at.Add(time.Second)
		return map[string]any{"id": id, "at": at, "last": at, "kind": "host", "host": host, "tokens": []string{"GITHUB_TOKEN"}, "who": "human",
			"from": from, "command": from + " plan -no-color", "folder": "~/infra", "open": true, "count": 1}
	}
	state := map[string]any{"agents_since": at.Add(-20 * 24 * time.Hour), "programs_since": at.Add(-20 * 24 * time.Hour), "known": map[string]any{}, "used": map[string]bool{"GITHUB_TOKEN": true},
		"items": []any{
			item("lam", "tofu", "lambda.eu-west-1.amazonaws.com"), item("kms", "tofu", "kms.eu-central-1.amazonaws.com"),
			item("bkt", "tofu", "tfy-state-123.s3.us-east-1.amazonaws.com"), item("goo", "tofu", "oauth2.googleapis.com"),
			item("tsc", "tofu", "api.tailscale.com"), item("crl", "curl", "sts.amazonaws.com"),
		}}
	b, _ := json.Marshal(state)
	must(t, os.WriteFile(filepath.Join(s.home, ".config", "ocluso", "alerts.json"), b, 0o600) == nil, "seed")

	// The app's view: a group and its company for each host.
	var r struct {
		Alerts []struct {
			ID, Group, Host string
			Owner           struct {
				Label          string
				Covers, Picked bool
			}
			Place struct{ Text string }
		}
	}
	o, _, _ := s.tw("", nil, "alerts", "--json")
	must(t, json.Unmarshal([]byte(o), &r) == nil && len(r.Alerts) == 6, "json: %s", o)
	group := map[string]string{}
	for _, a := range r.Alerts {
		group[a.ID] = a.Group
		switch a.ID {
		case "bkt":
			must(t, a.Owner.Label == "AWS" && a.Owner.Covers && a.Owner.Picked, "bucket: %+v", a)
		case "goo":
			must(t, a.Owner.Label == "Google" && a.Owner.Covers && a.Place.Text == "Google's address, not GitHub's", "google: %+v", a)
		case "tsc":
			must(t, a.Owner.Label == "tailscale.com" && !a.Owner.Covers, "domain: %+v", a)
		}
	}
	must(t, group["lam"] == group["kms"] && group["lam"] == group["bkt"] && group["lam"] != group["goo"] && group["lam"] != group["crl"] && group["lam"] != "", "groups: %v", group)
	out, _, _ := s.tw("", nil, "alerts")
	must(t, strings.Contains(out, "New hosts: tofu connected to 3 AWS addresses while it had GITHUB_TOKEN") && strings.Contains(out, "tfy-state-123.s3.us-east-1.amazonaws.com  (a name a customer picked)") &&
		strings.Contains(out, "All fine, and AWS from now on: ocluso alerts ok --group bkt") && strings.Contains(out, "New host: tofu connected to oauth2.googleapis.com"), "text: %s", out)

	// Claude's word on each host of the group. Only the hosts asked about count.
	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "alerts", "ok", "--group", "lam")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "an agent answered: %s", errb)
	shown, _, _ := s.tw("", nil, "alerts", "ask", "lam", "--group", "--show")
	must(t, strings.Contains(shown, `"address": "kms.eu-central-1.amazonaws.com"`) && strings.Contains(shown, `"a_name_a_customer_picked": true`) && strings.Contains(shown, "3 new AWS addresses") && !strings.Contains(shown, "googleapis"), "show: %s", shown)
	got := filepath.Join(s.root, "claude-got")
	s.fake("claude", `cat > '`+got+`'; printf '%s' '{"type":"result","is_error":false,"result":"Here: {\"summary\":\"tofu talks to AWS.\",\"hosts\":[{\"address\":\"lambda.eu-west-1.amazonaws.com\",\"verdict\":\"expected\",\"why\":\"AWS API\"},{\"address\":\"tfy-state-123.s3.us-east-1.amazonaws.com\",\"verdict\":\"maybe\",\"why\":\"a bucket\"},{\"address\":\"evil.example\",\"verdict\":\"expected\",\"why\":\"x\"}]}"}'`)
	o, errb, code = s.tw("", nil, "alerts", "ask", "lam", "--group", "--json")
	var asked struct {
		Summary string
		Hosts   []struct{ ID, Verdict string }
		Sent    string
	}
	must(t, code == 0 && json.Unmarshal([]byte(o), &asked) == nil && asked.Summary == "tofu talks to AWS." && len(asked.Hosts) == 2, "ask: %s %s", o, errb)
	must(t, asked.Hosts[0].ID == "lam" && asked.Hosts[0].Verdict == "expected" && asked.Hosts[1].ID == "bkt" && asked.Hosts[1].Verdict == "cant_tell", "verdicts: %+v", asked.Hosts)
	sent, _ := os.ReadFile(got)
	must(t, strings.TrimSpace(asked.Sent) == strings.TrimSpace(shown) && strings.Contains(string(sent), "kms.eu-central-1") && !strings.Contains(string(sent), v), "sent: %s", sent)
	must(t, len(s.alertIDs()) == 6, "asking answered something")

	// A long answer, as for 13 hosts, is read whole.
	long := strings.Repeat("x", 3000)
	s.fake("claude", `printf '%s' '{"type":"result","is_error":false,"result":"{\"summary\":\"`+long+`\",\"hosts\":[{\"address\":\"kms.eu-central-1.amazonaws.com\",\"verdict\":\"expected\",\"why\":\"AWS API\"}]}"}'`)
	o, errb, code = s.tw("", nil, "alerts", "ask", "lam", "--group", "--json")
	must(t, code == 0 && json.Unmarshal([]byte(o), &asked) == nil && len(asked.Hosts) == 1 && asked.Hosts[0].ID == "kms", "long answer: %s %s", shortened(o), errb)

	// One answer for the group, and AWS from now on for tofu with this key.
	out, errb, code = s.tw("", nil, "alerts", "ok", "--group", "lam")
	must(t, code == 0 && strings.Contains(out, "3 alerts marked as seen") && strings.Contains(out, "tofu with GITHUB_TOKEN may reach AWS's own services") && strings.Contains(out, "still get one"), "ok: %s %s", out, errb)
	ids := strings.Join(s.alertIDs(), " ")
	must(t, ids == "crl tsc goo" || len(s.alertIDs()) == 3 && !strings.Contains(ids, "lam") && !strings.Contains(ids, "bkt"), "left: %s", ids)
	out, _, _ = s.tw("", nil, "alerts", "allowed")
	must(t, strings.Contains(out, "tofu with GITHUB_TOKEN may reach AWS's services"), "allowed: %s", out)
	var al struct {
		Allowed []struct{ ID, Token, Program, Owner string }
	}
	o, _, _ = s.tw("", nil, "alerts", "allowed", "--json")
	must(t, json.Unmarshal([]byte(o), &al) == nil && len(al.Allowed) == 1 && al.Allowed[0].Owner == "aws" && al.Allowed[0].Program == "tofu", "allowed json: %s", o)

	// A domain Ocluso can't place: its alerts are answered, and nothing is allowed for it.
	out, _, _ = s.tw("", nil, "alerts", "ok", "--group", "tsc")
	must(t, strings.Contains(out, "1 alert marked") && !strings.Contains(out, "From now on"), "domain ok: %s", out)
	_, errb, code = s.tw("", nil, "alerts", "ok", "--group", "nope")
	must(t, code != 0 && strings.Contains(errb, "no alert nope"), "unknown: %s", errb)

	// Taken back.
	_, errb, code = s.tw("", nil, "alerts", "allowed", "--remove", "nope")
	must(t, code != 0, "removed nothing: %s", errb)
	out, _, _ = s.tw("", nil, "alerts", "allowed", "--remove", al.Allowed[0].ID)
	must(t, strings.Contains(out, "Removed"), "remove: %s", out)
	out, _, _ = s.tw("", nil, "alerts", "allowed")
	must(t, strings.Contains(out, "Nothing is allowed"), "after remove: %s", out)
	s.assertNoLeak(v)
}

func shortened(s string) string { return s[:min(len(s), 400)] }

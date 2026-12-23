package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The app's first screen shows this plan before its one button runs `start --yes`.
func TestStartPlanJSON(t *testing.T) {
	s := newSandbox(t)
	gh, llm, db := randomToken("ghp_", 36), randomToken("zz", 30), randomToken("db", 30)
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte("#!/bin/sh\n"), 0o755)
	rc := filepath.Join(s.home, ".bashrc")
	src := "export GITHUB_TOKEN=" + gh + "\nexport MY_API_KEY=" + llm + "\n"
	os.WriteFile(rc, []byte(src), 0o644)
	os.MkdirAll(filepath.Join(s.home, ".cursor"), 0o755)
	os.WriteFile(filepath.Join(s.home, ".cursor", "mcp.json"), []byte(`{"mcpServers":{"db":{"command":"npx","args":["db"],"env":{"DB_API_KEY":"`+db+`"}}}}`), 0o600)

	out, errb, code := s.tw("", nil, "start", "--dry-run", "--json")
	must(t, code == 0, "plan: %s", errb)
	for _, want := range []string{`"name":"GITHUB_TOKEN"`, `"action":"move","commands":["gh"`, `"reason":"no program is linked to it","ask":true,"plain":true`, `"app":"Cursor"`, `"guess":[`, `"tools":["shell"`, `"server":"db"`, `"keys":["DB_API_KEY"]`} {
		must(t, strings.Contains(out, want), "no %s in %s", want, out)
	}
	proj := filepath.Join(s.home, "proj")
	os.MkdirAll(proj, 0o755)
	os.WriteFile(filepath.Join(proj, ".env"), []byte("PAY_API_KEY="+randomToken("p", 30)+"\n"), 0o600)
	inProj, errb, _ := s.run(proj, "", s.env(), twBin, "start", "--dry-run", "--json")
	must(t, strings.Contains(inProj, `"vars":["PAY_API_KEY"]`), "this folder: %s %s", inProj, errb)
	b, _ := os.ReadFile(rc)
	must(t, string(b) == src, "a preview changed the file")
	_, errb, code = s.tw("", nil, "start", "--json")
	must(t, code != 0 && strings.Contains(errb, "--dry-run"), "start --json ran: %s", errb)
	for _, v := range []string{gh, llm, db} {
		must(t, !strings.Contains(out, v), "the plan holds a value")
	}
}

// The app suggests a level for each key it finds, so the plan says which can do
// real damage and why: by its name, by what the value starts with, or because
// it is a GitHub key that may push code.
func TestStartPlanSaysWhichKeysAreDangerous(t *testing.T) {
	s := newSandbox(t)
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(filepath.Join(s.fakebin, "stripe"), []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(filepath.Join(s.fakebin, "npm"), []byte("#!/bin/sh\n"), 0o755)
	live := randomToken("sk_live_", 30)
	src := "export GITHUB_TOKEN=" + randomToken("ghp_", 36) + "\nexport GH_PROD_TOKEN=" + randomToken("ghp_", 36) + "\nexport STRIPE_API_KEY=" + live + "\nexport NPM_TOKEN=" + randomToken("npm_", 36) + "\n"
	os.WriteFile(filepath.Join(s.home, ".bashrc"), []byte(src), 0o644)

	out, errb, code := s.tw("", nil, "start", "--dry-run", "--json")
	must(t, code == 0, "plan: %s", errb)
	var plan struct {
		Keys []struct{ Name, Danger string }
	}
	must(t, json.Unmarshal([]byte(out), &plan) == nil, "not JSON: %s", out)
	got := map[string]string{}
	for _, k := range plan.Keys {
		got[k.Name] = k.Danger
	}
	must(t, got["NPM_TOKEN"] == "", "an ordinary key is called dangerous: %q in %s", got["NPM_TOKEN"], out)
	must(t, strings.HasPrefix(got["GITHUB_TOKEN"], "it may push code"), "a GitHub key that may push: %q in %s", got["GITHUB_TOKEN"], out)
	must(t, got["GH_PROD_TOKEN"] == "called PROD", "by name: %q in %s", got["GH_PROD_TOKEN"], out)
	must(t, got["STRIPE_API_KEY"] == "a live Stripe key", "by value: %q in %s", got["STRIPE_API_KEY"], out)
	must(t, !strings.Contains(out, live), "the plan holds a value")
}

// Which keys the app can offer Sealed for: those whose every tool goes through
// the key holder.
func TestStartPlanSaysWhatCanBeSealed(t *testing.T) {
	s := newSandbox(t)
	for _, c := range []string{"gh", "tofu", "stripe"} {
		os.WriteFile(filepath.Join(s.fakebin, c), []byte("#!/bin/sh\n"), 0o755)
	}
	shared := randomToken("sk-ant-", 40)
	vals := []string{"GH_TOKEN=" + randomToken("ghp_", 36), "GITHUB_TOKEN=" + randomToken("ghp_", 36), "OPENAI_API_KEY=" + randomToken("sk-proj-", 40),
		"ANTHROPIC_API_KEY=" + randomToken("sk-ant-", 40), "SHARED_API_KEY=" + shared, "STRIPE_API_KEY=" + randomToken("sk_live_", 30), "MY_API_KEY=" + randomToken("zz", 30)}
	os.WriteFile(filepath.Join(s.home, ".bashrc"), []byte("export "+strings.Join(vals, "\nexport ")+"\n"), 0o644)
	os.MkdirAll(filepath.Join(s.home, ".cursor"), 0o755)
	os.WriteFile(filepath.Join(s.home, ".cursor", "mcp.json"), []byte(`{"mcpServers":{"ai":{"command":"npx","args":["ai"],"env":{"ANTHROPIC_API_KEY":"`+shared+`"}}}}`), 0o600)

	type seal struct {
		Can    bool
		Hosts  []string
		Header string
		Raw    []string
		Why    string
	}
	plan := func(args ...string) map[string]*seal {
		t.Helper()
		// A holder that isn't on: that is no reason against.
		out, errb, code := s.tw("", []string{"OCLUSO_TEST_HOLDER_SOCKET=" + filepath.Join(s.root, "none.sock")}, append([]string{"start", "--dry-run", "--json"}, args...)...)
		var p struct {
			Keys []struct {
				Name string
				Seal *seal
			}
		}
		must(t, code == 0 && json.Unmarshal([]byte(out), &p) == nil, "plan: %s %s", out, errb)
		for _, v := range vals {
			_, v, _ = strings.Cut(v, "=")
			must(t, !strings.Contains(out, v), "the plan holds a value")
		}
		m := map[string]*seal{}
		for _, k := range p.Keys {
			m[k.Name] = k.Seal
		}
		return m
	}
	m := plan()
	for _, w := range []struct {
		name               string
		can                bool
		hosts, header, raw string
		why                string
	}{
		{"GH_TOKEN", true, "api.github.com,uploads.github.com,github.com", "", "", ""},
		{"GITHUB_TOKEN", false, "api.github.com,uploads.github.com,github.com", "", "tofu", "need"},
		{"OPENAI_API_KEY", true, "api.openai.com", "", "", ""},
		{"ANTHROPIC_API_KEY", true, "api.anthropic.com", "X-Api-Key", "", ""},
		{"SHARED_API_KEY", false, "api.anthropic.com", "X-Api-Key", "", "the MCP server ai"},
		{"STRIPE_API_KEY", false, "", "", "stripe", "stripe needs"},
		{"MY_API_KEY", false, "", "", "", "doesn't know where"},
	} {
		x := m[w.name]
		must(t, x != nil, "%s: nothing said", w.name)
		raw := strings.Join(x.Raw, ",")
		must(t, x.Can == w.can && strings.Join(x.Hosts, ",") == w.hosts && x.Header == w.header && strings.Contains(raw, w.raw) && (w.raw != "") == (raw != "") && strings.Contains(x.Why, w.why) && (x.Why == "") == w.can, "%s: %+v", w.name, *x)
	}
	// What the user answers counts; a key that stays has nothing to say.
	m = plan("--for", "OPENAI_API_KEY=gh", "--skip", "GH_TOKEN")
	must(t, m["GH_TOKEN"] == nil, "a key that stays: %+v", m["GH_TOKEN"])
	must(t, !m["OPENAI_API_KEY"].Can && strings.Join(m["OPENAI_API_KEY"].Raw, ",") == "gh", "an answer: %+v", m["OPENAI_API_KEY"])
}

func TestDetect(t *testing.T) {
	s := newSandbox(t)
	gh, other := randomToken("ghp_", 36), randomToken("zz", 30)
	os.WriteFile(filepath.Join(s.fakebin, "gh"), []byte("#!/bin/sh\n"), 0o755)
	out, errb, code := s.tw(gh+"\n", nil, "_detect")
	must(t, code == 0 && strings.Contains(out, `"label":"GitHub"`) && strings.Contains(out, `"name":"GITHUB_TOKEN","commands":["gh"`), "detect: %s %s", out, errb)
	for _, v := range []string{other, ""} {
		out, _, code = s.tw(v, nil, "_detect")
		must(t, code == 0 && strings.TrimSpace(out) == "{}", "unknown: %s", out)
	}

	// A reference to another secret manager is no key.
	for in, want := range map[string]string{"op://Private/GitHub/token": `{"source":"1Password"}`, "vault://secret/app#STRIPE_KEY": `{"name":"STRIPE_KEY","source":"HashiCorp Vault"}`, "postgres://me:pw@localhost/db": "{}"} {
		out, _, _ = s.tw(in, nil, "_detect")
		must(t, strings.TrimSpace(out) == want, "%s: %s", in, out)
	}

	// A second GitHub key needs another name, and gh keeps the first.
	s.tw(gh, nil, "add", "GITHUB_TOKEN")
	out, _, _ = s.tw(randomToken("ghp_", 36), nil, "_detect")
	must(t, strings.Contains(out, `"name":"GITHUB_TOKEN_2","taken":"GITHUB_TOKEN"`), "second: %s", out)
	s.assertNoLeak(gh)
	s.assertNoLeak(other)
}

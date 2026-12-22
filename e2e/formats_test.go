package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A company's key formats in its policy file, and the user's own in
// rules.toml, count like the ones ocluso knows.
func TestKeyFormats(t *testing.T) {
	s := newSandbox(t)
	policy := filepath.Join(s.root, "policy.json")
	env := []string{"OCLUSO_TEST_POLICY=" + policy}
	os.WriteFile(policy, []byte(`{"version":1,"key_formats":[
		{"id":"acme-deploy","description":"Acme deploy token","regex":"acme_dep_[A-Za-z0-9]{32}","keywords":["acme_dep_"]},
		{"id":"loose","regex":"[A-Za-z0-9]{40}"}]}`), 0o644)
	conf := filepath.Join(s.home, ".config", "ocluso")
	os.MkdirAll(conf, 0o700)
	os.WriteFile(filepath.Join(conf, "rules.toml"), []byte(`
[[format]]
id = "mine"
name = "My service key"
regex = '''\bmysvc-[a-z0-9]{24}\b'''

[[format]]
id = "acme-deploy"
regex = '''acme_[a-z]{10}'''
`), 0o600)
	company := "acme_dep_" + randomToken("", 32)
	mine := "mysvc-" + strings.ToLower(randomToken("", 20)) + "a7k2"

	// The list, with what is wrong with each.
	out, errb, code := s.tw("", env, "formats", "--json")
	var l struct {
		BuiltIn int `json:"built_in"`
		Formats []struct {
			ID, Label, Source, Problem string
			Used                       bool
		}
	}
	must(t, code == 0 && json.Unmarshal([]byte(out), &l) == nil && l.BuiltIn > 30 && len(l.Formats) == 4, "formats: %d %s %s", code, out, errb)
	want := map[string]string{"company acme-deploy": "", "company loose": "fixed text", "yours mine": "", "yours acme-deploy": "theirs counts"}
	for _, f := range l.Formats {
		w, ok := want[f.Source+" "+f.ID]
		must(t, ok && f.Used == (w == "") && strings.Contains(f.Problem, w), "%+v", f)
	}
	out, _, _ = s.tw("", env, "formats")
	must(t, strings.Contains(out, "looks for 2 more") && strings.Contains(out, "not used: the regex doesn't start with fixed text"), "%s", out)
	out, _, _ = s.tw("", env, "policy")
	must(t, strings.Contains(out, "2 formats of its own"), "policy: %s", out)

	// test: where, and never the key itself.
	cfg := filepath.Join(s.root, "deploy.yaml")
	os.WriteFile(cfg, []byte("name: x\ntoken: "+company+"\nother: "+mine+"\n"), 0o644)
	out, errb, code = s.tw("", env, "formats", "test", cfg)
	must(t, code == 0 && strings.Contains(out, "deploy.yaml:2  acme-deploy  acme_dep_[REDACTED] (41 characters)") && strings.Contains(out, "deploy.yaml:3  mine  mysvc-[REDACTED]"), "test: %d %s %s", code, out, errb)
	must(t, !strings.Contains(out, company) && !strings.Contains(out, mine), "a key was printed: %s", out)
	clean := filepath.Join(s.root, "clean.txt")
	os.WriteFile(clean, []byte("acme_dep_ is how they start\n"), 0o644)
	_, _, code = s.tw("", env, "formats", "test", clean)
	must(t, code == 1, "nothing found: exit %d", code)
	gh := randomToken("gh"+"p_", 36)
	os.WriteFile(clean, []byte(gh+"\n"), 0o644)
	out, _, code = s.tw("", env, "formats", "test", clean, "--all")
	must(t, code == 0 && strings.Contains(out, "GitHub token  [REDACTED] (40 characters)") && !strings.Contains(out, gh), "--all: %d %s", code, out)

	// commit-check stops it.
	r := s.newRepo("repo")
	r.write("deploy.sh", "export T="+company+"\n")
	r.git("add", "-A")
	res := r.check(env...)
	must(t, !res.OK && len(res.Hits) == 1 && res.Hits[0].Kind == "Acme deploy token" && res.Hits[0].Line == 1, "commit-check: %+v", res)
	must(t, r.check().OK, "without the policy it is no key")
	r.write("deploy.sh", "export T="+mine+"\n")
	r.git("add", "-A")
	res = r.check(env...)
	must(t, !res.OK && len(res.Hits) == 1 && res.Hits[0].Kind == "My service key", "yours: %+v", res)

	// An .env value that only the format says is a key.
	proj := filepath.Join(s.root, "proj")
	os.MkdirAll(proj, 0o755)
	os.WriteFile(filepath.Join(proj, ".env"), []byte("DEPLOY_HOOK="+company+"\nMODE=fast\n"), 0o644)
	out, _, _ = s.run(proj, "", s.env(env...), twBin, "dotenv", "--json")
	must(t, strings.Contains(out, `"var":"DEPLOY_HOOK"`) && !strings.Contains(out, company), "dotenv: %s", out)
	out, _, _ = s.run(proj, "", s.env(), twBin, "dotenv", "--json")
	must(t, !strings.Contains(out, `"var":"DEPLOY_HOOK"`), "dotenv without the policy: %s", out)

	// Masked in the log.
	s.tw(randomToken("Db7", 30), nil, "add", "X")
	s.tw("", env, "run", "-t", "X", "--", "true", company)
	out, _, _ = s.tw("", env, "log", "--json", "--event", "access")
	must(t, strings.Contains(out, "true [REDACTED]") && !strings.Contains(out, company), "log: %s", out)

	// A broken format file says so; the company's still count.
	os.WriteFile(filepath.Join(conf, "rules.toml"), []byte("[[format]]\nregexx = 'x'\n"), 0o600)
	out, _, _ = s.tw("", env, "formats")
	must(t, strings.Contains(out, "can't be read, so its formats aren't used") && strings.Contains(out, "looks for 1 more"), "broken: %s", out)
}

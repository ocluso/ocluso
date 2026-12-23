package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/rules"
	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestGitHubPush(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	checked := func(scopes ...string) *store.Token {
		return &store.Token{Name: "GITHUB_TOKEN", Provider: "github", CreatedAt: at, LastCheck: &store.CheckResult{At: at.Add(time.Minute), Status: "valid", Scopes: scopes}}
	}
	ghp, gho, pat := "ghp_"+strings.Repeat("a", 36), "gho_"+strings.Repeat("b", 36), "github_pat_"+strings.Repeat("c", 60)
	rotated := checked("read:org")
	later := at.Add(time.Hour)
	rotated.RotatedAt = &later
	for _, c := range []struct {
		what  string
		t     *store.Token
		value string
		want  string // part of the reason; "" = left alone
	}{
		{"repo", checked("repo", "read:org"), ghp, "it can push code"},
		{"what gh had at 1Password", checked("gist", "read:org", "read:packages", "repo", "workflow"), gho, "push code and change workflows"},
		{"public repositories only", checked("public_repo"), ghp, "it can push code"},
		{"workflow alone", checked("workflow"), ghp, "change workflows"},
		{"packages", checked("read:org", "write:packages"), ghp, "publish packages"},
		{"admin of hooks", checked("admin:repo_hook"), "", "admin:repo_hook"},
		{"only reads", checked("read:org", "gist", "read:packages"), ghp, ""},
		{"read-only by its scopes, value not read", checked("read:user"), "", ""},
		{"scopes of the value before", rotated, "", "may push code"},
		{"classic, not checked yet", &store.Token{Name: "GH"}, ghp, "haven't been checked"},
		{"fine-grained", &store.Token{Name: "GH"}, pat, "fine-grained"},
		{"fine-grained, checked, value not read", checked(), "", "fine-grained"},
		{"gh's login", &store.Token{Name: "GH_LOGIN", Provider: "github", Login: loginGH}, gho, "gh's login"},
		{"gh's login, value not read", &store.Token{Name: "GH_LOGIN", Provider: "github", Login: loginGH}, "", "gh's login"},
		{"marked read-only", &store.Token{Name: "GH", ReadOnly: true}, pat, ""},
		{"marked read-only although its scopes say otherwise", func() *store.Token { x := checked("repo"); x.ReadOnly = true; return x }(), "", ""},
		{"an App's installation token", &store.Token{Name: "GH"}, "ghs_" + strings.Repeat("d", 36), ""},
		{"an App's installation token, checked", &store.Token{Name: "GH", Provider: "github", CreatedAt: at, LastCheck: &store.CheckResult{At: at, Status: "valid", Message: checks.GitHubAppAccepted}}, "", ""},
		{"github-app://", &store.Token{Name: "GH", Provider: "github", From: "github-app://1/MY_APP/me/repo", Store: "github-app"}, "", ""},
		{"not GitHub", &store.Token{Name: "OPENAI_API_KEY", Provider: "openai"}, "sk-proj-" + strings.Repeat("e", 40), ""},
		{"not GitHub, value not read", &store.Token{Name: "NPM_TOKEN"}, "", ""},
	} {
		got := githubPush(c.t, c.value)
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

func TestAutoEvery(t *testing.T) {
	pat := "github_pat_" + strings.Repeat("c", 60)
	if d := autoEvery(&store.Token{Name: "GH_LOGIN", Provider: "github", Login: loginGH}, "gho_"+strings.Repeat("b", 36)); d != time.Hour {
		t.Errorf("gh's login asks once an hour, not %v", d)
	}
	for what, x := range map[string]*store.Token{
		"another GitHub key that can push: rules, not Touch ID": {Name: "GITHUB_TOKEN"},
		"called PROD":  {Name: "GH_PROD"},
		"admin:org":    {Name: "GH", Provider: "github", LastCheck: &store.CheckResult{Status: "valid", Scopes: []string{"repo", "admin:org"}}},
		"delete_repo":  {Name: "GH", Provider: "github", LastCheck: &store.CheckResult{Status: "valid", Scopes: []string{"delete_repo"}}},
		"read-only":    {Name: "GH", ReadOnly: true},
		"not a GitHub": {Name: "OPENAI_API_KEY", Provider: "openai"},
	} {
		if d := autoEvery(x, ""); d != 0 {
			t.Errorf("%s: %v, want every use (or nothing)", what, d)
		}
	}
	if !strings.Contains(sensitive(&store.Token{Name: "GH_PROD"}, pat), "PROD") {
		t.Error("the name still counts first")
	}
	if m := means("touch-id", time.Hour); !strings.Contains(m, "once per hour") || !strings.Contains(m, "screen locks") {
		t.Errorf("means: %s", m)
	}
	if m := means("touch-id", 0); m != protectionMeans["touch-id"] {
		t.Errorf("means at every use: %s", m)
	}
	if protectEvery(&store.Token{Name: "GITHUB_TOKEN", Provider: "github"}, "no-agents") != 0 {
		t.Error("only Touch ID has a window")
	}
}

func TestGitHubNote(t *testing.T) {
	pat := "github_pat_" + strings.Repeat("c", 60)
	if n := githubNote(&store.Token{Name: "GH"}, pat, "--no-touch-id"); !strings.Contains(n, "--read-only --no-touch-id") || !strings.Contains(n, "github-app://") {
		t.Errorf("assumed to push: %q", n)
	}
	seen := &store.Token{Name: "GH", Provider: "github", LastCheck: &store.CheckResult{Status: "valid", Scopes: []string{"repo"}}}
	if n := githubNote(seen, "", "--no-touch-id"); strings.Contains(n, "--read-only") || !strings.Contains(n, "github-app://") {
		t.Errorf("GitHub said it can push: %q", n)
	}
	for what, x := range map[string]*store.Token{
		"gh's login": {Name: "GH_LOGIN", Provider: "github", Login: loginGH},
		"admin":      {Name: "GH_ADMIN", Provider: "github"},
		"read-only":  {Name: "GH", Provider: "github", ReadOnly: true},
	} {
		if n := githubNote(x, "", "--no-touch-id"); n != "" {
			t.Errorf("%s: %q", what, n)
		}
	}
}

func TestAskToPush(t *testing.T) {
	defer func(f func() error) { touchExists = f }(touchExists)
	touchExists = func() error { return nil }
	pat := "github_pat_" + strings.Repeat("c", 60)
	if !askToPush(&store.Token{Name: "GITHUB_TOKEN"}, pat) || protectHow(&store.File{}, &store.Token{Name: "GITHUB_TOKEN", Provider: "github", From: "op://v/i/f", Store: "1password"}) != "ask-to-push" {
		t.Error("a GitHub key that can push, also one in 1Password, gets ocluso's rules")
	}
	for what, x := range map[string]*store.Token{
		"gh's login":  {Name: "GH_LOGIN", Provider: "github", Login: loginGH},
		"called PROD": {Name: "GH_PROD", Provider: "github"},
		"read-only":   {Name: "GH", Provider: "github", ReadOnly: true},
		"not GitHub":  {Name: "OPENAI_API_KEY", Provider: "openai"},
	} {
		if askToPush(x, "") {
			t.Errorf("%s: got ocluso's GitHub rules", what)
		}
	}
	if !guarded(&store.Token{Name: "GH", AskToPush: true}) || guarded(&store.Token{Name: "GH", AskToPush: true, ReadOnly: true}) {
		t.Error("guarded")
	}
	touchExists = func() error { return errors.New("no Mac") }
	if askToPush(&store.Token{Name: "GITHUB_TOKEN"}, pat) {
		t.Error("without Touch ID the rules could only refuse")
	}
	if n := githubNote(&store.Token{Name: "GH", Provider: "github", AskToPush: true, Commands: []string{"gh", "tofu"}}, "", "--no-ask-to-push"); !strings.Contains(n, "tofu does with it") || strings.Contains(n, "gh and") {
		t.Errorf("programs ocluso can't sort: %q", n)
	}
}

func TestGitHubRules(t *testing.T) {
	a := &App{rulesRead: true}
	tok := &store.Token{Name: "GITHUB_TOKEN", Provider: "github", AskToPush: true}
	use := func(cmd ...string) rules.Use {
		return rules.Use{Key: tok.Name, Provider: "github", Action: rules.Classify(cmd[0], cmd[1:])}
	}
	for want, cmd := range map[string][]string{
		"allow":         {"gh", "pr", "list"},
		"touch-id 1h":   {"git", "push", "origin", "main"},
		"touch-id each": {"gh", "secret", "set", "X"},
	} {
		r, _, _ := a.decide(tok, nil, use(cmd...))
		if r.Decision.String() != want || !r.Ruled || r.Watch {
			t.Errorf("%v: %s (watch %v), want %s", cmd, r.Decision, r.Watch, want)
		}
	}
	if r, _, _ := a.decide(tok, nil, use("tofu", "apply")); r.Decision.String() != "touch-id 1h" {
		t.Errorf("what can't be sorted asks once per window, not at every run: %s", r.Decision)
	}
	u := use("git", "push")
	u.Who.Remote = true
	if r, _, _ := a.decide(tok, nil, u); !r.RemoteRefused {
		t.Error("over SSH a push must be refused")
	}
	for what, x := range map[string]*store.Token{
		"off":       {Name: "GITHUB_TOKEN", Provider: "github"},
		"read-only": {Name: "GITHUB_TOKEN", Provider: "github", AskToPush: true, ReadOnly: true},
	} {
		if r, _, _ := a.decide(x, nil, use("git", "push")); r.Ruled {
			t.Errorf("%s: ruled", what)
		}
	}

	parse := func(text string) *rules.Set {
		s, err := rules.Parse(text, "rules.toml", "")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	mine := "[key.GITHUB_TOKEN]\nread = \"allow\"\nwrite = \"allow\"\nadmin = \"touch-id each\"\n"
	// Signed and in force: the user's own rules take their place.
	a.rulesSets, a.rulesState = []*rules.Set{parse("watch = false\n" + mine)}, rulesSigned
	if r, _, _ := a.decide(tok, a.rulesSets, use("git", "push")); r.Decision.Kind != rules.Allow {
		t.Errorf("signed rules must win: %s %v", r.Decision, r.Because)
	}
	// Never applied, or watching: they can only make it stricter.
	for state, text := range map[string]string{rulesUnsigned: "watch = false\n" + mine, rulesSigned: "watch = true\n" + mine} {
		a.rulesSets, a.rulesState = []*rules.Set{parse(text)}, state
		r, _, user := a.decide(tok, a.rulesSets, use("git", "push"))
		if r.Decision.String() != "touch-id 1h" || r.Watch {
			t.Errorf("%s %q: %s, want touch-id 1h", state, text[:12], r.Decision)
		}
		if strings.Contains(text, "watch = true") && !user.Watch {
			t.Error("the user's watch-mode decision is still logged as such")
		}
	}
	// A rule of the user's for every key, stricter, still counts.
	a.rulesSets, a.rulesState = []*rules.Set{parse("watch = false\n[[rule]]\ncommand = \"git push *\"\ndecision = \"deny\"\n")}, rulesSigned
	if r, _, _ := a.decide(tok, a.rulesSets, use("git", "push", "origin")); r.Decision.Kind != rules.Deny {
		t.Errorf("a stricter rule for every key: %s", r.Decision)
	}
	if a.rulesSets[0].Names(tok.Name, tok.Provider) {
		t.Error("a [[rule]] for every key doesn't name the key")
	}
}

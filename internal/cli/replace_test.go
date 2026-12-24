package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/store"
)

// How each kind of key is replaced, from what ocluso has noted about it:
// nothing is read to say so.
func TestReplaceWay(t *testing.T) {
	f := &store.File{Tokens: []*store.Token{
		{Name: "AWS_ACCESS_KEY_ID", Provider: "aws"}, {Name: "AWS_SECRET_ACCESS_KEY", Provider: "aws"},
		{Name: "APP_AWS_ACCESS_KEY_ID", Provider: "aws"}, {Name: "APP_AWS_SECRET_ACCESS_KEY"}, // as convert names and detects them
		{Name: "AWS_ACCESS_KEY_ID_ALONE", Provider: "aws"},
		{Name: "AWS_ACCESS_KEY_ID_SSO", Provider: "aws", AWSProfile: "dev"},
		{Name: "STRIPE_KEY", Provider: "stripe"},
		{Name: "GITHUB_TOKEN", Provider: "github"}, {Name: "GHE_TOKEN", Provider: "github", APIURL: "https://ghe.example"},
		{Name: "GITLAB_TOKEN", Provider: "gitlab"},
		{Name: "OPENAI_API_KEY", Provider: "openai"},
		{Name: "NPM_TOKEN", Provider: "npm"},
		{Name: "DB_PASSWORD"},
		{Name: "GATEWAY_KEY", Provider: "openai", BaseURL: "https://ai.example/v1"},
		{Name: "VAULT_KEY", Provider: "github", Store: "vault", From: "vault://secret/ci#token"},
		{Name: "OP_KEY", Provider: "github", Store: "op", From: "op://Private/GitHub/token"},
		{Name: "CERT", KeyFile: &store.KeyFile{}},
	}}
	want := map[string][2]string{
		"AWS_ACCESS_KEY_ID":         {"auto", "AWS makes a new key"},
		"AWS_SECRET_ACCESS_KEY":     {"auto", "AWS makes a new key"},
		"APP_AWS_ACCESS_KEY_ID":     {"auto", "AWS makes a new key"},
		"APP_AWS_SECRET_ACCESS_KEY": {"auto", "AWS makes a new key"},
		"AWS_ACCESS_KEY_ID_ALONE":   {"guided", "one half"},
		"AWS_ACCESS_KEY_ID_SSO":     {"hand", "ocluso login"},
		"STRIPE_KEY":                {"guided", "you rotate it on Stripe's page"},
		"GITHUB_TOKEN":              {"guided", "ocluso has GitHub end the old one"},
		"GHE_TOKEN":                 {"guided", "you make the new one and end the old one; ocluso checks"},
		"GITLAB_TOKEN":              {"auto", "GitLab replaces it"},
		"OPENAI_API_KEY":            {"guided", "ocluso checks that OpenAI refuses it"},
		"NPM_TOKEN":                 {"guided", "ocluso has npm end the old one"},
		"DB_PASSWORD":               {"guided", "ocluso has no check for it"},
		"GATEWAY_KEY":               {"guided", "ocluso can't check it"},
		"VAULT_KEY":                 {"hand", "write it to HashiCorp Vault for everyone who reads it there: ocluso rotate VAULT_KEY"},
		"OP_KEY":                    {"hand", "ocluso rotate OP_KEY --check"},
		"CERT":                      {"hand", "ocluso keep FILE --replace CERT"},
	}
	for _, tok := range f.Tokens {
		way, how, _ := replaceWay(f, tok)
		if w := want[tok.Name]; way != w[0] || !strings.Contains(how, w[1]) {
			t.Errorf("%s: %s, %q; want %s, %q", tok.Name, way, how, w[0], w[1])
		}
	}
	// With an admin key stored, OpenAI's keys are replaced through it. The
	// admin key itself is not.
	f.Tokens = append(f.Tokens, &store.Token{Name: "WORK_OPENAI_ADMIN_KEY", Provider: "openai"})
	if way, how, _ := replaceWay(f, f.Get("OPENAI_API_KEY")); way != "auto" || !strings.Contains(how, "WORK_OPENAI_ADMIN_KEY") {
		t.Errorf("with an admin key: %s, %q", way, how)
	}
	if way, _, _ := replaceWay(f, f.Get("WORK_OPENAI_ADMIN_KEY")); way != "guided" {
		t.Errorf("the admin key itself: %s", way)
	}
	if way, _, _ := replaceWay(f, f.Get("GATEWAY_KEY")); way != "guided" {
		t.Errorf("a gateway's key went to OpenAI's admin API: %s", way)
	}
}

// What is left: keys taken out of files and still the same, counted once per
// AWS key, and keys whose old value was not seen to stop working.
func TestUnreplaced(t *testing.T) {
	now := time.Now()
	f := &store.File{Tokens: []*store.Token{
		{Name: "AWS_ACCESS_KEY_ID", Provider: "aws", Cleaned: true}, {Name: "AWS_SECRET_ACCESS_KEY", Provider: "aws", Cleaned: true},
		{Name: "A", Cleaned: true},
		{Name: "LEFT", Cleaned: true, ReplaceNote: &store.ReplaceNote{Left: true}},
		{Name: "NEVER_IN_A_FILE"},
		{Name: "OLD", ReplaceNote: &store.ReplaceNote{Old: store.OldLive, At: &now}},
	}}
	if left, old := unreplaced(f); left != 2 || old != 1 {
		t.Errorf("left %d, old %d", left, old)
	}
	if got := unreplacedLine(2, 1); got != "2 keys were taken out of files but never replaced, so copies of their old values still work; 1 old key not seen to stop working after a replacement. See: ocluso replace" {
		t.Error(got)
	}
	if got := unreplacedLine(1, 0); !strings.HasPrefix(got, "1 key was taken out of a file but never replaced") {
		t.Error(got)
	}
	// A new value is a new key: what was said about the one before is gone,
	// except that its old value was never seen to stop.
	x := f.Get("OLD")
	x.NoteOld("", "", now)
	if x.ReplaceNote != nil || x.OldKey() != "" {
		t.Errorf("refused, but still noted: %+v", x.ReplaceNote)
	}
	l := f.Get("LEFT")
	l.NoteOld(store.OldUnchecked, "offline", now)
	l.NoteOld("", "", now)
	if l.ReplaceNote == nil || !l.ReplaceNote.Left || l.ToReplace() {
		t.Errorf("--leave was lost: %+v", l.ReplaceNote)
	}
}

// The command asks nobody without a terminal, and an AI agent gets nothing.
func TestReplaceAsksOnlyPeopleAtATerminal(t *testing.T) {
	a, out, errb := testApp(t)
	if code := a.Run([]string{"replace"}); code != 0 || !strings.Contains(out.String(), "No key is waiting to be replaced.") {
		t.Errorf("nothing to do: %d %s%s", code, out, errb)
	}
	for _, args := range [][]string{{"replace", "--list", "X"}, {"replace", "--ended"}, {"replace", "--ended", "--leave", "X"}, {"replace", "--json", "--leave", "X"}} {
		a, _, errb := testApp(t)
		if code := a.Run(args); code != exitUsage {
			t.Errorf("%v: exit %d: %s", args, code, errb)
		}
	}
	a, out, errb = testApp(t)
	a.Agent, a.AgentName = true, "claude-code"
	if code := a.Run([]string{"replace", "--list"}); code == 0 || out.Len() > 0 || !strings.Contains(errb.String(), "replacing keys is not available to AI agents") {
		t.Errorf("an agent: %d %s%s", code, out, errb)
	}
}

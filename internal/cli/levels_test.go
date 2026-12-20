package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// The old flags are levels.
func TestLevelFromFlags(t *testing.T) {
	f := &store.File{}
	for _, c := range []struct {
		tok       store.Token
		level, by string
	}{
		{store.Token{Name: "PLAIN"}, store.LevelStandard, "default"},
		{store.Token{Name: "TOUCH", Store: touchid.StoreName}, store.LevelAsk, "settings"},
		{store.Token{Name: "STANDIN", StandIn: true, Provider: "openai"}, store.LevelNever, "settings"},
		{store.Token{Name: "SHORT", ShortLived: true, Provider: "aws"}, store.LevelNever, "settings"},
		{store.Token{Name: "AWSLOGIN", Login: "aws:dev"}, store.LevelNever, "settings"},
		{store.Token{Name: "SSH", KeyFile: &store.KeyFile{Pub: "ssh-ed25519 AAAA"}}, store.LevelNever, "settings"},
		{store.Token{Name: "CHOSEN", Level: store.LevelVault}, store.LevelVault, "key"},
		{store.Token{Name: "BOTH", Level: store.LevelAsk, StandIn: true}, store.LevelNever, "settings"},
		{store.Token{Name: "NEWER", Level: "sealed-in-glass"}, "sealed-in-glass", "key"},
	} {
		level, by := keyLevel(f, &c.tok)
		if level != c.level || by != c.by {
			t.Errorf("%s: %s by %s, want %s by %s", c.tok.Name, level, by, c.level, c.by)
		}
	}
	// Ask comes from Touch ID itself or, without it, from asking first.
	if levelAsks(f, &store.Token{Name: "T", Store: touchid.StoreName}) || levelAsks(f, &store.Token{Name: "S", StandIn: true, Level: store.LevelVault}) {
		t.Errorf("a key whose settings give Ask or more needs no question before it")
	}
	if !levelAsks(f, &store.Token{Name: "V", Level: store.LevelVault}) || !levelAsks(f, &store.Token{Name: "N", Level: "sealed-in-glass"}) {
		t.Errorf("a level with nothing behind it falls back to Ask")
	}
}

// Every key is at least the floor; new keys start there and keep it.
func TestLevelFloor(t *testing.T) {
	f := &store.File{}
	f.Put(&store.Token{Name: "OLD"})
	f.Settings.Floor = store.LevelAsk
	if level, by := keyLevel(f, f.Get("OLD")); level != store.LevelAsk || by != "floor" || !levelAsks(f, f.Get("OLD")) {
		t.Fatalf("a key below the floor: %s by %s", level, by)
	}
	f.Put(&store.Token{Name: "NEW"})
	if f.Get("NEW").Level != store.LevelAsk {
		t.Fatalf("a new key starts at the floor: %q", f.Get("NEW").Level)
	}
	f.Settings.Floor = ""
	if level, _ := keyLevel(f, f.Get("NEW")); level != store.LevelAsk {
		t.Errorf("a lower floor must not lower a key's own level: %s", level)
	}
	if level, _ := keyLevel(f, f.Get("OLD")); level != store.LevelStandard {
		t.Errorf("a key that had no level of its own follows the floor: %s", level)
	}
	f.Put(&store.Token{Name: "NEW"}) // added again with --force
	if f.Get("NEW").Level != store.LevelAsk {
		t.Errorf("writing a key again must not lower it: %q", f.Get("NEW").Level)
	}
}

func TestParseLevel(t *testing.T) {
	for in, want := range map[string]string{"standard": store.LevelStandard, "Ask": store.LevelAsk, "Never handed out": store.LevelNever,
		"never_handed_out": store.LevelNever, "never": store.LevelNever, "4": store.LevelSealed, "5": store.LevelVault, "Sealed": store.LevelSealed} {
		if got, err := store.ParseLevel(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := store.ParseLevel("paranoid"); err == nil {
		t.Errorf("an unknown level was accepted")
	}
	if store.LevelRank("sealed-in-glass") <= store.LevelRank(store.LevelVault) {
		t.Errorf("a newer ocluso's level must never count as lower")
	}
}

func saveKeys(t *testing.T, f *store.File) {
	t.Helper()
	if err := store.Save(config.TokensFile(), f); err != nil {
		t.Fatal(err)
	}
}

// Agents may raise a level, never lower one.
func TestLevelAgents(t *testing.T) {
	a, out, errb := testApp(t)
	f := &store.File{}
	f.Put(&store.Token{Name: "OPENAI_API_KEY", Provider: "openai", Env: []string{"OPENAI_API_KEY"}})
	f.Put(&store.Token{Name: "PROD", Env: []string{"PROD"}, Level: store.LevelNever})
	saveKeys(t, f)
	a.Agent, a.AgentName = true, "claude-code"

	if code := a.Run([]string{"edit", "PROD", "--level", "standard"}); code == 0 || !strings.Contains(errb.String(), "not available to AI agents") {
		t.Fatalf("an agent lowered a level: %d %s%s", code, out, errb)
	}
	if code := a.Run([]string{"level", "--floor", "standard"}); code != 0 { // the floor is Standard: nothing to lower
		t.Fatalf("%d %s", code, errb)
	}
	if code := a.Run([]string{"edit", "OPENAI_API_KEY", "--level", "never-handed-out"}); code != 0 {
		t.Fatalf("an agent could not raise a level: %s%s", out, errb)
	}
	g, _ := store.Load(config.TokensFile())
	if k := g.Get("OPENAI_API_KEY"); k.Level != store.LevelNever || !k.StandIn {
		t.Fatalf("raised to Never handed out without its stand-in: %+v", k)
	}
	if g.Get("PROD").Level != store.LevelNever {
		t.Fatalf("PROD was lowered")
	}
	errb.Reset()
	if code := a.Run([]string{"edit", "OPENAI_API_KEY", "--no-stand-in"}); code == 0 {
		t.Fatalf("an agent took the stand-in away")
	}
	errb.Reset()
	if code := a.Run([]string{"edit", "OPENAI_API_KEY", "--level", "ask", "--note", "x"}); code == 0 || !strings.Contains(errb.String(), "goes alone") {
		t.Fatalf("--level with other options: %s", errb)
	}
}

// A person lowers without Touch ID only below Ask; the change is logged.
func TestLevelLowerStandIn(t *testing.T) {
	a, out, errb := testApp(t)
	f := &store.File{}
	f.Put(&store.Token{Name: "OPENAI_API_KEY", Provider: "openai", Env: []string{"OPENAI_API_KEY"}, StandIn: true})
	saveKeys(t, f)
	t.Setenv("OCLUSO_TEST_TOUCHID", "/nonexistent/helper") // any question would fail
	if code := a.Run([]string{"edit", "OPENAI_API_KEY", "--level", "standard"}); code == 0 {
		t.Fatalf("lowered from Never handed out without Touch ID: %s", out)
	}
	if g, _ := store.Load(config.TokensFile()); !g.Get("OPENAI_API_KEY").StandIn {
		t.Fatalf("a refused lowering changed the key")
	}
	_ = errb
}

// ocluso level --json is what the app shows.
func TestLevelJSON(t *testing.T) {
	a, out, errb := testApp(t)
	f := &store.File{}
	f.Put(&store.Token{Name: "GITHUB_TOKEN", Provider: "github", Env: []string{"GITHUB_TOKEN"}, Commands: []string{"gh"}, Level: store.LevelNever})
	f.Put(&store.Token{Name: "OPENAI_API_KEY", Provider: "openai", Env: []string{"OPENAI_API_KEY"}})
	saveKeys(t, f)
	if code := a.Run([]string{"level", "--json"}); code != 0 {
		t.Fatalf("%d %s", code, errb)
	}
	var got struct {
		Floor  string
		Levels []struct{ ID, Title, Stops, Costs string }
		Keys   []levelKey
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Floor != store.LevelStandard || len(got.Levels) != 5 || len(got.Keys) != 2 {
		t.Fatalf("%s", out)
	}
	gh, ai := got.Keys[0], got.Keys[1]
	if gh.Level != store.LevelNever || !gh.Falls || !strings.Contains(gh.Why, "stand-in") || gh.Lowering != "touch-id" || gh.Tools[0] != "gh" {
		t.Errorf("a GitHub token at Never handed out falls back, and says why: %+v", gh)
	}
	// Only a test build has a Touch ID helper (e2e has the rest).
	enforced, reach, gaps := store.LevelAsk, store.LevelAsk, 3 // never, sealed (no holder here), vault
	if touchHere() != nil {
		enforced, reach, gaps = "refused", store.LevelStandard, 4
	}
	if gh.Enforced != enforced || gh.Reach != reach || len(gh.WhyNot) != gaps || gh.WhyNot[gaps-1].Level != store.LevelVault {
		t.Errorf("without Touch ID it is refused, with it asked first: %+v", gh)
	}
	if ai.Level != store.LevelStandard || ai.Reach != store.LevelNever || !strings.Contains(ai.ReachHow, "stand-in") || ai.Lowering != "nothing" {
		t.Errorf("an OpenAI key could have a stand-in: %+v", ai)
	}
}

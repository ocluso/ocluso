package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/store"
)

func TestWhichAndUseJSON(t *testing.T) {
	real := func(d string) string { p, _ := filepath.EvalSymlinks(d); return p }
	client, shop, gone := real(t.TempDir()), real(t.TempDir()), filepath.Join(t.TempDir(), "gone")
	a, run := impactSetup(t, []*store.Token{
		{Name: "mine", Env: []string{"OPENAI_API_KEY"}}, // linked to no command
		{Name: "shop-key", Env: []string{"OPENAI_API_KEY"}, Only: []string{shop}, Elsewhere: store.ElsewhereTouchID},
		{Name: "client-key", Env: []string{"CLIENT_KEY"}},
		{Name: "GH", Env: []string{"GITHUB_TOKEN"}, Commands: []string{"gh"}},
	}, nil)
	if err := store.Update(config.TokensFile(), func(f *store.File) error {
		f.Settings.Repos = map[string]map[string]string{client: {"OPENAI_API_KEY": "client-key"}, gone: {"GITHUB_TOKEN": "nope"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(client, "src")
	os.Mkdir(sub, 0o755)
	a.Agent, a.AgentName = true, "codex" // names only, so agents may look

	js, code := run("which", "$OPENAI_API_KEY", "--json")
	var w whichView
	if err := json.Unmarshal([]byte(js), &w); err != nil || code != 0 {
		t.Fatalf("%d %v: %s", code, err, js)
	}
	if len(w.Keys) != 3 || w.Keys[2].Name != "shop-key" || w.Keys[2].Elsewhere != "touch-id" || w.Keys[1].Elsewhere != "" {
		t.Errorf("keys: %+v", w.Keys)
	}
	rows := map[string]*whichFolder{"": w.AnyOther}
	for _, r := range w.Folders {
		rows[r.Folder] = r
	}
	if len(rows) != 3 {
		t.Errorf("folders: %s", js)
	}
	for d, want := range map[string]whichGot{
		"":     {Key: "mine", Why: "everywhere", ByName: true},
		client: {Key: "client-key", Why: "use", At: client, Run: true},
		shop:   {Key: "shop-key", Why: "only", At: shop, Run: true},
	} {
		if r := rows[d]; r == nil || len(r.Gets) != 1 {
			t.Errorf("%q: %+v", d, r)
		} else if g := r.Gets[0]; g.Key != want.Key || g.Why != want.Why || g.At != want.At || g.Status != "given" || g.Run != want.Run || g.ByName != want.ByName || g.Commands == nil {
			t.Errorf("%q: got %+v, want %+v", d, g, want)
		}
	}
	if text, _ := run("which", "OPENAI_API_KEY"); !strings.Contains(text, "only ocluso run -t mine") || !strings.Contains(text, "Touch ID each time elsewhere") {
		t.Errorf("text:\n%s", text)
	}
	if text, code := run("which", "shop-key"); code != exitUsage || !strings.Contains(text, "ocluso which OPENAI_API_KEY") {
		t.Errorf("a key's name: %d %s", code, text)
	}
	if text, code := run("which", "NOTHING"); code != 0 || !strings.Contains(text, "No key gives $NOTHING") {
		t.Errorf("unknown variable: %d %s", code, text)
	}
	if _, code := run("which"); code != exitUsage {
		t.Errorf("no variable: %d", code)
	}

	uses := func(args ...string) map[string]useView {
		t.Helper()
		js, code := run(args...)
		var v struct{ Folders []useView }
		if err := json.Unmarshal([]byte(js), &v); err != nil || code != 0 || v.Folders == nil {
			t.Fatalf("%v: %d %v: %s", args, code, err, js)
		}
		out := map[string]useView{}
		for _, x := range v.Folders {
			out[x.Folder] = x
		}
		return out
	}
	all := uses("use", "--all", "--json")
	if c := all[client]; len(all) != 2 || !c.Exists || len(c.Choices) != 1 || c.Choices[0].Usual != "OPENAI_API_KEY" || c.Choices[0].Key != "client-key" || !c.Choices[0].Stored || c.Choices[0].SetIn != "" {
		t.Errorf("use --all: %+v", all)
	}
	if g := all[gone]; g.Exists || len(g.Choices) != 1 || g.Choices[0].Stored || strings.Join(g.Choices[0].Variables, ",") != "GH_TOKEN,GITHUB_TOKEN" {
		t.Errorf("a folder and key that are gone: %+v", g)
	}
	t.Chdir(sub) // a choice of the folder above
	if here := uses("use", "--json")[sub]; len(here.Choices) != 1 || here.Choices[0].SetIn != client {
		t.Errorf("use --json below the folder: %+v", here)
	}
	t.Chdir(shop)
	if here := uses("use", "--json")[shop]; here.Choices == nil || len(here.Choices) != 0 {
		t.Errorf("use --json with no choice: %+v", here)
	}
}

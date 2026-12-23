package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// oldSave is what ocluso 0.3.1 does to tokens.json: it keeps the fields it
// knows and drops the rest.
func oldSave(t *testing.T, path string, change func(tokens []map[string]any)) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Version  int              `json:"version"`
		Settings map[string]any   `json:"settings"`
		Tokens   []map[string]any `json:"tokens"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	only := func(m map[string]any, known string) {
		for k := range m {
			if !strings.Contains(" "+known+" ", " "+k+" ") {
				delete(m, k)
			}
		}
	}
	only(d.Settings, "warn_days extra_shims backend op_vault repos mcp print_key commit_hooks")
	for _, x := range d.Tokens {
		only(x, "name env command_env provider api_url commands store aws_profile from repo last_print stand_in agent_denied agents_allowed note created_at rotated_at expires_at expiry_source rotate_every_days warn_days check last_check replaced")
	}
	if change != nil {
		change(d.Tokens)
	}
	b, _ = json.Marshal(d)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func sample() *File {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f := &File{Version: 1, Settings: Settings{KubeProtected: []KubeCluster{{Context: "prod", Server: "https://p"}}, KubeShims: []string{"kubectl"}, KubeClients: []string{"/x"}}}
	f.Put(&Token{ID: "00000000000000a1", Name: "AI", CreatedAt: at, Store: "macos-keychain", StandIn: true, BaseURL: "https://ai.corp/v1", CAFile: "/ca", CASum: "s", Headers: []string{"A: b"}})
	f.Put(&Token{ID: "00000000000000a2", Name: "LOCKED", CreatedAt: at, Store: "touch-id", KeptIn: "1password"})
	f.Put(&Token{ID: "00000000000000a3", Name: "PLAIN", CreatedAt: at})
	f.Put(&Token{ID: "00000000000000a4", Name: "kube-prod", CreatedAt: at, AgentDenied: true, Kube: &KubeLogin{User: "u", Cert: "CERT", Key: "EC", Clusters: []KubeCluster{{Context: "prod"}}, Files: []string{"/k"}}})
	return f
}

func text(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestOldVersionKeepsDetails(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tokens.json")
	want := sample()
	if err := Save(p, want); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	for _, s := range []string{"CERT", "ai.corp", "kube_protected", "kept_in"} {
		if strings.Contains(string(b), s) {
			t.Errorf("%s is in the file 0.3 writes", s)
		}
	}
	// 0.3 doesn't know these stores, so it can't read the values.
	if strings.Count(string(b), `"store": "needs-ocluso-0.4:`) != 2 {
		t.Errorf("not closed to 0.3: %s", b)
	}
	for range 3 {
		oldSave(t, p, nil)
		got, err := Load(p)
		if err != nil || text(got) != text(want) {
			t.Fatalf("%v\ngot  %s\nwant %s", err, text(got), text(want))
		}
		if err := Save(p, got); err != nil {
			t.Fatal(err)
		}
	}
	// An entry 0.3 replaced is another one; the old details are kept aside.
	oldSave(t, p, func(ts []map[string]any) {
		ts[3]["created_at"], ts[3]["store"] = "2026-12-05T00:00:00Z", "macos-keychain"
	})
	f, err := Load(p)
	if err != nil || f.Get("kube-prod").Kube != nil || f.Get("kube-prod").Incomplete() {
		t.Fatalf("%v %s", err, text(f.Get("kube-prod")))
	}
	f.Get("kube-prod").BaseURL = "https://other"
	Save(p, f)
	b, _ = os.ReadFile(extraPath(p))
	if !strings.Contains(string(b), "CERT") || !strings.Contains(string(b), "kube-prod@2026-12-01") {
		t.Errorf("the certificate is lost: %s", b)
	}
	f, _ = Load(p)
	f.Remove("AI")
	Save(p, f)
	if b, _ = os.ReadFile(extraPath(p)); strings.Contains(string(b), "ai.corp") {
		t.Error("details of a deleted entry stay behind")
	}
}

func TestMissingDetailsFailClosed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tokens.json")
	Save(p, sample())
	os.Remove(extraPath(p))
	f, err := Load(p)
	if err != nil || !f.Get("AI").Incomplete() || !f.Get("kube-prod").Incomplete() || f.Get("PLAIN").Incomplete() || f.Get("AI").RealStore() != "macos-keychain" {
		t.Fatalf("%v %s", err, text(f))
	}
	Save(p, f) // stays closed
	if f, _ = Load(p); !f.Get("AI").Incomplete() {
		t.Error("opened by saving")
	}
	f.Get("AI").BaseURL = "https://again"
	Save(p, f)
	if f, _ = Load(p); f.Get("AI").Incomplete() || f.Get("AI").Store != "macos-keychain" {
		t.Error("not usable after setting it again")
	}
	os.WriteFile(extraPath(p), []byte("{"), 0o600)
	if _, err := Load(p); err == nil {
		t.Error("a damaged second file was ignored")
	}
}

// A 0.4 development build had everything in one file.
func TestOneFileIsSplit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tokens.json")
	b, _ := json.Marshal(sample())
	os.WriteFile(p, b, 0o600)
	f, err := Load(p)
	if err != nil || text(f) != text(sample()) {
		t.Fatalf("%v %s", err, text(f))
	}
	Save(p, f)
	if f, _ = Load(p); text(f) != text(sample()) {
		t.Errorf("after: %s", text(f))
	}
}

func TestNewerFieldsSurvive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tokens.json")
	first := sample()
	first.Get("PLAIN").Check = &CustomCheck{Command: "true"}
	Save(p, first)
	for _, file := range []string{p, extraPath(p)} {
		b, _ := os.ReadFile(file)
		s := strings.Replace(string(b), `"version": 1`, `"version": 1, "new_top": {"a": [1]}`, 1)
		s = strings.Replace(s, `"created_at"`, `"new_field": "x", "created_at"`, 1)
		s = strings.Replace(s, `"settings": {`, `"settings": {"new_setting": true,`, 1)
		s = strings.Replace(s, `"command": "true"`, `"new_check": 1, "command": "true"`, 1)
		s = strings.Replace(s, `"cert":`, `"new_kube": 5, "cert":`, 1)
		s = strings.NewReplacer("{\"new_setting\": true,}", "{\"new_setting\": true}").Replace(s)
		if !json.Valid([]byte(s)) {
			t.Fatal(s)
		}
		os.WriteFile(file, []byte(s), 0o600)
	}
	for range 2 {
		if err := Update(p, func(f *File) error { f.Get("PLAIN").Note += "n"; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	main, _ := os.ReadFile(p)
	extra, _ := os.ReadFile(extraPath(p))
	for _, k := range []string{"new_field", "new_setting", "new_top"} {
		if strings.Count(string(main), k) != 1 || strings.Count(string(extra), k) != 1 {
			t.Errorf("%s: %s\n%s", k, main, extra)
		}
	}
	if strings.Count(string(main), "new_check") != 1 {
		t.Errorf("new_check: %s", main)
	}
	if strings.Count(string(extra), "new_kube") != 1 {
		t.Errorf("new_kube: %s", extra)
	}
}

// Readers without the lock never see half of a change.
func TestReadWhileSaving(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tokens.json")
	Save(p, sample())
	var wg sync.WaitGroup
	stop := make(chan bool)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			Update(p, func(f *File) error {
				n := fmt.Sprint("k", i%3)
				if !f.Remove(n) {
					f.Put(&Token{Name: n, CreatedAt: time.Now(), Kube: &KubeLogin{Cert: "c"}})
				}
				return nil
			})
		}
	}()
	for range 500 {
		f, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range f.Tokens {
			if x.Incomplete() || strings.HasPrefix(x.Name, "k") && x.Kube == nil {
				t.Fatalf("half a change: %s", text(x))
			}
		}
	}
	close(stop)
	wg.Wait()
}

// The shims that watch over protected contexts survive a 0.3 that rebuilds
// shims, and are not taken for commands the user added.
func TestKubeMark(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tokens.json")
	f := sample()
	f.Settings.ExtraShims, f.Settings.KubeShims = []string{"helm", "npm"}, []string{"helm", "kubectl"}
	f.Settings.Repos = map[string]map[string]string{"/r": {"A": "B"}}
	want := text(f)
	Save(p, f)
	if text(f) != want {
		t.Error("Save changed its argument")
	}
	oldSave(t, p, nil)
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), `"extra_shims":["helm","kubectl","npm"]`) {
		t.Errorf("0.3 would delete the shims: %s", b)
	}
	got, err := Load(p)
	if err != nil || text(got) != want || got.Settings.KubeLost {
		t.Fatalf("%v\ngot  %s\nwant %s", err, text(got), want)
	}
	// Without the second file it is known that something was protected.
	os.Remove(extraPath(p))
	for range 2 {
		if f, err = Load(p); err != nil || !f.Settings.KubeLost || strings.Join(f.Commands(), " ") != "helm kubectl npm" || strings.Join(f.Settings.ExtraShims, " ") != "helm npm" {
			t.Fatalf("%v %+v", err, f.Settings)
		}
		Save(p, f)
	}
	f.Settings.KubeLost, f.Settings.KubeShims = false, nil
	Save(p, f)
	if f, _ = Load(p); f.Settings.KubeLost || len(f.Settings.Repos) != 1 {
		t.Errorf("%+v", f.Settings)
	}
}

// Headers don't turn a company's key without its address into the provider's,
// and neither does a tokens.json from before the address was set.
func TestAddressIsNeeded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tokens.json")
	f := sample()
	Save(p, f)
	full, _ := os.ReadFile(p)
	os.Remove(extraPath(p))
	f, _ = Load(p)
	f.Get("AI").Headers, f.Get("AI").CAFile = []string{"X: y"}, "/ca"
	Save(p, f)
	if f, _ = Load(p); !f.Get("AI").Incomplete() {
		t.Error("headers made it complete")
	}
	os.Remove(extraPath(p))
	f = sample()
	f.Get("PLAIN").Headers = []string{"X: y"} // a provider's own key may have some
	Save(p, f)
	if f, _ = Load(p); f.Get("PLAIN").Incomplete() || len(f.Get("PLAIN").Headers) != 1 {
		t.Error(text(f.Get("PLAIN")))
	}
	before := strings.ReplaceAll(string(full), needs04, "")
	os.WriteFile(p, []byte(before), 0o600)
	before = strings.ReplaceAll(before, `"stand_in": true,`, "")
	os.WriteFile(p, []byte(before), 0o600)
	if f, _ = Load(p); f.Get("AI").BaseURL == "" || !f.Get("AI").StandIn || f.Get("kube-prod").Kube == nil {
		t.Errorf("a backup of tokens.json: %s", text(f))
	}
}

// An ocluso 0.3 that is still running must not switch off sending the log.
func TestOldVersionKeepsLogTo(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tokens.json")
	f := sample()
	f.Settings.LogTo = &LogTo{URL: "https://logs.example.com/in", Level: "full"}
	if err := Save(p, f); err != nil {
		t.Fatal(err)
	}
	oldSave(t, p, nil)
	f, err := Load(p)
	if err != nil || f.Settings.LogTo == nil || f.Settings.LogTo.Level != "full" {
		t.Fatalf("lost: %+v %v", f.Settings.LogTo, err)
	}
	f.Settings.LogTo = nil
	if err := Save(p, f); err != nil {
		t.Fatal(err)
	}
	if f, err = Load(p); err != nil || f.Settings.LogTo != nil {
		t.Fatalf("off must stay off: %+v %v", f.Settings.LogTo, err)
	}
}

// A Cloudflare or Tailscale key that only makes keys for the hour is in a store
// that ocluso 0.10 to 0.15 don't know: they would hand it out itself. This
// one reads it as it was, and an AWS key is as before.
func TestNewShortLivedHidden(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tokens.json")
	at := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	f := &File{Tokens: []*Token{
		{Name: "CF", Env: []string{"CF"}, Provider: "cloudflare", Store: "touch-id", ShortLived: true, ShortPolicies: json.RawMessage(`[{"effect":"allow"}]`), CreatedAt: at},
		{Name: "AWS_SECRET_ACCESS_KEY", Env: []string{"AWS_SECRET_ACCESS_KEY"}, Provider: "aws", ShortLived: true, CreatedAt: at},
	}}
	if err := Save(p, f); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), `"store": "needs-ocluso-0.4:needs-ocluso-0.16:touch-id"`) || !strings.Contains(string(raw), `"store": "needs-ocluso-0.4:"`) {
		t.Fatalf("%s", raw)
	}
	// What 0.10 to 0.15 make of it: the first marker taken off, the second unknown.
	old := (&Token{Store: "needs-ocluso-0.16:touch-id"}).Store
	if old == "touch-id" {
		t.Fatal("an old version could read it")
	}
	g, err := Load(p)
	if err != nil || g.Get("CF").Store != "touch-id" || g.Get("CF").Incomplete() || !strings.Contains(text(g.Get("CF")), `"short_policies":[{"effect":"allow"}]`) || g.Get("AWS_SECRET_ACCESS_KEY").Store != "" {
		t.Fatalf("%v %s", err, text(g))
	}
	if err := Save(p, g); err != nil {
		t.Fatal(err)
	}
	raw2, _ := os.ReadFile(p)
	if !strings.Contains(string(raw2), `"store": "needs-ocluso-0.4:needs-ocluso-0.16:touch-id"`) {
		t.Fatalf("saved again: %s", raw2)
	}
}

// An older ocluso that drops ask_to_push from tokens.json must not let a
// GitHub key push without a question.
func TestOldVersionKeepsAskToPush(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tokens.json")
	f := &File{Tokens: []*Token{{Name: "GITHUB_TOKEN", Env: []string{"GITHUB_TOKEN"}, Provider: "github", AskToPush: true, CreatedAt: time.Now().UTC().Truncate(time.Second)}}}
	if err := Save(p, f); err != nil {
		t.Fatal(err)
	}
	oldSave(t, p, nil)
	g, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !g.Get("GITHUB_TOKEN").AskToPush {
		t.Error("ask_to_push was lost")
	}
	g.Get("GITHUB_TOKEN").AskToPush = false // switched off by the user: stays off
	if err := Save(p, g); err != nil {
		t.Fatal(err)
	}
	if h, _ := Load(p); h.Get("GITHUB_TOKEN").AskToPush {
		t.Error("switched off, and back on")
	}
}

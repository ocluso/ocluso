package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestHacked(t *testing.T) {
	s := newSandbox(t)
	out, _, code := s.tw("", nil, "hacked")
	must(t, code == 0 && strings.Contains(out, "ocluso report"), "empty: %s", out)
	ai, gh := randomToken("zz", 34)+"1", randomToken("ghp_", 35)+"2"
	s.tw(ai, nil, "add", "OPENAI_API_KEY", "--provider", "openai")
	s.tw(gh, nil, "add", "GITHUB_TOKEN")
	out, errb, code := s.tw("", nil, "hacked")
	t.Log(out)
	must(t, code == 0 && strings.Index(out, " 1. GITHUB_TOKEN") > 0 && strings.Index(out, " 2. OPENAI_API_KEY") > 0 && strings.Contains(out, "github.com"), "order: %s %s", out, errb)
	s.tw(randomToken("ghp_", 35)+"3", nil, "rotate", "GITHUB_TOKEN")
	out, _, _ = s.tw("", nil, "hacked")
	must(t, strings.Contains(out, " 1. OPENAI_API_KEY") && strings.Contains(out, "replace it again):\n  GITHUB_TOKEN"), "progress: %s", out)
	_, _, code = s.tw("", []string{"CLAUDECODE=1"}, "hacked")
	must(t, code != 0, "agents may not ask")
}

// The AI tools on this computer are named, with where to end their logins,
// with or without keys in ocluso.
func TestHackedAITools(t *testing.T) {
	s := newSandbox(t)
	login := randomToken("zz", 40)
	s.writeMode(".codex/auth.json", `{"tokens":{"refresh_token":"`+login+`"}}`, 0o600)
	s.writeMode(".gemini/settings.json", `{}`, 0o600)
	out, errb, code := s.tw("", nil, "hacked")
	must(t, code == 0 && strings.Contains(out, "ocluso report") && strings.Contains(out, "AI tools on this computer") && strings.Contains(out, "  Codex: ") && strings.Contains(out, "codex logout") &&
		strings.Contains(out, "in plain text in ~/.codex/auth.json") && strings.Contains(out, "  Gemini CLI: myaccount.google.com/linkedapps") && !strings.Contains(out, "Claude Code:"), "no keys: %s%s", out, errb)
	s.tw(randomToken("ghp_", 35)+"2", nil, "add", "GITHUB_TOKEN")
	out, _, _ = s.tw("", nil, "hacked")
	must(t, strings.Index(out, " 1. GITHUB_TOKEN") > 0 && strings.Index(out, "AI tools on this computer") > strings.Index(out, " 1. GITHUB_TOKEN"), "after the keys: %s", out)
	var got struct {
		AI []struct{ Tool, Name, End, File string } `json:"ai_tools"`
	}
	out, _, code = s.tw("", nil, "hacked", "--json")
	must(t, code == 0 && json.Unmarshal([]byte(out), &got) == nil && len(got.AI) == 2 && got.AI[0].Tool == "codex" && got.AI[0].File == "~/.codex/auth.json" && got.AI[1].Tool == "gemini" && got.AI[1].File == "", "json: %s", out)
	for _, o := range s.outputs {
		must(t, !strings.Contains(o, login), "the login was printed")
	}
}

func TestHackedCancel(t *testing.T) {
	s := newSandbox(t)
	keys := map[string]string{"LAB": randomToken("zz", 30), "STUBBORN": randomToken("zz", 30), "NEW": randomToken("zz", 30)}
	var mu sync.Mutex
	dead := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		k := r.Header.Get("PRIVATE-TOKEN")
		switch {
		case dead[k]:
			w.WriteHeader(401)
		case r.Method == "DELETE" && k == keys["STUBBORN"]:
			w.WriteHeader(400)
		case r.Method == "DELETE":
			dead[k] = true
			w.WriteHeader(204)
		default:
			w.Write([]byte(`{"name":"t","scopes":["api"],"active":true,"username":"me"}`))
		}
	}))
	defer srv.Close()
	for n, v := range keys {
		_, errb, code := s.tw(v, nil, "add", n, "--provider", "gitlab", "--api-url", srv.URL)
		must(t, code == 0, "add: %s", errb)
	}
	s.tw(randomToken("zz", 34), nil, "add", "OPENAI_API_KEY", "--provider", "openai")
	fresh := randomToken("zz", 30)
	s.tw(fresh, nil, "rotate", "NEW")
	s.tw("", nil, "run", "-t", "LAB", "--", "true")

	out, _, _ := s.tw("", nil, "hacked")
	must(t, strings.Contains(out, "can cancel 2 of them") && strings.Contains(out, "Given to a command once since then"), "list: %s", out)
	out, errb, code := s.tw("", nil, "hacked", "--cancel")
	must(t, code != 0 && strings.Contains(errb, "nothing was cancelled") && len(dead) == 0, "must ask: %s%s", out, errb)
	out, _, code = s.tw("", nil, "hacked", "--cancel", "--dry-run")
	must(t, code == 0 && len(dead) == 0 && strings.Contains(out, "LAB") && strings.Index(out, "NEW") > strings.Index(out, "so left alone"), "dry run: %s", out)
	_, _, code = s.tw("", []string{"CLAUDECODE=1"}, "hacked", "--cancel", "--yes")
	must(t, code != 0 && len(dead) == 0, "agents may not cancel keys")

	out, errb, code = s.tw("", nil, "hacked", "--cancel", "--yes")
	t.Log(out)
	must(t, code == 1 && dead[keys["LAB"]] && !dead[fresh] && len(dead) == 1, "cancelled the wrong ones: %s%s", out, errb)
	must(t, strings.Contains(out, "it no longer works") && strings.Contains(out, "STILL LIVE STUBBORN") && strings.Contains(out, "platform.openai.com"), "result: %s", out)
	out, _, _ = s.tw("", nil, "hacked")
	must(t, strings.Contains(out, "can cancel 1 of them") && strings.Contains(out, "Cancelled "), "after: %s", out)
	out, _, _ = s.tw("", nil, "log", "--event", "cancel")
	must(t, strings.Contains(out, "LAB"), "log: %s", out)

	// A new value is a new key.
	s.tw(randomToken("zz", 30), nil, "rotate", "LAB")
	out, _, _ = s.tw("", nil, "hacked", "--json")
	must(t, !strings.Contains(out, "cancelled_at"), "still marked: %s", out)
	for _, v := range keys {
		s.assertNoLeak(v)
	}
}

// Found by review: the thief's key is what has to go, not the one that replaced it.
func TestCancelSparesTheNewKey(t *testing.T) {
	s := newSandbox(t)
	set, _ := standIns(t, s)
	old, now := randomToken("zz9", 34), randomToken("zz8", 34)
	var mu sync.Mutex
	var gone []string
	code := false // wants a one-time code
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "DELETE" && code:
			w.WriteHeader(401)
		case r.Method == "DELETE":
			gone = append(gone, r.Header.Get("PRIVATE-TOKEN"))
			w.WriteHeader(204)
		case len(gone) > 0 && gone[len(gone)-1] == r.Header.Get("PRIVATE-TOKEN"):
			w.WriteHeader(401)
		default:
			w.Write([]byte(`{"name":"t","active":true,"username":"me"}`))
		}
	}))
	defer srv.Close()
	set("secret_githubtoken", old+"\n")
	_, errb, rc := s.tw("", nil, "add", "SHARED", "--from", "vault://secret/github#token", "--provider", "gitlab", "--api-url", srv.URL)
	must(t, rc == 0, "add: %s", errb)
	set("secret_githubtoken", now+"\n") // a colleague was quicker
	out, _, _ := s.tw("", nil, "hacked", "--cancel", "--yes")
	must(t, len(gone) == 0 && strings.Contains(out, "there is a new key in HashiCorp Vault"), "cancelled the new key: %s", out)

	first, second := randomToken("zz7", 34), randomToken("zz6", 34)
	s.tw(first, nil, "add", "MINE", "--provider", "gitlab", "--api-url", srv.URL)
	s.tw("", nil, "check", "MINE")
	list, _, _ := s.tw("", nil, "hacked", "--json")
	i := strings.Index(list, `"name":"MINE"`)
	j := strings.Index(list[i:], `"stamp":"`) + i + len(`"stamp":"`)
	stamp := list[j : j+12]
	s.tw(second, nil, "rotate", "MINE")
	out, _, _ = s.tw("", nil, "hacked", "--cancel", "MINE", "--stamp", "MINE="+stamp, "--yes")
	must(t, len(gone) == 0 && strings.Contains(out, "replaced while you were looking"), "the app's old list: %s", out)
	code = true
	out, _, _ = s.tw("", nil, "hacked", "--cancel", "MINE", "--yes")
	must(t, strings.Contains(out, "STILL LIVE MINE") && strings.Contains(out, "one-time code"), "a 401 is no proof: %s", out)
	s.assertNoLeak(now)
}

// A key in another manager is open to agents as well.
func TestProtectKeysKeptElsewhere(t *testing.T) {
	s := newSandbox(t)
	set, _ := standIns(t, s)
	set("secret_githubtoken", randomToken("zz9", 34)+"\n")
	_, errb, code := s.tw("", nil, "add", "DB_PROD", "--from", "vault://secret/github#token")
	must(t, code == 0, "add: %s", errb)
	out, errb, code := s.tw("", nil, "protect", "--yes")
	must(t, code == 0 && strings.Contains(out, "DB_PROD"), "protect: %s%s", out, errb)
	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "run", "-t", "DB_PROD", "--", "true")
	must(t, code != 0, "an agent got it: %s", errb)
}

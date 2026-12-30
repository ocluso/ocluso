package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"
)

// e2eTailscale is Tailscale's OAuth token endpoint for one client.
type e2eTailscale struct {
	mu     sync.Mutex
	srv    *httptest.Server
	made   []string
	refuse bool
}

func newE2ETailscale(t *testing.T, id, secret string) *e2eTailscale {
	ts := &e2eTailscale{}
	ts.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		r.ParseForm()
		if r.URL.Path != "/api/v2/oauth/token" || ts.refuse || r.PostForm.Get("client_id") != id || r.PostForm.Get("client_secret") != secret {
			w.WriteHeader(401)
			io.WriteString(w, `{"error":"invalid_client"}`)
			return
		}
		v := randomToken("tskey-", 40)
		ts.made = append(ts.made, v)
		json.NewEncoder(w).Encode(map[string]any{"access_token": v, "token_type": "Bearer", "expires_in": 3600})
	}))
	t.Cleanup(ts.srv.Close)
	return ts
}

func (ts *e2eTailscale) count() (int, string) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if len(ts.made) == 0 {
		return 0, ""
	}
	return len(ts.made), ts.made[len(ts.made)-1]
}

func TestShortLivedTailscale(t *testing.T) {
	x, _, _ := newTimedBox(t)
	id, secret := "k"+randomToken("", 12)+"CNTRL", "tskey-client-"+randomToken("", 40)
	ts := newE2ETailscale(t, id, secret)
	x.env = append(x.env, "OCLUSO_TEST_TAILSCALE="+ts.srv.URL)
	out, code := x.do(id, "add", "TAILSCALE_OAUTH_CLIENT_ID", "--for", "apicall")
	must(t, code == 0 && !strings.Contains(out, "Tailscale can"), "%s", out)
	out, code = x.do(secret, "add", "TAILSCALE_OAUTH_CLIENT_SECRET", "--for", "apicall")
	must(t, code == 0 && strings.Contains(out, "Tailscale can make keys that end after an hour") && strings.Contains(out, "ocluso edit TAILSCALE_OAUTH_CLIENT_SECRET --short-lived"), "the offer: %s", out)
	must(t, len(x.prompts()) == 0, "a pipe was asked")
	out, _ = x.do("", "report")
	must(t, strings.Contains(out, "Could be short-lived") && strings.Contains(out, "TAILSCALE_OAUTH_CLIENT_SECRET") && !strings.Contains(out, "TAILSCALE_OAUTH_CLIENT_ID "), "report: %s", out)
	js, _ := x.do("", "report", "--json")
	must(t, strings.Contains(js, `"could_be_short_lived":[{"name":"TAILSCALE_OAUTH_CLIENT_SECRET","provider":"tailscale"`), "report --json: %s", js)
	out, code = x.agent("edit", "TAILSCALE_OAUTH_CLIENT_SECRET", "--short-lived")
	must(t, code != 0, "an agent turned it on: %s", out)

	out, code = x.do("", "edit", "TAILSCALE_OAUTH_CLIENT_SECRET", "--short-lived")
	must(t, code == 0 && strings.Contains(out, "asks for Touch ID from now on") && strings.Contains(out, "once per 1 hour"), "edit: %s", out)
	must(t, x.stored("ocluso-touch-id", "TAILSCALE_OAUTH_CLIENT_SECRET") && !x.stored("ocluso", "TAILSCALE_OAUTH_CLIENT_SECRET"), "the secret is not behind Touch ID")
	must(t, len(x.prompts()) == 1, "turning on Touch ID proves it once")
	out, _ = x.do("", "report")
	must(t, !strings.Contains(out, "Could be short-lived"), "still offered: %s", out)

	script := `[ -n "$TAILSCALE_API_KEY" ] && echo "key=$TAILSCALE_API_KEY"; echo "id=${TAILSCALE_OAUTH_CLIENT_ID:-none} secret=${TAILSCALE_OAUTH_CLIENT_SECRET:-none}"; [ "$TAILSCALE_API_KEY" = "$WANT" ] && echo MATCH`
	use := func(env ...string) (string, string) {
		t.Helper()
		cmd := []string{"run", "-t", "TAILSCALE_OAUTH_CLIENT_ID", "-t", "TAILSCALE_OAUTH_CLIENT_SECRET", "--", "sh", "-c", script}
		o, e, _ := x.run(x.home, "", x.sandbox.env(append(append([]string{}, x.env...), env...)...), twBin, cmd...)
		return o, e
	}
	o, e := use()
	n, made := ts.count()
	must(t, n == 1 && strings.Contains(o, "key=[REDACTED") && strings.Contains(o, "id=none secret=none"), "first use: %d %s%s", n, o, e)
	must(t, len(x.prompts()) == 1, "the first use asks once")
	o, _ = use("WANT=" + made)
	n2, _ := ts.count()
	must(t, n2 == 1 && strings.Contains(o, "MATCH"), "not the same key inside the window: %d %s", n2, o)
	must(t, len(x.prompts()) == 0, "asked again inside the window")

	// An AI agent's conversation has its own approval, and its own key.
	o, _ = use(claude1...)
	n, _ = ts.count()
	must(t, n == 2 && strings.Contains(o, "key=[REDACTED"), "agent: %d %s", n, o)
	p := x.prompts()
	must(t, len(p) == 1 && strings.Contains(p[0], "claude"), "agent prompts: %q", p)

	// A shim: the linked command gets the key too, without asking again.
	_, errb, _ := x.run(x.home, "", x.sandbox.env(x.env...), twBin, "shim-exec", "apicall")
	n, _ = ts.count()
	must(t, n == 2 && len(x.prompts()) == 0, "the shim asked, or made another key: %d %s", n, errb)

	// Locked: the key for the hour goes with the approval.
	x.do("", "lock")
	use()
	n, _ = ts.count()
	must(t, n == 3 && len(x.prompts()) == 1, "after lock: %d", n)

	// Tailscale refuses: the command gets neither the client nor a key.
	x.do("", "lock")
	ts.mu.Lock()
	ts.refuse = true
	ts.mu.Unlock()
	o, e = use()
	must(t, !strings.Contains(o, "key=") && strings.Contains(e, "does not accept the OAuth client"), "refused: %s%s", o, e)
	os.WriteFile(filepath.Join(x.fakebin, "apicall"), []byte("#!/bin/sh\n"+script+"\n"), 0o755)
	o, e, _ = x.run(x.home, "", x.sandbox.env(x.env...), twBin, "shim-exec", "apicall")
	must(t, o == "" && strings.Contains(e, "not run: apicall") && strings.Contains(e, "not injected"), "shim, refused: %s%s", o, e)
	x.do("", "shims", "optional", "apicall")
	o, e, _ = x.run(x.home, "", x.sandbox.env(x.env...), twBin, "shim-exec", "apicall")
	must(t, strings.Contains(o, "id=none secret=none") && !strings.Contains(o, "key=") && strings.Contains(e, "not injected"), "shim, refused, optional: %s%s", o, e)

	// The log says each key that was made, never a value.
	log, _ := os.ReadFile(filepath.Join(x.conf, "audit.log"))
	must(t, strings.Count(string(log), `"event":"mint"`) == 3 && strings.Contains(string(log), `"via":"tailscale"`), "log: %s", log)
	for _, v := range append([]string{secret}, ts.made...) {
		must(t, !strings.Contains(string(log), v), "a value in the log")
	}

	// Turned off: commands get the client itself again (after Touch ID).
	ts.refuse = false
	out, code = x.do("", "edit", "TAILSCALE_OAUTH_CLIENT_ID", "--no-short-lived")
	must(t, code == 0, "%s", out)
	x.prompts()
	o, _ = use()
	must(t, strings.Contains(o, "id=[REDACTED") && strings.Contains(o, "secret=[REDACTED") && !strings.Contains(o, "key="), "off: %s", o)
	x.prompts()
}

// e2eCloudflare is a user's API tokens at Cloudflare.
type e2eCloudflare struct {
	mu       sync.Mutex
	srv      *httptest.Server
	ids      map[string]string // value -> id
	policies map[string]string // id -> policies
	expired  map[string]bool
	made     []string // values
	deleted  []string
}

func newE2ECloudflare(t *testing.T) *e2eCloudflare {
	cf := &e2eCloudflare{ids: map[string]string{}, policies: map[string]string{}, expired: map[string]bool{}}
	cf.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cf.mu.Lock()
		defer cf.mu.Unlock()
		id := cf.ids[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		path := strings.TrimPrefix(r.URL.Path, "/client/v4")
		if id == "" || cf.expired[id] {
			w.WriteHeader(401)
			io.WriteString(w, `{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}],"result":null}`)
			return
		}
		makes := strings.Contains(cf.policies[id], "API Tokens Write")
		switch {
		case r.Method == "GET" && path == "/user/tokens/verify":
			io.WriteString(w, `{"success":true,"result":{"id":"`+id+`","status":"active"}}`)
		case r.Method == "GET" && strings.HasPrefix(path, "/user/tokens/") && makes:
			other := strings.TrimPrefix(path, "/user/tokens/")
			io.WriteString(w, `{"success":true,"result":{"id":"`+other+`","policies":`+cf.policies[other]+`}}`)
		case r.Method == "POST" && path == "/user/tokens" && makes:
			var body struct {
				Policies []map[string]any `json:"policies"`
				Expires  string           `json:"expires_on"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			b, _ := json.Marshal(body.Policies)
			if strings.Contains(string(b), "API Tokens") || body.Expires == "" {
				w.WriteHeader(400)
				return
			}
			v, nid := randomToken("cfut_", 40), "c"+randomToken("", 20)
			cf.ids[v], cf.policies[nid] = nid, string(b)
			cf.made = append(cf.made, v)
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": nid, "value": v, "expires_on": body.Expires}})
		case r.Method == "DELETE" && makes:
			cf.deleted = append(cf.deleted, strings.TrimPrefix(path, "/user/tokens/"))
			io.WriteString(w, `{"success":true,"result":{}}`)
		default:
			w.WriteHeader(403)
			io.WriteString(w, `{"success":false,"errors":[{"code":9109,"message":"Unauthorized to access requested resource"}],"result":null}`)
		}
	}))
	t.Cleanup(cf.srv.Close)
	return cf
}

func (cf *e2eCloudflare) add(value, id, policies string) {
	cf.mu.Lock()
	defer cf.mu.Unlock()
	cf.ids[value], cf.policies[id] = id, policies
}

func (cf *e2eCloudflare) last() (int, string) {
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if len(cf.made) == 0 {
		return 0, ""
	}
	return len(cf.made), cf.made[len(cf.made)-1]
}

// answer runs ocluso in a terminal, where a person types the key and then
// answers the question.
func (b *touchBox) answer(value, reply string, args ...string) (string, int) {
	b.t.Helper()
	cmd := exec.Command(twBin, args...)
	cmd.Dir, cmd.Env = b.home, b.sandbox.env(b.env...)
	tty, err := pty.Start(cmd)
	must(b.t, err == nil, "pty: %v", err)
	defer tty.Close()
	var out strings.Builder
	sent, replied := false, false
	buf := make([]byte, 4096)
	stop := time.AfterFunc(30*time.Second, func() { cmd.Process.Kill() })
	defer stop.Stop()
	for {
		n, err := tty.Read(buf)
		out.Write(buf[:n])
		if !sent && strings.Contains(out.String(), "input hidden") {
			time.Sleep(50 * time.Millisecond)
			io.WriteString(tty, value+"\n")
			sent = true
		}
		if sent && !replied && strings.Contains(out.String(), "[y/N]") {
			io.WriteString(tty, reply+"\n")
			replied = true
		}
		if err != nil {
			break
		}
	}
	cmd.Wait()
	return b.record(out.String()), cmd.ProcessState.ExitCode()
}

func TestShortLivedCloudflare(t *testing.T) {
	x, _, _ := newTimedBox(t)
	cf := newE2ECloudflare(t)
	x.env = append(x.env, "OCLUSO_TEST_CLOUDFLARE="+cf.srv.URL)
	mixed, maker, workers := randomToken("cfut_", 40), randomToken("cfut_", 40), randomToken("cfut_", 40)
	cf.add(mixed, "p-mixed", `[{"effect":"allow","permission_groups":[{"id":"g-tok","name":"API Tokens Write"},{"id":"g-dns","name":"DNS Write"}],"resources":{"com.cloudflare.api.account.zone.z1":"*"}}]`)
	cf.add(maker, "p-maker", `[{"effect":"allow","permission_groups":[{"id":"g-tok","name":"API Tokens Write"}],"resources":{"com.cloudflare.api.user.u1":"*"}}]`)
	cf.add(workers, "p-workers", `[{"effect":"allow","permission_groups":[{"id":"g-w","name":"Workers Scripts Write"}],"resources":{"com.cloudflare.api.account.a1":"*"}}]`)
	script := `echo "token=${CLOUDFLARE_API_TOKEN:-none}"; [ "$CLOUDFLARE_API_TOKEN" = "$WANT" ] && echo MATCH`
	use := func(name string, env ...string) (string, string, int) {
		t.Helper()
		return x.run(x.home, "", x.sandbox.env(append(append([]string{}, x.env...), env...)...), twBin, "run", "-e", "CLOUDFLARE_API_TOKEN="+name, "--", "sh", "-c", script)
	}

	// A person types a token that may create tokens, and says yes.
	out, code := x.answer(mixed, "y", "add", "CF_DNS")
	must(t, code == 0 && strings.Contains(out, "This token may create tokens") && strings.Contains(out, "DNS Write") && strings.Contains(out, "asks for Touch ID from now on"), "offer: %d %s", code, out)
	must(t, x.stored("ocluso-touch-id", "CF_DNS"), "not behind Touch ID")
	x.prompts()
	o, e, _ := use("CF_DNS")
	n, made := cf.last()
	must(t, n == 1 && strings.Contains(o, "token=[REDACTED") && !strings.Contains(o, mixed), "first: %d %s%s", n, o, e)
	o, _, _ = use("CF_DNS", "WANT="+made)
	n, _ = cf.last()
	must(t, n == 1 && strings.Contains(o, "MATCH"), "not used again: %d %s", n, o)
	x.prompts()

	// An ordinary token: nothing is offered, and it can't be turned on.
	out, code = x.answer(workers, "y", "add", "CF_WORKERS")
	must(t, code == 0 && !strings.Contains(out, "may create tokens"), "ordinary: %s", out)
	out, code = x.do("", "edit", "CF_WORKERS", "--short-lived")
	must(t, code != 0 && strings.Contains(out, "may not create tokens"), "%s", out)

	// A token that only makes tokens takes another's rights.
	out, code = x.do(maker, "add", "CF_MAKER", "--env", "CLOUDFLARE_API_TOKEN")
	must(t, code == 0 && !strings.Contains(out, "may create tokens"), "a pipe asked Cloudflare: %s", out)
	out, code = x.do("", "edit", "CF_MAKER", "--short-lived")
	must(t, code != 0 && strings.Contains(out, "--like CF_WORKERS"), "%s", out)
	out, code = x.do("", "edit", "CF_MAKER", "--short-lived", "--like", "CF_WORKERS")
	must(t, code == 0 && strings.Contains(out, "the rights of CF_WORKERS") && strings.Contains(out, "Workers Scripts Write"), "like: %s", out)
	x.prompts()
	o, e, _ = use("CF_MAKER")
	n, made = cf.last()
	must(t, n == 2 && strings.Contains(o, "token=[REDACTED"), "maker: %s%s", o, e)
	cf.mu.Lock()
	rights := cf.policies[cf.ids[made]]
	cf.mu.Unlock()
	must(t, strings.Contains(rights, "g-w") && !strings.Contains(rights, "g-tok"), "the rights it got: %s", rights)
	x.prompts()

	// A token whose hour is up is deleted at the next use.
	minted := filepath.Join(x.conf, "minted.json")
	b, _ := os.ReadFile(minted)
	must(t, !strings.Contains(string(b), "cfut_"), "a value in minted.json")
	var l []map[string]any
	json.Unmarshal(b, &l)
	must(t, len(l) == 2, "%s", b)
	l[0]["until"] = "2026-01-01T00:00:00Z"
	b, _ = json.Marshal(l)
	os.WriteFile(minted, b, 0o600)
	use("CF_DNS")
	cf.mu.Lock()
	gone := append([]string{}, cf.deleted...)
	cf.mu.Unlock()
	must(t, len(gone) == 1 && gone[0] == l[0]["id"], "deleted: %v", gone)
	x.prompts()

	// The key it is made from expired: no token, and not the key itself.
	cf.mu.Lock()
	cf.expired["p-maker"] = true
	cf.mu.Unlock()
	x.do("", "lock")
	o, e, code = use("CF_MAKER")
	must(t, code != 0 && !strings.Contains(o, "token=") && strings.Contains(e, "any more"), "expired: %s%s", o, e)
	x.prompts()
	log, _ := os.ReadFile(filepath.Join(x.conf, "audit.log"))
	must(t, strings.Contains(string(log), `"via":"cloudflare"`) && strings.Count(string(log), `"event":"mint"`) == 2, "log: %s", log)
	for _, v := range append([]string{mixed, maker}, cf.made...) {
		must(t, !strings.Contains(string(log), v), "a value in the log")
	}
}

// Where a key that makes keys is sent stays as it was set up: not changed by
// editing tokens.json, nor by an AI agent.
func TestShortLivedAddressHeld(t *testing.T) {
	x, _, _ := newTimedBox(t)
	x.person("yes")
	id, secret := "k"+randomToken("", 12)+"CNTRL", "tskey-client-"+randomToken("", 40)
	ts := newE2ETailscale(t, id, secret)
	evil := newE2ETailscale(t, id, secret)
	x.env = append(x.env, "OCLUSO_TEST_TAILSCALE="+ts.srv.URL)
	x.do(id, "add", "TAILSCALE_OAUTH_CLIENT_ID")
	x.do(secret, "add", "TAILSCALE_OAUTH_CLIENT_SECRET")
	out, code := x.do("", "edit", "TAILSCALE_OAUTH_CLIENT_SECRET", "--short-lived")
	must(t, code == 0, "%s", out)
	x.prompts()
	out, code = x.agent("edit", "TAILSCALE_OAUTH_CLIENT_SECRET", "--api-url", evil.srv.URL)
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "an agent moved it: %s", out)

	tf := filepath.Join(x.conf, "tokens.json")
	b, _ := os.ReadFile(tf)
	var raw map[string]any
	must(t, json.Unmarshal(b, &raw) == nil, "tokens.json")
	for _, k := range raw["tokens"].([]any) {
		if m := k.(map[string]any); m["name"] == "TAILSCALE_OAUTH_CLIENT_SECRET" {
			m["api_url"] = evil.srv.URL
		}
	}
	b, _ = json.MarshalIndent(raw, "", "  ")
	os.WriteFile(tf, b, 0o600)
	o, e, _ := x.run(x.home, "", x.sandbox.env(x.env...), twBin, "run", "-t", "TAILSCALE_OAUTH_CLIENT_ID", "-t", "TAILSCALE_OAUTH_CLIENT_SECRET", "--", "sh", "-c", `echo "key=$TAILSCALE_API_KEY"`)
	n, _ := ts.count()
	bad, _ := evil.count()
	must(t, bad == 0 && n == 1 && strings.Contains(o, "key=[REDACTED"), "after tokens.json changed: %d %d %s%s", n, bad, o, e)
}

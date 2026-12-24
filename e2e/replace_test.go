package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"
)

// providers stands in for Stripe, OpenAI, GitHub and AWS at once: a key
// works while it is in live. Nothing here is a real key: every value is made
// when the test runs.
type providers struct {
	mu      sync.Mutex
	live    map[string]bool
	onUse   map[string]func() // run once, when a key is first asked about
	awsNew  [2]string         // the pair CreateAccessKey hands out
	noMake  bool              // AWS: the user may not make keys
	admin   string            // OpenAI's admin key
	oaiOld  string            // the project key the admin API lists
	oaiNew  string            // what a new service account gets
	calls   []string          // what was asked for, without values
	revoked []string
	srv     *httptest.Server
}

func newProviders(t *testing.T) *providers {
	p := &providers{live: map[string]bool{}, onUse: map[string]func(){}}
	p.srv = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *providers) set(key string, live bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.live[key] = live
}

func (p *providers) called(what string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, c := range p.calls {
		if strings.HasPrefix(c, what) {
			n++
		}
	}
	return n
}

func (p *providers) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.calls = append(p.calls, r.Method+" "+r.URL.Path)
	seen := func(k string) bool {
		if fn := p.onUse[k]; fn != nil {
			delete(p.onUse, k)
			fn()
		}
		return p.live[k]
	}
	switch {
	case r.URL.Path == "/credentials/revoke": // GitHub: no sign-in, and yes to anything
		var in struct {
			Credentials []string `json:"credentials"`
		}
		json.Unmarshal(body, &in)
		for _, c := range in.Credentials {
			p.live[c] = false
			p.revoked = append(p.revoked, c)
		}
		w.WriteHeader(202)
	case r.URL.Path == "/v1/balance" || r.URL.Path == "/v1/models" || r.URL.Path == "/user":
		if !seen(bearer) {
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, `{"login":"me","data":[]}`)
	case strings.HasPrefix(r.URL.Path, "/v1/organization/"):
		if bearer != p.admin || p.admin == "" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.URL.Path == "/v1/organization/projects":
			io.WriteString(w, `{"object":"list","data":[{"id":"proj_other","name":"Other","status":"active"},{"id":"proj_app","name":"App","status":"active"}],"has_more":false}`)
		case r.URL.Path == "/v1/organization/projects/proj_other/api_keys":
			io.WriteString(w, `{"object":"list","data":[{"id":"key_x","redacted_value":"sk-proj-zz...zzzz","owner":{"type":"user"}}],"has_more":false}`)
		case r.URL.Path == "/v1/organization/projects/proj_app/api_keys" && r.Method == "GET":
			red := p.oaiOld[:10] + "..." + p.oaiOld[len(p.oaiOld)-4:]
			fmt.Fprintf(w, `{"object":"list","data":[{"id":"key_old","redacted_value":%q,"owner":{"type":"user"}}],"has_more":false}`, red)
		case r.URL.Path == "/v1/organization/projects/proj_app/service_accounts" && r.Method == "POST":
			p.live[p.oaiNew] = true
			fmt.Fprintf(w, `{"object":"organization.project.service_account","id":"svc_acct_1","name":"n","role":"member","api_key":{"object":"organization.project.service_account.api_key","value":%q,"name":"Secret Key","id":"key_new"}}`, p.oaiNew)
		case r.URL.Path == "/v1/organization/projects/proj_app/api_keys/key_old" && r.Method == "DELETE":
			p.live[p.oaiOld] = false
			io.WriteString(w, `{"object":"organization.project.api_key.deleted","id":"key_old","deleted":true}`)
		default:
			w.WriteHeader(404)
		}
	case r.URL.Path == "/" && r.Method == "POST": // AWS: who signed it is in the header
		q, _ := url.ParseQuery(string(body))
		id := strings.TrimPrefix(strings.SplitN(r.Header.Get("Authorization"), "/", 2)[0], "AWS4-HMAC-SHA256 Credential=")
		p.calls[len(p.calls)-1] = "AWS " + q.Get("Action")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case !p.live[id]:
			w.WriteHeader(403)
			io.WriteString(w, `{"Error":{"Code":"InvalidClientTokenId","Message":"The security token included in the request is invalid."}}`)
		case q.Get("Action") == "GetCallerIdentity":
			io.WriteString(w, `{"GetCallerIdentityResponse":{"GetCallerIdentityResult":{"Arn":"arn:aws:iam::000000000000:user/me"}}}`)
		case q.Get("Action") == "CreateAccessKey" && p.noMake:
			w.WriteHeader(403)
			io.WriteString(w, `{"Error":{"Code":"AccessDenied","Message":"not authorized to perform: iam:CreateAccessKey"}}`)
		case q.Get("Action") == "CreateAccessKey":
			p.live[p.awsNew[0]] = true
			fmt.Fprintf(w, `{"CreateAccessKeyResponse":{"CreateAccessKeyResult":{"AccessKey":{"UserName":"me","AccessKeyId":%q,"Status":"Active","SecretAccessKey":%q}}}}`, p.awsNew[0], p.awsNew[1])
		case q.Get("Action") == "UpdateAccessKey" && q.Get("Status") == "Inactive":
			p.live[q.Get("AccessKeyId")] = false
			io.WriteString(w, `{"UpdateAccessKeyResponse":{}}`)
		default:
			w.WriteHeader(400)
		}
	default:
		w.WriteHeader(404)
	}
}

// stored reports whether name's value is value now, without showing either.
func stored(s *sandbox, name, value string) bool {
	out, _, _ := s.tw("", []string{"WANT=" + sha(value)}, "run", "-e", "K="+name, "--", "sh", "-c", matchScript)
	return strings.Contains(out, "MATCH")
}

// awsPair makes up an access key: nothing like it is written in this file.
func awsPair() (id, secret string) {
	up := strings.ToUpper(strings.NewReplacer("0", "Q", "1", "R", "8", "S", "9", "T").Replace(randomToken("", 16)))
	return "AKIA" + up, randomToken("", 40)
}

// say is one answer: once ask is on the screen, after the answer before, do
// runs (if any) and then the answer is typed.
type say struct {
	ask, answer string
	do          func()
}

// talk runs ocluso in a terminal of its own and answers its questions.
func talk(t *testing.T, s *sandbox, dir string, env []string, args []string, steps ...say) string {
	t.Helper()
	cmd := exec.Command(twBin, args...)
	cmd.Dir, cmd.Env = dir, s.env(append([]string{"TERM=dumb"}, env...)...)
	tty, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 50, Cols: 200})
	must(t, err == nil, "pty: %v", err)
	defer tty.Close()
	var mu sync.Mutex
	out := ""
	done := make(chan bool)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := tty.Read(buf)
			mu.Lock()
			out += string(buf[:n])
			mu.Unlock()
			if err != nil {
				close(done)
				return
			}
		}
	}()
	from := 0
	for _, a := range steps {
		for i := 0; ; i++ {
			mu.Lock()
			at := strings.Index(out[from:], a.ask)
			if at >= 0 {
				from += at + len(a.ask)
			}
			now := out
			mu.Unlock()
			if at >= 0 {
				break
			}
			if i >= 1500 {
				tty.Close()
				t.Fatalf("never asked %q: %s", a.ask, now)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if a.do != nil {
			a.do()
		}
		time.Sleep(60 * time.Millisecond) // let it switch echo off
		tty.WriteString(a.answer + "\n")
	}
	cmd.Wait()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	mu.Lock()
	defer mu.Unlock()
	if testing.Verbose() {
		t.Logf("$ ocluso %s\n%s", strings.Join(args, " "), out)
	}
	return s.record(out)
}

// convert at a terminal ends in the offer, and a yes goes through the keys.
// Stripe's old key is dead once it was rotated on Stripe's page. OpenAI's
// works until it is deleted there, and ocluso says so each time it asks.
func TestConvertLeadsIntoReplacing(t *testing.T) {
	b := newEnvBox(t)
	p := newProviders(t)
	stripeOld, stripeNew := "sk_"+"live_"+randomToken("", 30), "sk_"+"live_"+randomToken("", 30)
	oaiOld, oaiNew := "sk-"+"proj-"+randomToken("", 44), "sk-"+"proj-"+randomToken("", 44)
	for _, k := range []string{stripeOld, stripeNew, oaiOld, oaiNew} {
		p.set(k, true)
	}
	// Rotating on Stripe's page with "Now" deletes the old key as it makes the new one.
	p.onUse[stripeNew] = func() { p.live[stripeOld] = false }
	env := filepath.Join(b.repo, ".env")
	b.write(env, "PORT=3000\nSTRIPE_SECRET_KEY="+stripeOld+"\nOPENAI_API_KEY="+oaiOld+"\n")
	opened := filepath.Join(b.root, "opened")
	with := []string{"OCLUSO_TEST_API=" + p.srv.URL, "OCLUSO_TEST_OPENED=" + opened}
	out := talk(t, b.sandbox, b.repo, with, []string{"convert", "--no-shim"},
		say{ask: "Go ahead?", answer: "y"},
		say{ask: "Replace them now? Each one asks before anything changes.", answer: "y"},
		say{ask: "STRIPE_SECRET_KEY (input is hidden; Return skips):", answer: stripeNew},
		say{ask: "OPENAI_API_KEY (input is hidden; Return skips):", answer: oaiNew},
		say{ask: "Press Return once it is ended"}, // not ended yet: it says so again
		say{ask: "Press Return once it is ended", do: func() { p.set(oaiOld, false) }},
	)
	must(t, strings.Contains(out, "2 keys to replace:") && strings.Contains(out, "They are still the same keys."), "the offer: %s", out)
	must(t, strings.Contains(out, "Rotate it here: https://dashboard.stripe.com/apikeys") && strings.Contains(out, "Stripe accepts the new key"), "Stripe, guided: %s", out)
	must(t, strings.Count(out, "The old key is refused now.") == 2, "both old keys checked: %s", out)
	must(t, strings.Count(out, "The old key still works. End it here: https://platform.openai.com/api-keys") == 2, "a key that works is said to work: %s", out)
	must(t, strings.Contains(out, "2 keys replaced.") && !strings.Contains(out, "still open"), "the end: %s", out)
	must(t, strings.Contains(read(opened), "platform.openai.com"), "the page was not opened: %q", read(opened))
	must(t, stored(b.sandbox, "MY_APP_STRIPE_SECRET_KEY", stripeNew) && stored(b.sandbox, "MY_APP_OPENAI_API_KEY", oaiNew), "the new keys are not the stored ones")
	list, _, code := b.tw("", nil, "replace", "--list")
	must(t, code == 0 && strings.Contains(list, "No key is waiting to be replaced."), "afterwards: %s", list)
	logged, _, _ := b.tw("", nil, "log", "--event", "check")
	must(t, strings.Contains(logged, "the value before: refused by its provider"), "log: %s", logged)
	for _, k := range []string{stripeOld, stripeNew, oaiOld, oaiNew} {
		b.assertNoLeak(k)
	}
}

// An old key that goes on working is reported and remembered, not hidden:
// the list, report and doctor all say so until the person says it is ended.
func TestReplaceSaysWhenTheOldKeyStillWorks(t *testing.T) {
	b := newEnvBox(t)
	p := newProviders(t)
	old, fresh := "sk_"+"live_"+randomToken("", 30), "sk_"+"live_"+randomToken("", 30)
	p.set(old, true)
	p.set(fresh, true)
	b.write(filepath.Join(b.repo, ".env"), "STRIPE_SECRET_KEY="+old+"\n")
	with := []string{"OCLUSO_TEST_API=" + p.srv.URL}
	out, errb, code := b.in(b.repo, with, "convert", "--yes", "--no-shim")
	must(t, code == 0, "convert: %s%s", out, errb)
	const name = "MY_APP_STRIPE_SECRET_KEY"
	_, errb, code = b.tw("", with, "send", name, "--by-hand", "Cursor") // a copy the person made
	must(t, code == 0, "send --by-hand: %s", errb)

	// A wrong paste first: Stripe does not know it, so nothing changes.
	out = talk(t, b.sandbox, b.repo, with, []string{"replace"},
		say{ask: "(input is hidden; Return skips):", answer: "sk_" + "live_" + randomToken("", 30)},
		say{ask: "(input is hidden; Return skips):", answer: fresh},
		say{ask: "To leave it for now, type later:", answer: "later"},
	)
	must(t, strings.Contains(out, name+" is also in:") && strings.Contains(out, "Cursor") && strings.Contains(out, "yours to change") &&
		strings.Index(out, "is also in:") < strings.Index(out, "(input is hidden"), "what else holds the old key comes first: %s", out)
	must(t, strings.Contains(out, "Stripe does not accept that key") && strings.Contains(out, "Nothing was changed."), "a rejected key was stored: %s", out)
	must(t, strings.Contains(out, "The old key still works. End it here: https://dashboard.stripe.com/apikeys"), "still works: %s", out)
	must(t, !strings.Contains(out, "refused now") && strings.Contains(out, "1 key replaced. 1 still open: ocluso replace --list"), "the end: %s", out)
	must(t, stored(b.sandbox, name, fresh), "the new key is not stored")

	list, _, code := b.tw("", with, "replace")
	must(t, code == 0 && strings.Contains(list, "Replaced, but the old key was not seen to stop working:") && strings.Contains(list, name) &&
		strings.Contains(list, "the old key still worked on ") && strings.Contains(list, "ocluso replace --ended NAME"), "the list: %s", list)
	js, _, _ := b.tw("", nil, "replace", "--list", "--json")
	var got struct {
		Left []map[string]any `json:"left"`
		Old  []struct {
			Name string `json:"name"`
			Old  string `json:"old_key"`
		} `json:"old_keys"`
	}
	must(t, json.Unmarshal([]byte(js), &got) == nil && len(got.Left) == 0 && len(got.Old) == 1 && got.Old[0].Name == name && got.Old[0].Old == "live", "json: %s", js)
	rep, _, _ := b.in(b.repo, nil, "report")
	must(t, strings.Contains(rep, "1 old key not seen to stop working after a replacement. See: ocluso replace"), "report: %s", rep)
	doc, _, _ := b.tw("", nil, "doctor", "--json")
	must(t, strings.Contains(doc, `"id": "replace"`) && strings.Contains(doc, "not seen to stop working"), "doctor: %s", doc)

	out, errb, code = b.tw("", nil, "replace", "--ended", name)
	must(t, code == 0 && strings.Contains(out, "That is your word; ocluso did not check it."), "--ended: %s%s", out, errb)
	list, _, _ = b.tw("", nil, "replace", "--list")
	must(t, strings.Contains(list, "No key is waiting to be replaced."), "after --ended: %s", list)
	b.assertNoLeak(old)
	b.assertNoLeak(fresh)
}

// Nobody is asked anything without a terminal, and an AI agent gets nowhere.
// What is left is named, and can be picked up later.
func TestReplaceWithoutATerminalOnlyLists(t *testing.T) {
	b := newEnvBox(t)
	p := newProviders(t)
	stripe, hook := "sk_"+"live_"+randomToken("", 30), randomToken("whk_", 30)
	p.set(stripe, true)
	b.write(filepath.Join(b.repo, ".env"), "STRIPE_SECRET_KEY="+stripe+"\nWEBHOOK_TOKEN="+hook+"\n")
	with := []string{"OCLUSO_TEST_API=" + p.srv.URL}

	_, errb, code := b.in(b.repo, append(with, "CLAUDECODE=1"), "convert", "--yes")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "an agent converted: %s", errb)

	out, errb, code := b.in(b.repo, with, "convert", "--yes", "--no-shim", "--json")
	var plan struct {
		Replace []string `json:"replace"`
	}
	must(t, code == 0 && json.Unmarshal([]byte(out), &plan) == nil && len(plan.Replace) == 2, "convert --json names what is left: %s%s", out, errb)

	// The same from a script, in words.
	b.write(filepath.Join(b.repo, "sub", ".env"), "STRIPE_SECRET_KEY="+stripe+"\n")
	out, errb, code = b.in(filepath.Join(b.repo, "sub"), with, "convert", "--yes", "--no-shim")
	must(t, code == 0 && strings.Contains(out, "Still to replace at its provider: MY_APP_STRIPE_SECRET_KEY") && strings.Contains(out, "In a terminal: ocluso replace") &&
		!strings.Contains(out, "Replace them now?"), "convert --yes asked, or said nothing: %s%s", out, errb)

	for _, args := range [][]string{{"replace"}, {"replace", "--list"}, {"replace", "MY_APP_STRIPE_SECRET_KEY"}, {"replace", "--leave", "MY_APP_WEBHOOK_TOKEN"}, {"replace", "--list", "--json"}} {
		out, errb, code = b.tw("", append(with, "CLAUDECODE=1"), args...)
		must(t, code != 0 && out == "" && strings.Contains(errb, "replacing keys is not available to AI agents"), "an agent ran %v: %s%s", args, out, errb)
	}

	before := p.called("")
	out, errb, code = b.tw("", with, "replace")
	must(t, code == 0 && strings.Contains(out, "2 keys taken out of plain-text files and never replaced.") &&
		strings.Contains(out, "MY_APP_STRIPE_SECRET_KEY") && strings.Contains(out, "you rotate it on Stripe's page") &&
		strings.Contains(out, "MY_APP_WEBHOOK_TOKEN") && strings.Contains(out, "ocluso has no check for it") &&
		strings.Contains(out, "Go through them, in a terminal: ocluso replace"), "the list: %s%s", out, errb)
	must(t, p.called("") == before, "listing asked a provider")
	_, errb, code = b.tw(randomToken("new_", 30), with, "replace", "MY_APP_STRIPE_SECRET_KEY")
	must(t, code != 0 && strings.Contains(errb, "run it in a terminal") && stored(b.sandbox, "MY_APP_STRIPE_SECRET_KEY", stripe), "replaced without a terminal: %s", errb)

	rep, _, _ := b.in(b.repo, nil, "report", "--json")
	must(t, strings.Contains(strings.ReplaceAll(rep, " ", ""), `"keys_to_replace":2`), "report --json: %s", rep)
	rep, _, _ = b.in(b.repo, nil, "report")
	must(t, strings.Contains(rep, "2 keys were taken out of files but never replaced, so copies of their old values still work. See: ocluso replace"), "report: %s", rep)
	doc, _, _ := b.tw("", nil, "doctor")
	must(t, strings.Contains(doc, "2 keys were taken out of files but never replaced"), "doctor: %s", doc)
	ls, _, _ := b.tw("", nil, "list", "--json")
	must(t, strings.Contains(strings.ReplaceAll(ls, " ", ""), `"keys_to_replace":2`), "list --json: %s", ls)

	// A key that needs no replacing leaves the list on the person's word; a plain rotate does too.
	out, _, code = b.tw("", nil, "replace", "--leave", "MY_APP_WEBHOOK_TOKEN")
	must(t, code == 0 && strings.Contains(out, "is not listed again"), "--leave: %s", out)
	fresh := "sk_" + "live_" + randomToken("", 30)
	_, errb, code = b.tw(fresh, with, "rotate", "MY_APP_STRIPE_SECRET_KEY")
	must(t, code == 0, "rotate: %s", errb)
	out, _, _ = b.tw("", nil, "replace", "--list")
	must(t, strings.Contains(out, "No key is waiting to be replaced."), "after --leave and rotate: %s", out)
	b.assertNoLeak(stripe)
	b.assertNoLeak(hook)
}

// AWS makes the new key and switches the old one off; then ocluso asks AWS
// with the old one. Where the user may not make keys, the person pastes them.
func TestReplaceAWSKey(t *testing.T) {
	s := newSandbox(t)
	p := newProviders(t)
	oldID, oldSecret := awsPair()
	newID, newSecret := awsPair()
	p.awsNew = [2]string{newID, newSecret}
	p.set(oldID, true)
	with := []string{"OCLUSO_TEST_API=" + p.srv.URL}
	for n, v := range map[string]string{"AWS_ACCESS_KEY_ID": oldID, "AWS_SECRET_ACCESS_KEY": oldSecret} {
		_, errb, code := s.tw(v, with, "add", n, "--provider", "aws")
		must(t, code == 0, "add %s: %s", n, errb)
	}
	out := talk(t, s, s.home, with, []string{"replace", "AWS_SECRET_ACCESS_KEY"},
		say{ask: "Replace it now? y = yes, h = I make the new key by hand, Return = skip:", answer: ""})
	must(t, strings.Contains(out, "AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY (AWS)") && strings.Contains(out, "Skipped.") && p.called("AWS CreateAccessKey") == 0 && stored(s, "AWS_ACCESS_KEY_ID", oldID), "Return must skip: %s", out)

	out = talk(t, s, s.home, with, []string{"replace", "AWS_ACCESS_KEY_ID"},
		say{ask: "Replace it now? y = yes, h = I make the new key by hand, Return = skip:", answer: "y"})
	must(t, strings.Contains(out, "AWS makes a new key for the same user and switches the old one off.") && strings.Contains(out, "AWS made a new key and accepts it. It is stored."), "automatic: %s", out)
	must(t, strings.Contains(out, "The old key is refused now.") && strings.Contains(out, "switched off, not deleted") && strings.Contains(out, "1 key replaced."), "the old key: %s", out)
	must(t, stored(s, "AWS_ACCESS_KEY_ID", newID) && stored(s, "AWS_SECRET_ACCESS_KEY", newSecret), "the new key is not stored")
	p.mu.Lock()
	off := !p.live[oldID] && p.live[newID]
	p.mu.Unlock()
	must(t, off && p.called("AWS UpdateAccessKey") == 1, "AWS was not told to switch the old key off")

	// This user may not make its own keys: nothing changes, and the person makes one.
	p.mu.Lock()
	p.noMake = true
	p.mu.Unlock()
	handID, handSecret := awsPair()
	p.set(handID, true)
	out = talk(t, s, s.home, with, []string{"replace", "AWS_ACCESS_KEY_ID", "--no-open"},
		say{ask: "Return = skip:", answer: "y"},
		say{ask: "New AWS_ACCESS_KEY_ID (input is hidden; Return skips):", answer: handID},
		say{ask: "New AWS_SECRET_ACCESS_KEY (input is hidden; Return skips):", answer: handSecret},
		say{ask: "Have AWS switch it off now? The console can switch it on again. [y/N]", answer: "y"})
	must(t, strings.Contains(out, "Nothing was changed: this user may not make keys for itself (iam:CreateAccessKey)") &&
		strings.Contains(out, "You can still make the new key by hand.") && !strings.Contains(out, "opening in your browser"), "no permission: %s", out)
	must(t, strings.Contains(out, "The old key still works.") && strings.Contains(out, "The old key is refused now.") && stored(s, "AWS_ACCESS_KEY_ID", handID) && stored(s, "AWS_SECRET_ACCESS_KEY", handSecret), "by hand: %s", out)
	for _, v := range []string{oldSecret, newSecret, handSecret} { // the access key id is public, and the log names it
		s.assertNoLeak(v)
	}
}

// GitHub makes no personal token for anybody, but it revokes one: the person
// pastes the new token, and ocluso asks before it has the old one revoked.
func TestReplaceGitHubToken(t *testing.T) {
	s := newSandbox(t)
	p := newProviders(t)
	old, fresh := "github_"+"pat_"+randomToken("", 60), "github_"+"pat_"+randomToken("", 60)
	p.set(old, true)
	p.set(fresh, true)
	opened := filepath.Join(s.root, "opened")
	with := []string{"OCLUSO_TEST_API=" + p.srv.URL, "OCLUSO_TEST_OPENED=" + opened}
	_, errb, code := s.tw(old, with, "add", "GITHUB_TOKEN")
	must(t, code == 0, "add: %s", errb)
	out := talk(t, s, s.home, with, []string{"replace", "GITHUB_TOKEN"},
		say{ask: "New GITHUB_TOKEN (input is hidden; Return skips):", answer: old}, // the old one again
		say{ask: "New GITHUB_TOKEN (input is hidden; Return skips):", answer: fresh},
		say{ask: "Have GitHub revoke it now? That can't be undone, and GitHub sends you an email. [y/N]", answer: "y"})
	must(t, strings.Contains(out, "that is the key you have now") && strings.Contains(out, "GitHub accepts the new key"), "guided: %s", out)
	must(t, strings.Contains(out, "The old key is refused now.") && stored(s, "GITHUB_TOKEN", fresh), "revoked and checked: %s", out)
	must(t, strings.Contains(read(opened), "github.com/settings/personal-access-tokens/new"), "a fine-grained token has its own page: %q", read(opened))
	p.mu.Lock()
	revoked := len(p.revoked) == 1 && p.revoked[0] == old
	p.mu.Unlock()
	must(t, revoked, "GitHub was asked to revoke something else than the old token")
	s.assertNoLeak(old)
	s.assertNoLeak(fresh)
}

// With an admin key, OpenAI makes the new key and deletes the old one. The
// old key is found by the start and end that OpenAI lists.
func TestReplaceOpenAIKeyWithAdminKey(t *testing.T) {
	s := newSandbox(t)
	p := newProviders(t)
	p.admin, p.oaiOld, p.oaiNew = "sk-"+"admin-"+randomToken("", 40), "sk-"+"proj-"+randomToken("", 44), "sk-"+"svcacct-"+randomToken("", 44)
	p.set(p.oaiOld, true)
	p.set(p.admin, true)
	with := []string{"OCLUSO_TEST_API=" + p.srv.URL}
	for n, v := range map[string]string{"OPENAI_API_KEY": p.oaiOld, "OPENAI_ADMIN_KEY": p.admin} {
		_, errb, code := s.tw(v, with, "add", n, "--provider", "openai")
		must(t, code == 0, "add %s: %s", n, errb)
	}
	out := talk(t, s, s.home, with, []string{"replace", "OPENAI_API_KEY"},
		say{ask: "Replace it now? y = yes, h = I make the new key by hand, Return = skip:", answer: "y"})
	must(t, strings.Contains(out, "With your admin key OPENAI_ADMIN_KEY, OpenAI makes a new key for a new service account in the same project and deletes the old key."), "what it will do: %s", out)
	must(t, strings.Contains(out, "OpenAI made a new key and accepts it. It is stored.") && strings.Contains(out, "not to you") && strings.Contains(out, "The old key is refused now."), "automatic: %s", out)
	must(t, stored(s, "OPENAI_API_KEY", p.oaiNew) && stored(s, "OPENAI_ADMIN_KEY", p.admin), "the stored keys")
	must(t, p.called("DELETE /v1/organization/projects/proj_app/api_keys/key_old") == 1 && p.called("DELETE") == 1, "only the old key is deleted")
	// The admin key itself is replaced by hand.
	out = talk(t, s, s.home, with, []string{"replace", "OPENAI_ADMIN_KEY", "--no-open"},
		say{ask: "New OPENAI_ADMIN_KEY (input is hidden; Return skips):", answer: ""})
	must(t, strings.Contains(out, "Skipped. Later: ocluso replace OPENAI_ADMIN_KEY") && strings.Contains(out, "0 keys replaced."), "the admin key: %s", out)
	for _, v := range []string{p.admin, p.oaiOld, p.oaiNew} {
		s.assertNoLeak(v)
	}
}

// GitLab replaces its own token, as `rotate --auto` has it do; replace then
// asks GitLab with the old one. A token that may not rotate itself is done
// by hand.
func TestReplaceGitLabToken(t *testing.T) {
	s := newSandbox(t)
	old, fresh := randomToken("glpat-", 26), randomToken("glpat-", 26)
	var mu sync.Mutex
	live, refuse := map[string]bool{old: true}, true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		k := r.Header.Get("PRIVATE-TOKEN")
		switch {
		case !live[k]:
			w.WriteHeader(401)
		case r.Method == "POST" && refuse:
			w.WriteHeader(403)
		case r.Method == "POST":
			live[k], live[fresh] = false, true
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"token":%q}`, fresh)
		default:
			io.WriteString(w, `{"name":"ci","active":true,"scopes":["api"],"expires_at":"2030-01-01"}`)
		}
	}))
	defer srv.Close()
	_, errb, code := s.tw(old, nil, "add", "GITLAB_TOKEN", "--provider", "gitlab", "--api-url", srv.URL)
	must(t, code == 0, "add: %s", errb)
	out := talk(t, s, s.home, nil, []string{"replace", "GITLAB_TOKEN", "--no-open"},
		say{ask: "Replace it now? y = yes, h = I make the new key by hand, Return = skip:", answer: "y"},
		say{ask: "New GITLAB_TOKEN (input is hidden; Return skips):", answer: ""})
	must(t, strings.Contains(out, "Nothing was changed: GitLab refused to rotate GITLAB_TOKEN") && strings.Contains(out, "You can still make the new key by hand.") && stored(s, "GITLAB_TOKEN", old), "refused: %s", out)
	mu.Lock()
	refuse = false
	mu.Unlock()
	out = talk(t, s, s.home, nil, []string{"replace", "GITLAB_TOKEN"},
		say{ask: "Replace it now? y = yes, h = I make the new key by hand, Return = skip:", answer: "y"})
	must(t, strings.Contains(out, "GitLab replaces it and stops the old one at once.") && strings.Contains(out, "The old key is refused now.") && stored(s, "GITLAB_TOKEN", fresh), "automatic: %s", out)
	s.assertNoLeak(old)
	s.assertNoLeak(fresh)
}

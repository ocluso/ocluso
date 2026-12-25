package shiplog

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
)

// agreed are log entries of every kind ocluso 0.10 wrote. People agreed to
// what was sent of them at the levels names and full.
func agreed() []audit.Entry {
	at := time.Date(2026, 12, 9, 8, 7, 6, 5e6, time.UTC)
	es := []audit.Entry{
		{ID: "a1b2c3d4e5f6", Event: "access", Actor: "claude-code", Via: "run", Tokens: []string{"GITHUB_TOKEN"}, Command: "sh -c build"},
		{ID: "a1b2c3d4e5f6", Event: "end", Actor: "claude-code", Via: "run", Tokens: []string{"GITHUB_TOKEN"}, Command: "sh -c build", Result: "exit 3", DurationMS: 1200, Hidden: 2},
		{ID: "b1b2c3d4e5f6", Event: "access", Actor: "human", Via: "shim", Tokens: []string{"GITHUB_TOKEN", "NOT_HERE"}, Command: "ls -l", Result: "stand-in: OPENAI_API_KEY"},
		{ID: "c1b2c3d4e5f6", Event: "access", Actor: "mcp:zed", Client: "Zed 1.2", Via: "mcp", Tokens: []string{"GITHUB_TOKEN"}, Command: "sh build"},
		{ID: "c1b2c3d4e5f6", Event: "end", Actor: "mcp:zed", Client: "Zed 1.2", Via: "mcp", Tokens: []string{"GITHUB_TOKEN"}, Command: "sh build", Result: "exit 0", DurationMS: 7},
		{Event: "access", Actor: "human", Via: "mcp-server", Tokens: []string{"GITHUB_TOKEN"}, Command: "npx #0123abcd"},
		{Event: "access", Actor: "codex", Via: "git", Tokens: []string{"GITHUB_TOKEN"}, Command: "git -> github.com"},
		{Event: "access", Actor: "codex", Via: "kube", Tokens: []string{"KUBE"}, Command: "kubectl -> https://k8s.example.com:6443"},
		{Event: "access", Actor: "human", Via: "aws", Tokens: []string{"AWS_SECRET_ACCESS_KEY"}, Command: "temporary key for AWS profile default"},
		{Event: "access", Actor: "human", Via: "ssh", Tokens: []string{"SSH_KEY"}, Command: "ssh git@github.com"},
		{Event: "access", Actor: "human", Via: "send", Tokens: []string{"GITHUB_TOKEN"}, Command: "gh"},
		{Event: "send", Actor: "human", Via: "cli", Tokens: []string{"NPM_TOKEN"}, Result: "sent: github:acme/shop (NPM_TOKEN, actions)"},
		{Event: "send", Actor: "human", Via: "cli", Tokens: []string{"NPM_TOKEN"}, Result: "noted: Cursor"},
		{Event: "copy", Actor: "human", Via: "cli", Tokens: []string{"NPM_TOKEN"}, Result: "clipboard, clears in 30s"},
		{Event: "gateway", Actor: "human", Command: "python", Result: "3 requests to api.openai.com, 1 failed", Requests: 3, Errors: 1, Redactions: 2},
		{Event: "denied", Actor: "claude-code", Via: "hook", Command: "echo $GITHUB_TOKEN", Result: "guard: print-token"},
		{Event: "denied", Actor: "claude-code", Via: "cli", Tokens: []string{"DB_PROD"}, Command: "ocluso run", Result: "off-limits to agents"},
		{Event: "denied", Actor: "claude-code", Via: "touch-id", Tokens: []string{"DB_PROD"}, Result: "you declined"},
		{Event: "check", Actor: "human", Via: "check", Tokens: []string{"GITHUB_TOKEN"}, Result: "valid: authenticated as octocat"},
		{Event: "cancel", Actor: "human", Via: "cli", Tokens: []string{"GITHUB_TOKEN"}, Result: "cancelled: GitHub says so"},
		{Event: "remove", Actor: "human", Via: "cli", Tokens: []string{"NOT_HERE"}},
		{Event: "request", Actor: "claude-code", Via: "mcp", Tokens: []string{"NOT_HERE"}, Result: "add requested: to deploy"},
		{Event: "log-to", Actor: "human", Via: "cli", Result: "on: https://logs.example.com (full)"},
	}
	for i := range es {
		es[i].Time, es[i].Cwd, es[i].PID, es[i].Parent = at.Add(time.Duration(i)*time.Second), "/w/shop", 42, "zsh[41]"
		es[i].Session = "0b7f9c9e-3a55-4b7e-9a51-6f1f0d6f2f11"
	}
	return es
}

var deviceRe = regexp.MustCompile(`"device":"[0-9a-f]{16}"`)
var nowRe = regexp.MustCompile(`"time":"[^"]*","event":"(device|heartbeat)"`)

// wire returns the whole request for es at a level, as the receiver gets it.
func wire(t *testing.T, level string, es []audit.Entry, record func(audit.Entry) Record) string {
	var out bytes.Buffer
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(&out, "%s %s\nAuthorization: %s\nContent-Type: %s\nUser-Agent: %s\n%d headers\n%s", r.Method, r.URL, r.Header["Authorization"], r.Header["Content-Type"], r.Header["User-Agent"], len(r.Header), b)
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/in")
	d := &Dest{URL: u, Level: level, Token: "write-only-token", CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})}
	q := Queue{filepath.Join(t.TempDir(), "ship")}
	for _, e := range es {
		if err := q.Add(record(e)); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.Run(context.Background(), func() (*Dest, error) { return d, nil }, nil, 0); err != nil {
		t.Fatal(err)
	}
	text := deviceRe.ReplaceAllString(out.String(), `"device":"D"`)
	text = nowRe.ReplaceAllString(text, `"time":"T","event":"$1"`)
	return regexp.MustCompile(`Content-Length: \d+`).ReplaceAllString(text, "")
}

// testdata/names.txt and full.txt were written by the code of 0.10, before
// there was a level trace. They must never change.
func TestNamesAndFullSendWhatTheyAlwaysDid(t *testing.T) {
	has := func(n string) bool { return n != "NOT_HERE" }
	for _, level := range []string{"names", "full"} {
		got := wire(t, level, agreed(), func(e audit.Entry) Record { return From(e, level, has) })
		p := filepath.Join("testdata", level+".txt")
		if os.Getenv("WRITE_GOLDEN") != "" {
			os.WriteFile(p, []byte(got), 0o644)
		}
		want, err := os.ReadFile(p)
		if err != nil || got != string(want) {
			t.Errorf("%s changed (%v):\n%s", level, err, got)
		}
	}
}

func plain(user, host string) Machine {
	return Machine{User: user, Host: host, Stored: func(n string) bool { return n != "NOT_HERE" }, IsKey: func(s string) bool { return strings.Contains(s, "secret-value") }}
}

// New fields in an entry change nothing at the old levels, and neither does a
// line that was queued at level trace.
func TestTraceLeavesTheOldLevelsAlone(t *testing.T) {
	var es []audit.Entry
	for _, e := range agreed() {
		e.Keys = []audit.Key{{Name: "GITHUB_TOKEN", Provider: "github", Print: "sha256:" + strings.Repeat("A", 43) + "="}}
		es = append(es, e)
	}
	es[14].ID = "0123456789ab" // gateway entries have one now
	for _, level := range []string{"names", "full"} {
		want, _ := os.ReadFile(filepath.Join("testdata", level+".txt"))
		for how, record := range map[string]func(audit.Entry) Record{
			"from":   func(e audit.Entry) Record { return From(e, level, plain("", "").Stored) },
			"queued": func(e audit.Entry) Record { return Trace(e, plain("jane", "janes-mac")) },
		} {
			if got := wire(t, level, es, record); got != string(want) {
				t.Errorf("%s, %s:\n%s", level, how, got)
			}
		}
	}
	// What didn't exist before says nothing there, and leaves no gap.
	l, _ := json.Marshal(Trace(audit.Entry{Event: "failed", Extra: true, Actor: "codex", Tokens: []string{"K"}, Cwd: "/w"}, plain("jane", "mac")))
	for _, level := range []string{"names", "full"} {
		if got := atLevel([][]byte{l}, level); string(got[0]) != `{"device":"","seq":0,"time":"0001-01-01T00:00:00Z","event":"heartbeat"}` {
			t.Errorf("%s", got)
		}
	}
}

func TestTrace(t *testing.T) {
	got := map[string]Record{}
	for _, e := range agreed() {
		r := Trace(e, plain("jane", "janes-mac"))
		if r.User != "jane" || r.Host != "janes-mac" || r.Session != "0b7f9c9e-3a55-4b7e-9a51-6f1f0d6f2f11" {
			t.Errorf("%+v", r)
		}
		got[e.Event+" "+e.Via+" "+strings.Join(e.Tokens, ",")+" "+r.Result] = r
	}
	for k, want := range map[string]Record{
		"access run GITHUB_TOKEN ":          {Program: "sh", ID: "a1b2c3d4e5f6"},
		"access mcp GITHUB_TOKEN ":          {Program: "sh", ID: "c1b2c3d4e5f6", Client: "Zed"},
		"access kube KUBE ":                 {To: "k8s.example.com:6443"}, // kubectl may not be installed here
		"access git GITHUB_TOKEN ":          {To: "github.com"},
		"send cli NPM_TOKEN sent":           {To: "github:acme/shop"},
		"send cli NPM_TOKEN noted":          {},
		"gateway   ":                        {To: "api.openai.com"},
		"denied cli DB_PROD ":               {Reason: "off-limits"},
		"denied touch-id DB_PROD ":          {Reason: "touch-id"},
		"denied hook  guard: print-token":   {Reason: "guard"},
		"cancel cli GITHUB_TOKEN cancelled": {},
	} {
		r, ok := got[k]
		if !ok || r.To != want.To || r.ID != want.ID || r.Client != want.Client || r.Reason != want.Reason || want.Program != "" && r.Program != want.Program {
			t.Errorf("%q: %v %+v", k, ok, r)
		}
	}
	for place, want := range map[string]string{"k8s:arn:aws:eks:eu-west-1:123456789012:cluster/prod/shop/db (PASSWORD)": "k8s:arn:aws:eks:eu-west-1:123456789012:cluster/prod/shop/db",
		"gitlab:group/shop (X, environment prod)": "gitlab:group/shop", "My notes": "", "Cursor": ""} {
		if r := Trace(audit.Entry{Event: "send", Via: "cli", Result: "sent: " + place}, plain("", "")); r.To != want {
			t.Errorf("%q: %q", place, r.To)
		}
	}
	for label, want := range map[string]string{"Zed 1.2": "Zed", "claude-code 2.1": "claude-code", "Zedsecret": "another client", "": "", "x": "another client"} {
		if client(label) != want {
			t.Errorf("%q: %q", label, client(label))
		}
	}
}

// A key in any field that comes from outside goes nowhere.
func TestTraceSmugglesNothing(t *testing.T) {
	const v = "secret-value"
	uuid := "1b7f9c9e-3a55-4b7e-9a51-6f1f0d6f2f11"
	m := Machine{User: v, Host: v, Stored: func(n string) bool { return n == "K" }, IsKey: func(s string) bool { return strings.Contains(s, v) || s == uuid }}
	for _, event := range []string{"access", "end", "denied", "failed", "read", "gateway", "send", "check", "cancel", "request", "approval", "log-to"} {
		for _, via := range []string{"", "run", "shim", "mcp", "mcp-server", "git", "kube", "aws", "ssh", "send", "cli", "hook", "docker"} {
			for _, text := range []string{v, "sh " + v, "git -> " + v, "git -> https://" + v + "/x", "git -> https://" + v + "@x/y", "sent: " + v, "sent: github:a/" + v, "sent: github:a/b/" + v + " (X)", "guard: " + v + " 1",
				"3 requests to " + v + ", 1 failed", v + ": x", "exit 0 " + v, "off-limits to " + v, "./" + v} {
				for _, session := range []string{v, uuid} {
					e := audit.Entry{Event: event, Via: via, Actor: v, Client: v, Session: session, Command: text, Result: text, Cwd: "/w/" + v, Parent: v + "[1]", Tokens: []string{v},
						Keys: []audit.Key{{Name: v, Print: v}, {Name: "K", Provider: v, Print: v, ID: v}}}
					e.Client = []string{v, "Zed " + v}[len(text)%2]
					b, _ := json.Marshal(Trace(e, m))
					if event == "check" || event == "log-to" || event == "approval" || event == "denied" { // words of the old levels, see TestArgumentsStayHere
						e.Result = ""
						b, _ = json.Marshal(Trace(e, m))
					}
					if bytes.Contains(b, []byte(v)) || bytes.Contains(b, []byte(uuid)) {
						t.Fatalf("%s %s %q: %s", event, via, text, b)
					}
				}
			}
		}
	}
}

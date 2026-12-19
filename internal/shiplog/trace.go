package shiplog

import (
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/audit"
)

// Level trace answers: who used this key, from where, in which AI session, and
// where did it go? It is level full and the fields below, for those who switch
// it on.
//
// Much of a log entry comes from outside: a project's file, a variable, the
// name an MCP client gives itself. Somebody could put a key there. So nothing
// is passed on as it is. A field is a fixed word, a name from a list, or has a
// strict form and is not a key as far as Machine.IsKey can tell.

// Machine is what level trace has to know besides the entry.
type Machine struct {
	User, Host string
	Stored     func(name string) bool
	IsKey      func(text string) bool // also if a key is only a part of it
}

var (
	// Claude Code and Codex use UUIDs.
	sessionRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	userRe    = regexp.MustCompile(`^[\pL\pN._@\\ $-]{1,64}$`)
	hostRe    = regexp.MustCompile(`^(?:[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63}){0,8}|\[[0-9a-f:]{2,39}\])(?::[0-9]{1,5})?$`)
	placeRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,19}:[A-Za-z0-9_.@:-]{1,100}(?:/[A-Za-z0-9_.@-]{1,100}){0,5}$`)
	sentRe    = regexp.MustCompile(`^sent: (\S+)(?: \(|$)`)
	gatewayRe = regexp.MustCompile(`^\d+ requests? to ([^\s,]+)(?:,|$)`)
	provRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,19}$`)
	printRe   = regexp.MustCompile(`^sha256:[A-Za-z0-9+/]{43}=$`)
	idRe      = regexp.MustCompile(`^(?:A[KS]IA[A-Z2-7]{16}|SHA256:[A-Za-z0-9+/]{43})$`)
)

// Trace makes a record of e at level trace.
func Trace(e audit.Entry, m Machine) Record {
	r := From(e, "full", m.Stored)
	ok := func(s string, re *regexp.Regexp) string {
		if !re.MatchString(s) || m.IsKey(s) {
			return ""
		}
		return s
	}
	r.ID, r.Extra = e.ID, e.Extra
	r.User, r.Host, r.Session = ok(m.User, userRe), ok(m.Host, hostRe), ok(e.Session, sessionRe)
	r.Client, r.To, r.Program = client(e.Client), ok(to(e), placeOrHost), ok(traceProgram(e), progRe)
	if m.IsKey(r.Cwd) {
		r.Cwd = ""
	}
	if e.Event == "denied" || e.Event == "failed" {
		r.Reason = reason(e)
	}
	if r.Result == "" {
		if w, _, _ := strings.Cut(e.Result, ":"); outcomes[w] && (e.Event == "send" || e.Event == "cancel") {
			r.Result = w
		}
	}
	for _, k := range e.Keys {
		if !m.Stored(k.Name) {
			continue
		}
		x := audit.Key{Name: k.Name, Provider: ok(k.Provider, provRe)}
		if printRe.MatchString(k.Print) {
			x.Print = k.Print
		}
		if idRe.MatchString(k.ID) {
			x.ID = k.ID
		}
		r.Keys = append(r.Keys, x)
	}
	return r
}

// outcomes are the results of `send` and `hacked --cancel`.
var outcomes = map[string]bool{"sent": true, "noted": true, "forgot": true, "cancelled": true, "invalid": true, "unsure": true, "changed": true,
	"refused": true, "error": true}

var placeOrHost = regexp.MustCompile(placeRe.String() + `|` + hostRe.String())

// to is where the key went, if ocluso knows for sure: it sent the key there
// itself, or gave it out for that host only.
func to(e audit.Entry) string {
	switch e.Event {
	case "send": // "sent: github:acme/shop (NPM_TOKEN, actions)"
		if m := sentRe.FindStringSubmatch(e.Result); m != nil && placeRe.MatchString(m[1]) {
			return m[1]
		}
	case "gateway": // "3 requests to api.openai.com, 1 failed"
		if m := gatewayRe.FindStringSubmatch(e.Result); m != nil {
			return m[1]
		}
	case "access": // "kubectl -> https://k8s.example.com:6443"
		if _, at, ok := strings.Cut(e.Command, " -> "); ok && handsOut(e.Via) {
			if u, err := url.Parse(at); err == nil && u.Host != "" {
				return u.Host
			}
			return at
		}
	}
	return ""
}

// handsOut reports whether via is one of the helpers that answer another
// program. Everywhere else, the command is what somebody typed.
func handsOut(via string) bool {
	switch via {
	case "", "run", "shim", "mcp", "mcp-server", "hook", "shell", "cli", "gui", "ssh", "send", "check", "commit-check", "touch-id":
		return false
	}
	return true
}

// traceProgram is program for the other ways to a key. It also has to be a
// program that exists.
func traceProgram(e audit.Entry) string {
	f := strings.Fields(e.Command)
	switch {
	case e.Via == "run" || e.Via == "shim":
		return program(e)
	case e.Via == "aws" || e.Via == "broker": // whoever asked: "aws[123]"
		p, _, _ := strings.Cut(e.Parent, "[")
		f = []string{p}
	case e.Via == "cli" || e.Via == "hook" || e.Via == "shell" || e.Via == "check" || len(f) == 0:
		return ""
	}
	p := filepath.Base(f[0])
	if e.Via == "mcp" { // a line for a shell
		switch p {
		case "cd", "export", "set", "unset", "source", ".", "eval", "exec", "if", "for", "while", "test", "[", "true", "command":
			return "sh"
		}
	}
	if !progRe.MatchString(p) {
		return ""
	}
	if _, err := exec.LookPath(f[0]); err != nil {
		return ""
	}
	return p
}

// clients are what known MCP clients call themselves, from
// https://github.com/apify/mcp-client-capabilities, and the titles some add.
var clients = []string{"claude-ai", "claude-code", "Claude Code", "Claude", "codex-mcp-client", "Codex", "cursor-vscode", "Cursor", "Visual Studio Code", "Visual-Studio-Code",
	"windsurf-client", "Windsurf", "Zed", "gemini-cli-mcp-client", "github-copilot-developer", "antigravity-client", "amp-mcp-client", "opencode", "goose", "crush",
	"Cline", "Roo-Code", "Kilo-Code", "continue-cli-client", "factory-cli", "Q-DEV-CLI", "ChatGPT", "com.raycast.macos", "Postman-Client", "Cherry Studio"}

// client is the name of a known MCP client. Any other could be any text.
func client(label string) string {
	if label == "" {
		return ""
	}
	for _, c := range clients {
		if n := len(c); strings.EqualFold(label[:min(n, len(label))], c) && (len(label) == n || label[n] == ' ') { // a version follows
			return c
		}
	}
	return "another client"
}

// reasons are the words for why a key was not given, by what the entry says.
// The first that fits counts.
var reasons = []struct{ word, text string }{
	{"guard", "guard: "},
	{"paused", "paused: "},
	{"approval", "approval "},
	{"log-not-sent", "no key was used, because another program"}, {"log-not-sent", "no key was used, because activity"}, {"log-not-sent", "could not be sent in time"},
	{"policy", "your company"},
	{"host-not-allowed", "is not allowed to reach"},
	{"off-limits", "off-limits"}, {"off-limits", "not allowed for "},
	{"not-for-agents", "not available to"}, {"not-for-agents", "AI agents can't"}, {"not-for-agents", "is for people only"},
	{"not-trusted", "not trusted"}, {"not-trusted", "not an approved MCP server"}, {"not-trusted", "not an MCP server you approved"}, {"not-trusted", "not approved"},
	{"other-settings", "other ocluso settings"}, {"other-settings", "OCLUSO_HOME was changed"},
	{"prints-values", "no command prints values"},
	{"key-in-commit", "key in a commit"}, {"key-in-message", "a key in a message"},
	{"unknown-cluster", "does not belong to"}, {"unknown-cluster", "did not say which cluster"},
	{"not-stored", "not stored"}, {"not-stored", "no token called"}, {"not-stored", "is stored; `ocluso list`"},
	{"stand-in", "stand-in"},
	{"short-lived", "temporary key"}, {"short-lived", "short-lived"},
	{"not-readable", "cannot read"}, {"not-readable", "could not be read"},
}

func reason(e audit.Entry) string {
	if e.Via == "touch-id" {
		return "touch-id"
	}
	for _, r := range reasons {
		if strings.Contains(e.Result, r.text) {
			return r.word
		}
	}
	if e.Event == "denied" && handsOut(e.Via) { // git told to print its login, an unknown kubectl
		return "asking-program"
	}
	return "other"
}

// cut takes out of a queued line what a lower level doesn't have. The number
// stays in use, or the receiver would think that a line was lost.
func (r Record) cut(level string) Record {
	if r.Extra {
		return Record{Device: r.Device, Seq: r.Seq, Time: r.Time, Event: "heartbeat"} // says nothing, and every receiver knows it
	}
	r.User, r.Host, r.Session, r.Client, r.To, r.Reason, r.Keys = "", "", "", "", "", "", nil
	switch r.Event {
	case "send", "cancel":
		r.Result = ""
	}
	if !linked(r.Event, r.Via) {
		r.ID = ""
	}
	if r.Via != "run" && r.Via != "shim" {
		r.Program = ""
	}
	if level != "full" {
		r.ID, r.Program, r.Cwd, r.DurationMS = "", "", "", 0
	}
	return r
}

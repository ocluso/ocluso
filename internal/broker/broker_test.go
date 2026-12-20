package broker

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/keyring"
)

func TestHostMatch(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"api.github.com", "api.github.com", true},
		{"api.github.com", "API.GitHub.Com", true},
		{"api.github.com", "api.github.com:443", true},
		{"api.github.com", "api.github.com.", true},
		{"api.github.com", "evil.com", false},
		{"api.github.com", "api.github.com.evil.com", false},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false}, // apex not matched by wildcard
		{"*.example.com", "notexample.com", false},
		{"", "example.com", false},
		{"api.github.com", "", false},

		// The port is part of the allowlist: no port means 443 and nothing else.
		{"api.github.com", "api.github.com:8443", false},
		{"api.github.com:8443", "api.github.com:8443", true},
		{"api.github.com:8443", "api.github.com", false},
		{"api.github.com:443", "api.github.com", true},
		{"*.example.com", "a.example.com:22", false},
		{"*.example.com:8443", "a.example.com:8443", true},
		{"[::1]:8443", "[::1]:8443", true},
		{"[::1]", "[::1]:8443", false},

		// Not hosts: a port that isn't one must not hide another name.
		{"*.example.com", "attacker.test:80.example.com", false},
		{"*.example.com", "attacker.test%2f.example.com", false},
		{"*", "example.com", false},
		{"*.", "example.com", false},
		{"https://api.github.com", "api.github.com", false},
	}
	for _, c := range cases {
		if got := hostMatch(c.pattern, c.host); got != c.want {
			t.Errorf("hostMatch(%q,%q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestCleanHost(t *testing.T) {
	ok := map[string]string{"api.github.com": "api.github.com", "API.Github.com": "api.github.com", "host:443": "host:443",
		"[::1]:8443": "[::1]:8443", "api.github.com.": "api.github.com", "host:0443": "host:443"}
	for h, want := range ok {
		if got, err := cleanHost(h); err != nil || got != want {
			t.Errorf("cleanHost(%q) = %q, %v; want %q", h, got, err, want)
		}
	}
	bad := []string{"", "https://api.github.com", "api.github.com/v3", "a b", "user@host", "a?b", "a#b",
		"host:", ":443", "host:port", "host:0", "host:65536", "host:1:2", "a..b", "-a.com", "a%2fb", "[::1", "[x]", "*.example.com", "a,b"}
	for _, h := range bad {
		if got, err := cleanHost(h); err == nil {
			t.Errorf("cleanHost(%q) = %q, want rejection", h, got)
		}
	}
}

func TestLoadRefusesWhatItWouldIgnore(t *testing.T) {
	load := func(body string) error {
		f := filepath.Join(t.TempDir(), "broker.json")
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(f)
		return err
	}
	good := []string{
		`{"tokens": {}}`,
		`{"tokens": {"GH": {"hosts": ["api.github.com", "*.ghe.example.com:8443"], "agent_allowed": true, "git_user": "oauth2"}}}`,
		`{"tokens": {"K": {"hosts": ["api.example.com"], "scheme": "header", "header": "x-api-key"}}}`,
		`{"tokens": {"GH": {"hosts": ["api.github.com"], "methods": ["get", "HEAD"], "paths": ["/repos/o/*", "/user"]}}}`,
		`{"tokens": {"GH": {"hosts": ["api.github.com"], "paths": ["/"]}}}`,
	}
	for _, body := range good {
		if err := load(body); err != nil {
			t.Errorf("Load(%s): %v", body, err)
		}
	}
	bad := map[string]string{
		"a limit the broker does not enforce":  `{"tokens": {"GH": {"hosts": ["api.github.com"], "rate": "10/m"}}}`,
		"presence it can't ask for yet":        `{"tokens": {"GH": {"hosts": ["api.github.com"], "require_presence": true}}}`,
		"a method that is never forwarded":     `{"tokens": {"GH": {"hosts": ["a.com"], "methods": ["TRACE"]}}}`,
		"no methods at all":                    `{"tokens": {"GH": {"hosts": ["a.com"], "methods": []}}}`,
		"no paths at all":                      `{"tokens": {"GH": {"hosts": ["a.com"], "paths": []}}}`,
		"a path without a slash":               `{"tokens": {"GH": {"hosts": ["a.com"], "paths": ["repos/x"]}}}`,
		"a path with ..":                       `{"tokens": {"GH": {"hosts": ["a.com"], "paths": ["/repos/../admin"]}}}`,
		"a path with a partial wildcard":       `{"tokens": {"GH": {"hosts": ["a.com"], "paths": ["/repos/o*"]}}}`,
		"a path with **":                       `{"tokens": {"GH": {"hosts": ["a.com"], "paths": ["/repos/**"]}}}`,
		"a path with a query":                  `{"tokens": {"GH": {"hosts": ["a.com"], "paths": ["/x?y=1"]}}}`,
		"a path with an escape":                `{"tokens": {"GH": {"hosts": ["a.com"], "paths": ["/x%2Fy"]}}}`,
		"a wildcard over a whole TLD":          `{"tokens": {"GH": {"hosts": ["*.com"]}}}`,
		"a misspelt field":                     `{"tokens": {"GH": {"host": ["api.github.com"]}}}`,
		"a host with a scheme":                 `{"tokens": {"GH": {"hosts": ["https://api.github.com"]}}}`,
		"a host with a path":                   `{"tokens": {"GH": {"hosts": ["api.github.com/v3"]}}}`,
		"a bare wildcard":                      `{"tokens": {"GH": {"hosts": ["*"]}}}`,
		"an unknown scheme":                    `{"tokens": {"GH": {"hosts": ["a.com"], "scheme": "basic"}}}`,
		"header scheme without a header":       `{"tokens": {"GH": {"hosts": ["a.com"], "scheme": "header"}}}`,
		"a header without the header scheme":   `{"tokens": {"GH": {"hosts": ["a.com"], "header": "X-Api-Key"}}}`,
		"Authorization as a verbatim header":   `{"tokens": {"GH": {"hosts": ["a.com"], "scheme": "header", "header": "authorization"}}}`,
		"a header the gateway owns":            `{"tokens": {"GH": {"hosts": ["a.com"], "scheme": "header", "header": "Host"}}}`,
		"a git user that breaks Basic auth":    `{"tokens": {"GH": {"hosts": ["a.com"], "git_user": "a:b"}}}`,
		"a token name the keychain can't hold": `{"tokens": {"bad name": {"hosts": ["a.com"]}}}`,
	}
	for what, body := range bad {
		if err := load(body); err == nil {
			t.Errorf("Load accepted %s: %s", what, body)
		}
	}
	if p, err := Load(filepath.Join(t.TempDir(), "none.json")); err != nil || len(p.Tokens) != 0 {
		t.Errorf("a missing file should be an empty policy: %v, %v", p, err)
	}
}

func TestHeaderSpelling(t *testing.T) {
	tp := TokenPolicy{Scheme: HeaderScheme, Header: "x-api-key"}
	if tp.header() != "X-Api-Key" || tp.scheme() != HeaderScheme {
		t.Errorf("header/scheme = %q/%q", tp.header(), tp.scheme())
	}
	// What the reply says must be what the gateway does.
	if tp := (TokenPolicy{Scheme: HeaderScheme}); tp.header() != "Authorization" || tp.scheme() != Bearer {
		t.Errorf("header scheme without a header: %q/%q", tp.header(), tp.scheme())
	}
}

func testDaemon(tokens map[string]TokenPolicy, stored map[string]string) *Daemon {
	kr := keyring.NewMemory()
	for n, v := range stored {
		kr.Set(n, v)
	}
	d := New(kr, &Policy{Tokens: tokens}, os.Getuid())
	d.audit = func(audit.Entry) {}
	return d
}

func TestAuthorize(t *testing.T) {
	d := testDaemon(map[string]TokenPolicy{
		"GH":   {Hosts: []string{"api.github.com"}, AgentAllowed: true},
		"PROD": {Hosts: []string{"api.stripe.com"}}, // human-only
	}, nil)

	cases := []struct {
		actor, token, host string
		allowed            bool
	}{
		{"human", "GH", "api.github.com", true},
		{"claude-code", "GH", "api.github.com", true},    // agent allowed on GH
		{"human", "GH", "evil.com", false},               // host not on allowlist
		{"human", "GH", "api.github.com:8443", false},    // nor another port on it
		{"human", "MISSING", "api.github.com", false},    // no policy
		{"human", "PROD", "api.stripe.com", true},        // human ok
		{"claude-code", "PROD", "api.stripe.com", false}, // agent barred from PROD
		{unverified, "PROD", "api.stripe.com", false},    // and so is a caller nobody can vouch for
		{unverified, "GH", "api.github.com", true},
	}
	for _, c := range cases {
		_, deny := d.Authorize(c.actor, c.token, c.host)
		if (deny == "") != c.allowed {
			t.Errorf("Authorize(%q,%q,%q): allowed=%v, deny=%q", c.actor, c.token, c.host, c.allowed, deny)
		}
	}
}

// A daemon that runs as another user can't see its callers' environment, so it
// must not call one "human" because it found no agent.
func TestBlindDaemonDoesNotVouch(t *testing.T) {
	d := testDaemon(nil, nil)
	if d.blind {
		t.Fatal("a daemon for its own uid is not blind")
	}
	other := New(keyring.NewMemory(), &Policy{}, os.Getuid()+1)
	if !other.blind {
		t.Fatal("a daemon for another uid is blind")
	}
	if got := other.actorOf(1); got != unverified { // pid 1 is never an agent
		t.Errorf("actorOf = %q, want %q", got, unverified)
	}
	if got := d.actorOf(1); got != "human" {
		t.Errorf("actorOf = %q, want human", got)
	}
}

// startTest runs a daemon on a temp socket and returns its path, with a
// collector for audit events. AgentAllowed is set so the result does not
// depend on whether the test runner's process tree looks like an agent.
func startTest(t *testing.T, tokens map[string]TokenPolicy, stored map[string]string) (string, func() []audit.Entry) {
	t.Helper()
	d := testDaemon(tokens, stored)
	var mu sync.Mutex
	var log []audit.Entry
	d.audit = func(e audit.Entry) { mu.Lock(); log = append(log, e); mu.Unlock() }

	// Not t.TempDir(): a unix socket path has to be short.
	dir, err := os.MkdirTemp("", "brk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "b.sock")
	done := make(chan error, 1)
	go func() { done <- d.Serve(path) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if fi, err := os.Stat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("Serve ended early: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the broker socket did not appear")
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Cleanup(func() { d.Close(); <-done })
	return path, func() []audit.Entry { mu.Lock(); defer mu.Unlock(); return append([]audit.Entry(nil), log...) }
}

func TestServeGateway(t *testing.T) {
	path, events := startTest(t,
		map[string]TokenPolicy{"GH": {Hosts: []string{"api.github.com"}, AgentAllowed: true}},
		map[string]string{"GH": "ghp_secretvalue123456"})

	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %v, %v; want 0600 for a same-user daemon", fi.Mode().Perm(), err)
	}

	// Allowed host: a gateway opens.
	rep, sess, err := Open(path, Request{Op: "http", Token: "GH", Host: "api.github.com"})
	if err != nil {
		t.Fatalf("Open allowed: %v", err)
	}
	if rep.BaseURL == "" || rep.StandIn == "" {
		t.Fatalf("empty reply: %+v", rep)
	}
	if rep.StandIn == "ghp_secretvalue123456" {
		t.Fatal("reply leaked the real value instead of a stand-in")
	}
	if rep.Header != "Authorization" || rep.Scheme != string(Bearer) {
		t.Errorf("header/scheme = %q/%q", rep.Header, rep.Scheme)
	}
	sess.Close()

	// git op on the same allowlisted host: a git gateway opens (no stand-in).
	grep, gsess, err := Open(path, Request{Op: "git", Token: "GH", Host: "API.GitHub.com"})
	if err != nil {
		t.Fatalf("Open git: %v", err)
	}
	if grep.BaseURL == "" || grep.Scheme != "git" || grep.StandIn != "" {
		t.Fatalf("git reply: %+v", grep)
	}
	if grep.Header != "insteadOf https://api.github.com/" {
		t.Errorf("git reply names %q", grep.Header)
	}
	if strings.Contains(grep.BaseURL, "ghp_") {
		t.Fatal("git reply leaked the value")
	}
	gsess.Close()

	for what, req := range map[string]Request{
		"a host that is not allowed":   {Op: "http", Token: "GH", Host: "evil.com"},
		"another port on the host":     {Op: "http", Token: "GH", Host: "api.github.com:8443"},
		"a token without a policy":     {Op: "http", Token: "NOPE", Host: "api.github.com"},
		"an op that does not exist":    {Op: "exec", Token: "GH", Host: "api.github.com"},
		"a host that is not a host":    {Op: "http", Token: "GH", Host: "api.github.com/x"},
		"a token name that is no name": {Op: "http", Token: "GH\n" + strings.Repeat("x", 500), Host: "api.github.com"},
	} {
		if _, _, err := Open(path, req); err == nil {
			t.Errorf("Open with %s should fail", what)
		}
	}

	// The end events are written after the sessions close.
	deadline := time.Now().Add(2 * time.Second)
	count := func() (access, denied, end int) {
		for _, e := range events() {
			switch e.Event {
			case "access":
				access++
			case "denied":
				denied++
			case "end":
				end++
			}
			for _, n := range e.Tokens {
				if len(n) > 128 {
					t.Fatalf("an unchecked token name reached the audit log: %d bytes", len(n))
				}
			}
		}
		return
	}
	for {
		access, denied, end := count()
		if access == 2 && denied == 3 && end == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit: %d access, %d denied, %d end; want 2, 3, 2", access, denied, end)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestServeLeavesFilesAlone(t *testing.T) {
	d := testDaemon(nil, nil)
	f := filepath.Join(t.TempDir(), "precious")
	if err := os.WriteFile(f, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Serve(f); err == nil {
		d.Close()
		t.Fatal("Serve took a file's place")
	}
	if b, err := os.ReadFile(f); err != nil || string(b) != "keep" {
		t.Fatalf("the file was touched: %q, %v", b, err)
	}
}

func TestCloseBeforeServe(t *testing.T) {
	d := testDaemon(nil, nil)
	d.Close()
	dir, err := os.MkdirTemp("", "brk")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	done := make(chan error, 1)
	go func() { done <- d.Serve(filepath.Join(dir, "b.sock")) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve kept running after Close")
	}
}

func TestSessionCeiling(t *testing.T) {
	path, _ := startTest(t,
		map[string]TokenPolicy{"GH": {Hosts: []string{"api.github.com"}, AgentAllowed: true}},
		map[string]string{"GH": "ghp_secretvalue123456"})
	for i := 0; i < maxSessions; i++ {
		_, sess, err := Open(path, Request{Op: "http", Token: "GH", Host: "api.github.com"})
		if err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
		defer sess.Close()
	}
	if _, _, err := Open(path, Request{Op: "http", Token: "GH", Host: "api.github.com"}); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("session %d should be refused, got %v", maxSessions+1, err)
	}
}

type loggedErr struct{ error }

func (loggedErr) Logged() bool { return true }

// May is asked once per session, before the key is read, and what it has
// logged itself is not logged twice.
func TestMayIsAskedOncePerSession(t *testing.T) {
	d := testDaemon(map[string]TokenPolicy{"GH": {Hosts: []string{"api.github.com"}, AgentAllowed: true}}, map[string]string{"GH": "ghp_secretvalue123456"})
	calls, entries := 0, 0
	var say error
	d.May = func(string, string) error { calls++; return say }
	d.audit = func(audit.Entry) { entries++ }
	ask := func() (rep Reply) {
		t.Helper()
		dir, err := os.MkdirTemp("", "brk")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if c, err := l.AcceptUnix(); err == nil {
				d.handle(c)
			}
		}()
		rep, c, err := Open(l.Addr().String(), Request{Op: "http", Token: "GH", Host: "api.github.com"})
		if err == nil {
			c.Close()
		}
		<-done
		return rep
	}
	if rep := ask(); rep.Error != "" || calls != 1 || entries != 2 {
		t.Errorf("allowed: %+v, %d calls, %d entries", rep, calls, entries)
	}
	say = errors.New("no")
	if rep := ask(); rep.Error != "no" || rep.StandIn != "" || calls != 2 || entries != 3 {
		t.Errorf("refused: %+v, %d calls, %d entries", rep, calls, entries)
	}
	say = loggedErr{say}
	if rep := ask(); rep.Error != "no" || calls != 3 || entries != 3 {
		t.Errorf("refused and logged: %+v, %d calls, %d entries", rep, calls, entries)
	}
}

func TestLoadUppercasesMethods(t *testing.T) {
	f := filepath.Join(t.TempDir(), "broker.json")
	os.WriteFile(f, []byte(`{"tokens": {"GH": {"hosts": ["api.github.com"], "methods": ["get"]}}}`), 0o600)
	p, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Tokens["GH"].Methods; len(got) != 1 || got[0] != "GET" {
		t.Errorf("methods = %v", got)
	}
}

func TestAllowRequest(t *testing.T) {
	tp := TokenPolicy{Methods: []string{"GET", "HEAD"}, Paths: []string{"/repos/o/*", "/user", "/search/"}}
	cases := []struct {
		method, path string
		ok           bool
	}{
		{"GET", "/repos/o/r", true},
		{"GET", "/repos/o/r/pulls/1", true},
		{"get", "/repos/o/r/", true},
		{"HEAD", "/user", true},
		{"GET", "/user/repos", true}, // a prefix of whole segments
		{"GET", "/search/code", true},
		{"GET", "/search", true},
		{"POST", "/repos/o/r/issues", false}, // method
		{"DELETE", "/repos/o/r", false},
		{"GET", "/repos/o", false}, // * needs a segment
		{"GET", "/repos/other/r", false},
		{"GET", "/repos/O/r", false}, // case counts
		{"GET", "/users", false},     // not a segment prefix of /user
		{"GET", "/", false},
		{"GET", "/repos/o/r%2F..%2F..%2Fadmin", false}, // an encoded slash
		{"GET", "/repos/o/r%5Cx", false},               // an encoded backslash
		{"GET", "/repos/o/%2e%2e/x", false},
		{"GET", "/repos//o/r", false},
		{"GET", "repos/o/r", false},
		{"GET", "/repos/o/r%zz", false},
		{"GET", "/repos/o/a%20b", true}, // other escapes are fine
	}
	for _, c := range cases {
		why := tp.allowRequest(c.method, c.path)
		if (why == "") != c.ok {
			t.Errorf("allowRequest(%q, %q) = %q, want ok=%v", c.method, c.path, why, c.ok)
		}
	}
	if why := (TokenPolicy{}).allowRequest("DELETE", "/anything//at/all"); why != "" {
		t.Errorf("no limits should allow everything, got %q", why)
	}
	if why := (TokenPolicy{Paths: []string{"/"}}).allowRequest("GET", "/a/b"); why != "" {
		t.Errorf(`"/" should allow every path, got %q`, why)
	}
}

func TestWarnings(t *testing.T) {
	p := &Policy{Tokens: map[string]TokenPolicy{
		"A": {Hosts: []string{"*.amazonaws.com", "*.execute-api.us-east-1.amazonaws.com", "api.github.com"}},
		"B": {Hosts: []string{"*.vercel.app", "myapp.vercel.app", "*.myapp.vercel.app"}},
		"C": {Hosts: []string{"raw.githubusercontent.com", "*.github.io", "webhook.site"}},
		"D": {Hosts: []string{"raw.githubusercontent.com"}, Paths: []string{"/me/*"}},
		"E": {Hosts: []string{"*.githubusercontent.com"}},
		"F": {Hosts: []string{"*.example.com", "api.openai.com"}},
	}}
	got := strings.Join(p.Warnings(), "\n")
	for _, want := range []string{
		`A: "*.amazonaws.com"`, `A: "*.execute-api.us-east-1.amazonaws.com"`,
		`B: "*.vercel.app"`,
		`C: "raw.githubusercontent.com"`, `C: "*.github.io"`, `C: "webhook.site"`,
		`E: "*.githubusercontent.com"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no warning for %s in:\n%s", want, got)
		}
	}
	for _, not := range []string{"api.github.com", `"myapp.vercel.app"`, `"*.myapp.vercel.app"`, "D:", "F:"} {
		if strings.Contains(got, not) {
			t.Errorf("a warning names %s:\n%s", not, got)
		}
	}
}

// The daemon's HTTP gateway holds every request to the token's methods and
// paths, and logs what it refuses. Nothing here reaches the network: refused
// requests never leave the gateway.
func TestHTTPGatewayKeepsToThePolicy(t *testing.T) {
	path, events := startTest(t,
		map[string]TokenPolicy{"GH": {Hosts: []string{"api.github.com"}, AgentAllowed: true, Methods: []string{"GET"}, Paths: []string{"/repos/o/*"}}},
		map[string]string{"GH": "ghp_secretvalue123456"})
	rep, sess, err := Open(path, Request{Op: "http", Token: "GH", Host: "api.github.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	for _, c := range [][2]string{{"POST", "/repos/o/r/issues"}, {"GET", "/user"}, {"DELETE", "/repos/o/r"}} {
		req, _ := http.NewRequest(c[0], rep.BaseURL+c[1], nil)
		req.Header.Set("Authorization", "Bearer "+rep.StandIn)
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "broker policy") {
			t.Errorf("%s %s: %d %s", c[0], c[1], resp.StatusCode, b)
		}
	}
	var denied []string
	for _, e := range events() {
		if e.Event == "denied" {
			denied = append(denied, e.Command)
		}
	}
	want := "http -> api.github.com: POST /repos/o/r/issues|http -> api.github.com: GET /user|http -> api.github.com: DELETE /repos/o/r"
	if strings.Join(denied, "|") != want {
		t.Errorf("denied entries %q", denied)
	}
}

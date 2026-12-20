package broker

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const ghValue = "ghp_realvalue0123456789abcdefghijkl"

// fakeGitHub stands in for every GitHub host: it records what arrives, by the
// Host gh meant, and answers with the key repeated, to see it masked.
type fakeGitHub struct {
	mu   sync.Mutex
	seen []string
	srv  *httptest.Server
}

func (f *fakeGitHub) got() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	f := &fakeGitHub{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.seen = append(f.seen, r.Host+" "+r.Method+" "+r.URL.Path+" auth="+r.Header.Get("Authorization"))
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"login":"octo","echo":"`+r.Header.Get("Authorization")+`"}`)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGitHub) options(owner int) ghOptions {
	addr := f.srv.Listener.Addr().String()
	tr := f.srv.Client().Transport.(*http.Transport).Clone()
	return ghOptions{owner: owner, mode: 0o600, tr: tr, upstream: func(string) *url.URL { return &url.URL{Scheme: "https", Host: addr} }}
}

func shortDir(t *testing.T) string {
	dir, err := os.MkdirTemp("", "gh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// overSocket is what gh does with http_unix_socket: plain HTTP down the socket
// (the URLs say http:// so that net/http doesn't start TLS on it).
func overSocket(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
		DisableCompression: true,
	}}
}

func get(t *testing.T, c *http.Client, method, target, auth string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, target, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestGHGateway(t *testing.T) {
	f := newFakeGitHub(t)
	tp := TokenPolicy{Hosts: []string{"api.github.com", "uploads.github.com"}, Methods: []string{"GET", "POST"}, Paths: []string{"/user", "/repos/o/*", "/graphql"}}
	o := f.options(os.Getuid())
	o.allow = tp.allowRequest
	gw, err := startGHGateway(shortDir(t), tp, ghValue, "ocluso_gh_standin", o)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.close()
	if fi, err := os.Stat(gw.path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket: %v %v", fi, err)
	}
	c := overSocket(gw.path)

	code, body := get(t, c, "GET", "http://api.github.com/user", "token ocluso_gh_standin")
	if code != 200 || strings.Contains(body, ghValue) || !strings.Contains(body, "octo") {
		t.Fatalf("GET /user: %d %s", code, body)
	}
	if code, _ := get(t, c, "POST", "http://api.github.com/graphql", "bearer ocluso_gh_standin"); code != 200 {
		t.Errorf("POST /graphql: %d", code)
	}
	if code, _ := get(t, c, "GET", "http://objects.githubusercontent.com/asset", ""); code != 200 {
		t.Errorf("a download host without a key: %d", code)
	}
	seen := f.got()
	want := []string{
		"api.github.com GET /user auth=token " + ghValue,
		"api.github.com POST /graphql auth=bearer " + ghValue,
		"objects.githubusercontent.com GET /asset auth=",
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Fatalf("upstream saw\n%s\nwant\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}

	for what, c2 := range map[string][3]string{
		"no stand-in":                 {"GET", "http://api.github.com/user", ""},
		"another token":               {"GET", "http://api.github.com/user", "token ghp_someoneelses"},
		"a method the policy refuses": {"DELETE", "http://api.github.com/repos/o/r", "token ocluso_gh_standin"},
		"a path the policy refuses":   {"GET", "http://api.github.com/orgs/o", "token ocluso_gh_standin"},
		"a host the policy lacks":     {"GET", "http://evil.example/user", "token ocluso_gh_standin"},
		"a download host with a key":  {"GET", "http://objects.githubusercontent.com/x", "token ocluso_gh_standin"},
		"github.com, not allowed":     {"GET", "http://github.com/login", "token ocluso_gh_standin"},
		"another port":                {"GET", "http://api.github.com:8443/user", "token ocluso_gh_standin"},
	} {
		if code, _ := get(t, c, c2[0], c2[1], c2[2]); code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", what, code)
		}
	}
	if n := len(f.got()); n != len(want) {
		t.Errorf("refused requests reached upstream: %v", f.got()[len(want):])
	}

	// A request written by hand, in absolute form, as a proxy would get it.
	conn, err := net.Dial("unix", gw.path)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "GET https://api.github.com/user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: token ocluso_gh_standin\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("absolute-form request: %v %v", resp, err)
	}
	conn.Close()

	gw.close()
	if _, err := os.Stat(gw.path); !os.IsNotExist(err) {
		t.Errorf("the socket is still there after close: %v", err)
	}
}

// Another user's connection is dropped before anything is read.
func TestGHGatewayOnlyForItsOwner(t *testing.T) {
	f := newFakeGitHub(t)
	gw, err := startGHGateway(shortDir(t), TokenPolicy{Hosts: []string{"api.github.com"}}, ghValue, "st", f.options(os.Getuid()+1))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.close()
	req, _ := http.NewRequest("GET", "http://api.github.com/user", nil)
	req.Header.Set("Authorization", "token st")
	if resp, err := overSocket(gw.path).Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("a connection from another uid got an answer: %d", resp.StatusCode)
	}
	if len(f.got()) != 0 {
		t.Error("upstream was reached")
	}
}

// The daemon's "gh" op opens the socket next to its own, refuses a token not
// allowed for the host, and removes the socket when the session ends.
func TestServeGH(t *testing.T) {
	f := newFakeGitHub(t)
	d := testDaemon(map[string]TokenPolicy{"GH": {Hosts: []string{"api.github.com"}, AgentAllowed: true}}, map[string]string{"GH": ghValue})
	o := f.options(0)
	d.ghUpstream, d.ghTransport = o.upstream, o.tr
	dir := shortDir(t)
	path := filepath.Join(dir, "b.sock")
	done := make(chan error, 1)
	go func() { done <- d.Serve(path) }()
	t.Cleanup(func() { d.Close(); <-done })
	var rep Reply
	var sess io.Closer
	var err error
	for i := 0; i < 500; i++ {
		if rep, sess, err = Open(path, Request{Op: "gh", Token: "GH", Host: "api.github.com"}); err == nil || rep.Error != "" {
			break
		}
		waitABit()
	}
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scheme != "gh" || filepath.Dir(rep.Socket) != dir || rep.StandIn == "" || strings.Contains(rep.StandIn, ghValue) {
		t.Fatalf("reply %+v", rep)
	}
	if code, body := get(t, overSocket(rep.Socket), "GET", "http://api.github.com/user", "token "+rep.StandIn); code != 200 || strings.Contains(body, ghValue) {
		t.Fatalf("through the daemon's socket: %d %s", code, body)
	}
	sess.Close()
	for i := 0; i < 500; i++ {
		if _, err := os.Stat(rep.Socket); os.IsNotExist(err) {
			break
		}
		waitABit()
	}
	if _, err := os.Stat(rep.Socket); !os.IsNotExist(err) {
		t.Error("the gh socket outlived its session")
	}
	if _, _, err := Open(path, Request{Op: "gh", Token: "GH", Host: "evil.example"}); err == nil {
		t.Error("a gh gateway for a host the token can't reach")
	}
}

// realGH finds gh itself, not an ocluso shim in front of it: a shim would put
// the user's own token in place of the test's stand-in.
func realGH(t *testing.T) string {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		p := filepath.Join(dir, "gh")
		b, err := os.ReadFile(p)
		if err != nil || len(b) < 4 {
			continue
		}
		if strings.HasPrefix(string(b), "#!") { // a script: a shim, or a wrapper we can't vouch for
			continue
		}
		return p
	}
	t.Skip("gh is not installed")
	return ""
}

// gh itself, pointed at the gateway with http_unix_socket and given only the
// stand-in, gets its answer; the fake GitHub gets the real key.
func TestRealGHThroughGateway(t *testing.T) {
	gh := realGH(t)
	f := newFakeGitHub(t)
	tp := TokenPolicy{Hosts: []string{"api.github.com"}}
	gw, err := startGHGateway(shortDir(t), tp, ghValue, "ocluso_gh_standin", f.options(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.close()
	home := t.TempDir()
	cfg := filepath.Join(home, "gh")
	env, err := GHEnv(gw.path, "ocluso_gh_standin", "", cfg)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(gh, "api", "/user", "--jq", ".login")
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "GH_NO_UPDATE_NOTIFIER=1", "GH_PROMPT_DISABLED=1"}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "octo" {
		t.Fatalf("gh api /user: %v\n%s", err, out)
	}
	if seen := f.got(); len(seen) != 1 || seen[0] != "api.github.com GET /user auth=token "+ghValue {
		t.Errorf("upstream saw %q", seen)
	}
}

func waitABit() { time.Sleep(10 * time.Millisecond) }

func TestGHEnvKeepsTheUsersSettings(t *testing.T) {
	user, run := t.TempDir(), filepath.Join(t.TempDir(), "run")
	os.WriteFile(filepath.Join(user, "config.yml"), []byte("git_protocol: https\nhttp_unix_socket: /tmp/old.sock\naliases:\n    co: pr checkout\n"), 0o600)
	os.WriteFile(filepath.Join(user, "hosts.yml"), []byte("github.com:\n    oauth_token: gho_stored\n"), 0o600)
	env, err := GHEnv("/var/db/x/gh-1.sock", "st", user, run)
	if err != nil {
		t.Fatal(err)
	}
	if env["GH_CONFIG_DIR"] != run || env["GH_TOKEN"] != "st" || env["GH_TELEMETRY"] != "0" {
		t.Errorf("env %v", env)
	}
	cfg, _ := os.ReadFile(filepath.Join(run, "config.yml"))
	want := "git_protocol: https\naliases:\n    co: pr checkout\nhttp_unix_socket: \"/var/db/x/gh-1.sock\"\n"
	if string(cfg) != want {
		t.Errorf("config.yml:\n%s\nwant\n%s", cfg, want)
	}
	if b, err := os.ReadFile(filepath.Join(run, "hosts.yml")); err != nil || len(b) != 0 {
		t.Errorf("hosts.yml must be empty, so no stored login is used: %q %v", b, err)
	}
	if fi, _ := os.Stat(run); fi.Mode().Perm() != 0o700 {
		t.Errorf("run folder mode %v", fi.Mode().Perm())
	}
	if _, err := GHEnv("rel.sock", "st", "", run); err == nil {
		t.Error("a relative socket path")
	}
	if _, err := GHEnv("/a\"b.sock", "st", "", run); err == nil {
		t.Error("a quote in the socket path")
	}
	if got := GHConfigDir(func(k string) string { return map[string]string{"HOME": "/h"}[k] }); got != "/h/.config/gh" {
		t.Errorf("GHConfigDir = %q", got)
	}
	if got := GHConfigDir(func(k string) string { return map[string]string{"HOME": "/h", "GH_CONFIG_DIR": "/c"}[k] }); got != "/c" {
		t.Errorf("GHConfigDir = %q", got)
	}
}

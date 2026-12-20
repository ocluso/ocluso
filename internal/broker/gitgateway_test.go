package broker

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func testTransport() *http.Transport { return http.DefaultTransport.(*http.Transport).Clone() }

// noFollow shows a redirect instead of following it.
var noFollow = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func testGateway(t *testing.T, upstream http.HandlerFunc) (*gitGateway, *httptest.Server) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	base, _ := url.Parse(up.URL)
	gw, err := startGitGateway("x-access-token", "ghp_tok", base, testTransport(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gw.close)
	return gw, up
}

func do(t *testing.T, method, target string, hdr ...string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i] == "Host" { // net/http takes it from here, not from the headers
			req.Host = hdr[i+1]
			continue
		}
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

func TestGitGatewayInjectsBasicAuth(t *testing.T) {
	var gotAuth, gotPath, gotQuery string
	gw, _ := testGateway(t, func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath, gotQuery = r.Header.Get("Authorization"), r.URL.Path, r.URL.RawQuery
		w.Write([]byte("ok"))
	})

	// git-style request to the gateway. Whatever credential the client sends
	// is replaced, not passed on.
	resp := do(t, "GET", gw.baseURL()+"owner/repo.git/info/refs?service=git-upload-pack", "Authorization", "Basic Y2xpZW50OnNlbnQ=")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:ghp_tok"))
	if gotAuth != want {
		t.Errorf("upstream saw Authorization %q, want %q", gotAuth, want)
	}
	if gotPath != "/owner/repo.git/info/refs" {
		t.Errorf("upstream path = %q (the gateway's own prefix must not be passed on)", gotPath)
	}
	if gotQuery != "service=git-upload-pack" {
		t.Errorf("upstream query = %q", gotQuery)
	}
	if reqs, _, _ := gw.stats(); reqs != 1 {
		t.Errorf("reqs = %d, want 1", reqs)
	}
}

func TestGitGatewayOnlyForItsCaller(t *testing.T) {
	gw, _ := testGateway(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("%s %s reached upstream", r.Method, r.URL)
	})
	git := "owner/repo.git/info/refs?service=git-upload-pack"
	root := "http://" + gw.addr + "/"

	cases := map[string]*http.Response{
		"a browser":                     do(t, "GET", gw.baseURL()+git, "Origin", "https://evil.example"),
		"a browser (fetch metadata)":    do(t, "GET", gw.baseURL()+git, "Sec-Fetch-Site", "cross-site"),
		"a program that found the port": do(t, "GET", root+git),
		"a guessed prefix":              do(t, "GET", root+strings.Repeat("A", len(gw.prefix)-1)+"/"+git),
		"the prefix alone":              do(t, "GET", "http://"+gw.addr+gw.prefix),
		"another name for 127.0.0.1":    do(t, "GET", gw.baseURL()+git, "Host", "localhost:1"),
	}
	for what, resp := range cases {
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", what, resp.StatusCode)
		}
	}
	if reqs, _, _ := gw.stats(); reqs != 0 {
		t.Errorf("reqs = %d, want 0", reqs)
	}
}

func TestGitGatewayOnlyGit(t *testing.T) {
	var seen []string
	gw, _ := testGateway(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
	})
	allowed := [][2]string{
		{"GET", "o/r.git/info/refs?service=git-upload-pack"},
		{"GET", "o/r.git/info/refs?service=git-receive-pack"},
		{"POST", "o/r.git/git-upload-pack"},
		{"POST", "o/r.git/git-receive-pack"},
		{"POST", "o/r.git/info/lfs/objects/batch"},
		{"GET", "o/r.git/info/lfs/locks"},
	}
	for _, c := range allowed {
		if resp := do(t, c[0], gw.baseURL()+c[1]); resp.StatusCode != http.StatusOK {
			t.Errorf("%s %s: status = %d, want 200", c[0], c[1], resp.StatusCode)
		}
	}
	if len(seen) != len(allowed) {
		t.Fatalf("upstream saw %v", seen)
	}
	seen = nil
	// The rest of what the host serves is not what a git token is here for.
	refused := [][2]string{
		{"GET", "api/v4/user"},
		{"GET", "user/repos"},
		{"DELETE", "repos/o/r"},
		{"POST", "o/r.git/info/refs?service=git-upload-pack"},
		{"GET", "o/r.git/info/refs"},
		{"GET", "o/r.git/info/refs?service=rm"},
		{"GET", "o/r.git/git-upload-pack"},
		{"PUT", "o/r.git/git-receive-pack"},
		{"DELETE", "o/r.git/info/lfs/locks"},
		{"GET", "o/r.git/info/lfs/../../../../api/v4/user"},
		{"GET", "o/r.git/info/lfs/%2e%2e/%2e%2e/api/v4/user"},
		{"GET", "o/r.git/HEAD"},
		{"OPTIONS", "o/r.git/git-upload-pack"},
	}
	for _, c := range refused {
		if resp := do(t, c[0], gw.baseURL()+c[1]); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s: status = %d, want 403", c[0], c[1], resp.StatusCode)
		}
	}
	if len(seen) != 0 {
		t.Errorf("upstream saw %v", seen)
	}
}

// A renamed repository answers with a redirect to its new address on the same
// host. git must stay on the gateway, or it arrives there without a credential.
func TestGitGatewayKeepsRedirectsHere(t *testing.T) {
	var up *httptest.Server
	gw, up := testGateway(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/old/"):
			http.Redirect(w, r, up.URL+"/new/repo.git/info/refs?service=git-upload-pack", http.StatusMovedPermanently)
		case strings.HasPrefix(r.URL.Path, "/away/"):
			http.Redirect(w, r, "https://elsewhere.example/x.git/info/refs?service=git-upload-pack", http.StatusFound)
		}
	})
	resp := do(t, "GET", gw.baseURL()+"old/repo.git/info/refs?service=git-upload-pack")
	if got, want := resp.Header.Get("Location"), gw.baseURL()+"new/repo.git/info/refs?service=git-upload-pack"; got != want {
		t.Errorf("Location = %q, want %q", got, want)
	}
	// Somewhere else is none of the gateway's business: git goes there without the token.
	resp = do(t, "GET", gw.baseURL()+"away/repo.git/info/refs?service=git-upload-pack")
	if got := resp.Header.Get("Location"); !strings.HasPrefix(got, "https://elsewhere.example/") {
		t.Errorf("Location = %q", got)
	}
}

func TestGitGatewayRefusesWhatBasicAuthCantCarry(t *testing.T) {
	base, _ := url.Parse("https://example.com")
	for _, c := range [][2]string{{"x-access-token", "line\nbreak"}, {"a:b", "tok"}, {"sp ace", "tok"}} {
		if gw, err := startGitGateway(c[0], c[1], base, testTransport(), nil); err == nil {
			gw.close()
			t.Errorf("startGitGateway(%q, %q) should fail", c[0], c[1])
		}
	}
}

// The real thing: git clones from and pushes to `git http-backend` through the
// gateway, with no credential of its own.
func TestRealGitThroughGateway(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	out, err := exec.Command(git, "--exec-path").Output()
	backend := filepath.Join(strings.TrimSpace(string(out)), "git-http-backend")
	if _, serr := os.Stat(backend); err != nil || serr != nil {
		t.Skip("no git http-backend")
	}
	root := t.TempDir()
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command(git, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "HOME="+root, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "NO_PROXY=127.0.0.1", "no_proxy=127.0.0.1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	run(root, "init", "--quiet", "--bare", "repo.git")
	run(filepath.Join(root, "repo.git"), "symbolic-ref", "HEAD", "refs/heads/main")

	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:ghp_tok"))
	cgiGit := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=t", "PATH=" + os.Getenv("PATH")}}
	gw, _ := testGateway(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != want {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		cgiGit.ServeHTTP(w, r)
	})

	const remote = "https://git.example.invalid/repo.git"
	via := "url." + gw.baseURL() + ".insteadOf=https://git.example.invalid/"
	work := filepath.Join(root, "work")
	run(root, "-c", via, "clone", "--quiet", remote, work)
	if err := os.WriteFile(filepath.Join(work, "hello.txt"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(work, "add", "hello.txt")
	run(work, "commit", "--quiet", "-m", "hello")
	run(work, "-c", via, "push", "--quiet", "origin", "HEAD:refs/heads/main")

	again := filepath.Join(root, "again")
	run(root, "-c", via, "clone", "--quiet", remote, again)
	if b, err := os.ReadFile(filepath.Join(again, "hello.txt")); err != nil || string(b) != "hi\n" {
		t.Fatalf("the push did not arrive: %q, %v", b, err)
	}
	if reqs, errs, _ := gw.stats(); reqs == 0 || errs != 0 {
		t.Errorf("reqs = %d, errs = %d", reqs, errs)
	}
}

// methods and paths hold on the git gateway too: a fetch counts as GET, a push
// as POST, and paths name repositories.
func TestGitGatewayKeepsToThePolicy(t *testing.T) {
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.Path+" "+string(b))
	}))
	t.Cleanup(up.Close)
	base, _ := url.Parse(up.URL)
	tp := TokenPolicy{Methods: []string{"GET"}, Paths: []string{"/o/*"}}
	var refused []string
	gw, err := startGitGateway("x-access-token", "ghp_tok", base, testTransport(), func(m, p string) string {
		why := tp.allowRequest(m, p)
		if why != "" {
			refused = append(refused, m+" "+p)
		}
		return why
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gw.close)
	post := func(path, body string) int {
		resp, err := http.Post(gw.baseURL()+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := do(t, "GET", gw.baseURL()+"o/r.git/info/refs?service=git-upload-pack").StatusCode; c != 200 {
		t.Errorf("ref listing for a fetch: %d", c)
	}
	if c := post("o/r.git/git-upload-pack", "want"); c != 200 {
		t.Errorf("fetch: %d", c)
	}
	if c := post("o/r.git/info/lfs/objects/batch", `{"operation":"download","objects":[]}`); c != 200 {
		t.Errorf("LFS download: %d", c)
	}
	if c := do(t, "GET", gw.baseURL()+"o/r.git/info/refs?service=git-receive-pack").StatusCode; c != 403 {
		t.Errorf("ref listing for a push: %d", c)
	}
	if c := post("o/r.git/git-receive-pack", "push"); c != 403 {
		t.Errorf("push: %d", c)
	}
	if c := post("o/r.git/info/lfs/objects/batch", `{"operation":"upload","objects":[]}`); c != 403 {
		t.Errorf("LFS upload: %d", c)
	}
	if c := post("o/r.git/info/lfs/objects/batch", `not json`); c != 403 {
		t.Errorf("an LFS batch nobody can read: %d", c)
	}
	if c := post("other/r.git/git-upload-pack", "want"); c != 403 {
		t.Errorf("another owner's repository: %d", c)
	}
	if len(seen) != 3 || !strings.Contains(seen[2], `"download"`) {
		t.Errorf("upstream saw %q; the LFS body must arrive whole", seen)
	}
	if len(refused) != 4 {
		t.Errorf("refused %v", refused)
	}
}

package e2e

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// background starts ocluso and leaves it running until the test ends. It
// returns the lines the command prints and a function that stops it.
func background(t *testing.T, s *sandbox, env []string, args ...string) (lines *bufio.Reader, stop func()) {
	t.Helper()
	cmd := exec.Command(twBin, args...)
	cmd.Dir, cmd.Env = s.home, s.env(env...)
	out, err := cmd.StdoutPipe()
	must(t, err == nil, "pipe: %v", err)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	must(t, cmd.Start() == nil, "start ocluso %v", args)
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
			t.Errorf("ocluso %v did not stop on Ctrl-C: %s", args, errb.String())
		}
	}
	t.Cleanup(stop)
	return bufio.NewReader(out), stop
}

func TestBroker(t *testing.T) {
	s := newSandbox(t)
	api, auths := fakeAPI(t, s)
	key := randomToken("tok_", 40)
	_, errb, code := s.tw(key+"\n", nil, "add", "API_KEY")
	must(t, code == 0, "add: %s", errb)

	cfg := filepath.Join(s.home, ".config", "ocluso")
	os.MkdirAll(cfg, 0o700)
	policy := filepath.Join(cfg, "broker.json")
	os.WriteFile(policy, []byte(`{"tokens": {"API_KEY": {"hosts": ["api.openai.com"], "agent_allowed": true}}}`), 0o600)

	// A unix socket path has to be short; the sandbox's is not.
	dir, err := os.MkdirTemp("", "brk")
	must(t, err == nil, "tempdir: %v", err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "b.sock")

	_, stopServe := background(t, s, api, "broker", "serve", "--socket", sock)
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if fi, err := os.Stat(sock); err == nil && fi.Mode()&os.ModeSocket != 0 {
			break
		}
		must(t, time.Now().Before(end), "the broker did not start")
	}

	client := &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(target string, hdr ...string) (int, string) {
		t.Helper()
		req, err := http.NewRequest("GET", target, nil)
		must(t, err == nil, "request: %v", err)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, s.record(string(b))
	}

	// HTTP: the caller gets an address and a stand-in, never the key.
	lines, stopHTTP := background(t, s, api, "broker", "http", "--socket", sock, "API_KEY", "api.openai.com")
	got := map[string]string{}
	for range 4 {
		line, err := lines.ReadString('\n')
		must(t, err == nil, "broker http printed %v, then: %v", got, err)
		s.record(line)
		k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
		got[k] = strings.TrimSpace(v)
	}
	must(t, strings.HasPrefix(got["base_url"], "http://127.0.0.1:") && got["header"] == "Authorization" && got["scheme"] == "bearer" && got["stand-in"] != "", "broker http printed %v", got)
	must(t, !strings.Contains(got["stand-in"], key), "the stand-in is the key")

	status, body := get(got["base_url"]+"/v1/models", "Authorization", "Bearer "+got["stand-in"])
	must(t, status == 200, "through the gateway: %d %s", status, body)
	must(t, !strings.Contains(body, key), "the answer carried the key back: %s", body)
	seen := auths()
	must(t, len(seen) == 1 && seen[0] == "api.openai.com/v1/models Bearer "+key, "the API saw %v", seen)

	status, _ = get(got["base_url"]+"/v1/models", "Authorization", "Bearer not-the-stand-in")
	must(t, status == 403 && len(auths()) == 0, "a request without the stand-in went through: %d", status)

	stopHTTP()
	// Without the stand-in: the gateway may close a moment later, and what it still let through would be counted below.
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if status, _ := get(got["base_url"] + "/v1/models"); status == 0 {
			break
		}
		must(t, time.Now().Before(end), "the gateway stayed open after its caller left")
	}

	// git: an address for url.<base>.insteadOf; the gateway adds Basic auth.
	lines, _ = background(t, s, api, "broker", "git", "--socket", sock, "API_KEY", "API.OpenAI.com")
	line, err := lines.ReadString('\n')
	must(t, err == nil, "broker git: %v", err)
	s.record(line)
	base, ok := strings.CutPrefix(line, "git -c url.")
	base, rest, ok2 := strings.Cut(base, ".insteadOf=")
	must(t, ok && ok2 && strings.HasPrefix(rest, "https://api.openai.com/ "), "broker git printed %q", line)
	status, _ = get(base + "o/r.git/info/refs?service=git-upload-pack")
	seen = auths()
	want := "api.openai.com/o/r.git/info/refs Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+key))
	must(t, status == 200 && len(seen) == 1 && seen[0] == want, "git through the gateway: %d, the host saw %v", status, seen)
	// Not git: the same host's API is not what this address is for.
	status, _ = get(base + "v1/models")
	must(t, status == 403 && len(auths()) == 0, "the git gateway forwarded an API call: %d", status)
	// Nor is it for a program that only found the port.
	port := base[:strings.Index(base[len("http://"):], "/")+len("http://")]
	status, _ = get(port + "/o/r.git/info/refs?service=git-upload-pack")
	must(t, status == 403 && len(auths()) == 0, "the git gateway answered without its secret path: %d", status)

	// What the policy does not allow.
	for what, args := range map[string][]string{
		"not allowed to reach evil.example":            {"http", "--socket", sock, "API_KEY", "evil.example"},
		"not allowed to reach api.openai.com:8443":     {"http", "--socket", sock, "API_KEY", "api.openai.com:8443"},
		"\"OTHER\" is not allowed":                     {"git", "--socket", sock, "OTHER", "api.openai.com"},
		"host must be a bare hostname":                 {"http", "--socket", sock, "API_KEY", "https://api.openai.com/"},
		"broker http [--socket PATH] TOKEN HOST":       {"http", "--socket", sock, "API_KEY"},
		"no broker answered":                           {"http", "--socket", filepath.Join(dir, "none.sock"), "API_KEY", "api.openai.com"},
		"--keychain and --keychain-password-file go":   {"serve", "--socket", filepath.Join(dir, "x.sock"), "--keychain", "/tmp/x.keychain-db"},
		"is not a usable account name":                 {"install", "--user", "x; rm -rf /"},
		"unknown field":                                {"serve", "--socket", filepath.Join(dir, "x.sock"), "--policy", s.put("bad.json", `{"tokens": {"A": {"hosts": ["a.example"], "rate": "10/m"}}}`)},
		"exists and is not a socket; not replacing it": {"serve", "--socket", policy},
	} {
		out, errb, code := s.tw("", append(api, "OCLUSO_BROKER_PREVIEW=1"), append([]string{"broker"}, args...)...)
		must(t, code != 0 && strings.Contains(out+errb, what), "broker %v: exit %d, want %q in: %s%s", args, code, what, out, errb)
	}
	b, err := os.ReadFile(policy)
	must(t, err == nil && strings.Contains(string(b), "API_KEY"), "the policy file was replaced by a socket: %v", err)

	// An agent may not drive the command.
	_, errb, code = s.tw("", append(api, "CLAUDECODE=1"), "broker", "http", "--socket", sock, "API_KEY", "api.openai.com")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "an agent ran broker http: %d %s", code, errb)

	// migrate moves only keys someone named, and only ones the installed policy names.
	_, errb, code = s.tw("", []string{"OCLUSO_BROKER_PREVIEW=1"}, "broker", "migrate")
	must(t, code != 0 && strings.Contains(errb, "no key moves unless you name it"), "broker migrate with no names: %d %s", code, errb)
	_, errb, code = s.tw("", []string{"OCLUSO_BROKER_PREVIEW=1"}, "broker", "migrate", "NOT_A_KEY")
	must(t, code != 0, "broker migrate of a key that doesn't exist: %d %s", code, errb)

	// The scripts are printed, never run, and are valid sh.
	for _, sub := range []string{"install", "uninstall"} {
		out, _, code := s.tw("", nil, "broker", sub)
		must(t, (code == 0) == (sub == "uninstall") && (code == 0 || out == ""), "broker %s without the preview switch: %d %s", sub, code, out)
		out, errb, code := s.tw("", []string{"OCLUSO_BROKER_PREVIEW=1"}, "broker", sub)
		must(t, code == 0 && strings.HasPrefix(out, "#!/bin/sh\n"), "broker %s: %d %s", sub, code, errb)
		check := exec.Command("/bin/sh", "-n")
		check.Stdin = strings.NewReader(out)
		msg, err := check.CombinedOutput()
		must(t, err == nil, "broker %s printed a script sh can't read: %s", sub, msg)
	}

	stopServe()
	_, err = os.Stat(sock)
	must(t, os.IsNotExist(err), "the socket was left behind: %v", err)
	s.assertNoLeak(key)
}

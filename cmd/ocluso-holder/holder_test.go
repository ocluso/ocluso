//go:build darwin && cgo

package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/holder"
	"github.com/DeeAjayi/ocluso/internal/holder/mac"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// The real holder binary, end to end, with throwaway everything: its folder,
// a stand-in "login" keychain, the keychain "back" writes to, a fake Touch ID
// helper, and made-up keys. Nothing touches the user's keychains.

const secret = "ghp_THROWAWAYholderE2E0123456789abcdefXYZ"

type box struct {
	t      *testing.T
	dir    string
	sock   string
	login  string
	export string
	exPW   string
	mac    string // fake Touch ID's "this Mac"
	bin    string
	env    []string
	cmd    *exec.Cmd
}

// launch starts the holder and waits for both sockets.
func (b *box) launch() {
	t := b.t
	t.Helper()
	cmd := exec.Command(b.bin, "--dir", b.dir, "--login", b.login, "--export-keychain", b.export+":"+b.exPW)
	cmd.Env = b.env
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	b.cmd = cmd
	t.Cleanup(func() { b.stop(cmd) })
	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stderr).ReadString('\n')
		ready <- line
	}()
	select {
	case line := <-ready:
		if !strings.HasPrefix(line, "ocluso-holder dev:") {
			t.Fatalf("holder said: %s", line)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the holder didn't start")
	}
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(filepath.Join(b.dir, "gateway.sock")); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no gateway socket")
}

func (b *box) stop(cmd *exec.Cmd) {
	if cmd.ProcessState != nil {
		return
	}
	cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		<-done
	}
}

func build(t *testing.T, out, pkg string, tags ...string) {
	t.Helper()
	args := []string{"build", "-o", out}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	if b, err := exec.Command("go", append(args, pkg)...).CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, b)
	}
}

func start(t *testing.T) *box {
	t.Helper()
	mac.NoPrompts()
	guardSearchList(t)
	tmp := t.TempDir()
	short, err := os.MkdirTemp("", "hx") // socket paths must stay under 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	b := &box{t: t, dir: filepath.Join(short, "h"), login: filepath.Join(tmp, "stand-in-login.keychain-db"),
		export: filepath.Join(tmp, "export.keychain-db"), exPW: filepath.Join(tmp, "export.pw"), mac: filepath.Join(tmp, "mac")}
	b.sock = filepath.Join(b.dir, "holder.sock")
	os.MkdirAll(b.mac, 0o700)

	// The stand-in login keychain is made, and so unlocked, by this test.
	lk, err := mac.Create(b.login, []byte("throwaway-login-pw"))
	if err != nil {
		t.Fatal(err)
	}
	lk.Close()
	ek, err := mac.Create(b.export, []byte("throwaway-export-pw"))
	if err != nil {
		t.Fatal(err)
	}
	ek.Close()
	os.WriteFile(b.exPW, []byte("throwaway-export-pw\n"), 0o600)

	bin := filepath.Join(tmp, "ocluso-holder")
	helper := filepath.Join(tmp, "faketouchid")
	build(t, bin, ".", "testkeyring")
	build(t, helper, "../../internal/testing/faketouchid")

	b.bin = bin
	b.env = []string{"HOME=" + tmp, "OCLUSO_HOME=" + filepath.Join(tmp, "cfg"), "PATH=/usr/bin:/bin",
		"OCLUSO_NO_SYSLOG=1", "OCLUSO_TEST_TOUCHID=" + helper, "FAKE_TOUCHID_DIR=" + b.mac, "OCLUSO_TEST_IGNORE_PARENTS=1"}
	b.launch()
	return b
}

// guardSearchList fails the test if the user's keychain search list changed,
// and puts it back as it was: a test must leave no keychain of its own there.
func guardSearchList(t *testing.T) {
	t.Helper()
	read := func() []string {
		out, err := exec.Command("/usr/bin/security", "list-keychains", "-d", "user").Output()
		if err != nil {
			return nil
		}
		var l []string
		for _, f := range strings.Fields(string(out)) {
			l = append(l, strings.Trim(f, `"`))
		}
		return l
	}
	before := read()
	if before == nil {
		return
	}
	t.Cleanup(func() {
		after := read()
		if strings.Join(after, "\n") != strings.Join(before, "\n") {
			exec.Command("/usr/bin/security", append([]string{"list-keychains", "-d", "user", "-s"}, before...)...).Run()
			t.Errorf("the keychain search list changed (put back): %v -> %v", before, after)
		}
	})
}

func (b *box) call(req holder.Request) (holder.Reply, error) { return holder.Call(b.sock, req) }

func (b *box) person(does string) {
	os.WriteFile(filepath.Join(b.mac, "answer"), []byte(does), 0o600)
}

func TestHolderEndToEnd(t *testing.T) {
	b := start(t)

	rep, err := b.call(holder.Request{Op: "status"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Status.Team != "" || !strings.Contains(rep.Status.Checks, "same user only") {
		t.Errorf("an ad hoc test build reported %+v", rep.Status)
	}

	policy := &broker.TokenPolicy{Hosts: []string{"api.github.com"}}
	if _, err := b.call(holder.Request{Op: "put", Name: "GH", Kind: holder.KindToken, Value: secret, Policy: policy}); err != nil {
		t.Fatal(err)
	}

	// The holder made the item, so the holder alone reads it. This test
	// binary is another program: it is refused, without a prompt.
	kc, err := mac.Open(filepath.Join(b.dir, "holder.keychain-db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kc.Get(holder.Service, "GH"); !errors.Is(err, mac.ErrNotOurs) {
		t.Fatalf("another program reading the holder's item: %v, want refused", err)
	}
	names, err := kc.Accounts(holder.Service)
	kc.Close()
	if err != nil || len(names) != 1 || names[0] != "GH" {
		t.Fatalf("names %v %v", names, err)
	}
	// So is the keychain's password, in the stand-in login keychain.
	lk, _ := mac.Open(b.login, nil)
	if _, err := lk.Get(pwService, pwAccount); !errors.Is(err, mac.ErrNotOurs) {
		t.Fatalf("another program reading the holder keychain's password: %v", err)
	}
	lk.Close()

	// The gateway speaks the broker's protocol: a stand-in, never the value.
	gw, closer, err := broker.Open(filepath.Join(b.dir, "gateway.sock"), broker.Request{Op: "http", Token: "GH", Host: "api.github.com"})
	if err != nil {
		t.Fatal(err)
	}
	if gw.StandIn == "" || strings.Contains(gw.StandIn, secret) || !strings.HasPrefix(gw.BaseURL, "http://127.0.0.1:") {
		t.Fatalf("gateway reply %+v", gw)
	}
	closer.Close()
	if _, _, err := broker.Open(filepath.Join(b.dir, "gateway.sock"), broker.Request{Op: "http", Token: "GH", Host: "evil.example"}); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("a host outside the policy: %v", err)
	}

	// Widening needs Touch ID; declined, nothing changes.
	b.person("cancelled")
	wide := &broker.TokenPolicy{Hosts: []string{"api.github.com", "evil.example"}}
	if _, err := b.call(holder.Request{Op: "policy", Name: "GH", Policy: wide}); err == nil {
		t.Fatal("policy changed past a declined Touch ID")
	}
	if _, _, err := broker.Open(filepath.Join(b.dir, "gateway.sock"), broker.Request{Op: "http", Token: "GH", Host: "evil.example"}); err == nil {
		t.Fatal("gateway widened anyway")
	}
	// Approved, the gateway follows.
	b.person("yes")
	if _, err := b.call(holder.Request{Op: "policy", Name: "GH", Policy: wide}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	_, closer, err = broker.Open(filepath.Join(b.dir, "gateway.sock"), broker.Request{Op: "http", Token: "GH", Host: "evil.example"})
	if err != nil {
		t.Fatalf("gateway after the policy change: %v", err)
	}
	closer.Close()

	// Back to the "login" keychain, written by the holder through
	// /usr/bin/security, where ocluso's CLI reads keys.
	if _, err := b.call(holder.Request{Op: "back", Name: "GH"}); err != nil {
		t.Fatal(err)
	}
	ex, err := keyring.OpenDaemonKeychain("ocluso", b.export, "throwaway-export-pw")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := ex.Get("GH"); err != nil || v != secret {
		t.Fatalf("after back, the login keychain has %d bytes, %v", len(v), err)
	}
	if holder.Has(b.sock, "GH") {
		t.Fatal("still in the holder after back")
	}
	// A second back of the same name refuses to overwrite.
	b.call(holder.Request{Op: "put", Name: "GH", Kind: holder.KindToken, Value: "other", Policy: policy})
	if _, err := b.call(holder.Request{Op: "back", Name: "GH"}); err == nil || !strings.Contains(err.Error(), "already has") {
		t.Fatalf("back over an existing login item: %v", err)
	}
	if !holder.Has(b.sock, "GH") {
		t.Fatal("a refused back lost the key")
	}
	prompts, _ := os.ReadFile(filepath.Join(b.mac, "prompts"))
	if !strings.Contains(string(prompts), "back to your login keychain") {
		t.Errorf("prompts: %s", prompts)
	}
}

func TestHolderRestartsWithItsKeys(t *testing.T) {
	b := start(t)
	if _, err := b.call(holder.Request{Op: "put", Name: "K", Kind: holder.KindToken, Value: secret, Policy: &broker.TokenPolicy{Hosts: []string{"api.example.com"}}}); err != nil {
		t.Fatal(err)
	}
	b.stop(b.cmd)
	// The same binary reads its keys again after a restart. (A rebuilt ad hoc
	// one would not: ad hoc ties items to one build. Developer ID ties them
	// to the team and bundle id; that is checked with the real signed app.)
	b.launch()
	rep, err := b.call(holder.Request{Op: "list"})
	if err != nil || len(rep.Keys) != 1 || rep.Keys[0].Name != "K" || rep.Keys[0].Error != "" || rep.Keys[0].Policy.Hosts[0] != "api.example.com" {
		t.Fatalf("after a restart: %+v %v", rep, err)
	}
}

func TestHolderTakesNoCommands(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "ocluso-holder")
	build(t, bin, ".")
	for _, args := range [][]string{{"get", "GH"}, {"print"}, {"--value", "GH"}} {
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err == nil {
			t.Errorf("%v ran: %s", args, out)
		}
	}
	out, err := exec.Command(bin, "--version").Output()
	if err != nil || !strings.HasPrefix(string(out), "ocluso-holder ") {
		t.Errorf("--version: %s %v", out, err)
	}
}

// Phase 0: an ad hoc signature ties items to one build. Another build of the
// same code is another program to the keychain, and gets nothing.
func TestAnotherBuildCantRead(t *testing.T) {
	b := start(t)
	if _, err := b.call(holder.Request{Op: "put", Name: "K", Kind: holder.KindToken, Value: secret, Policy: &broker.TokenPolicy{Hosts: []string{"api.example.com"}}}); err != nil {
		t.Fatal(err)
	}
	b.stop(b.cmd)
	other := filepath.Join(t.TempDir(), "ocluso-holder")
	if out, err := exec.Command("go", "build", "-tags", "testkeyring", "-ldflags", "-X main.version=rebuilt", "-o", other, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	cmd := exec.Command(other, "--dir", b.dir, "--login", b.login)
	cmd.Env = b.env
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "can't read the holder keychain's password") {
		t.Fatalf("another build started: %v\n%s", err, out)
	}
}

// fakeHost is an HTTPS server that calls itself api.example.com. Only the test
// build of the holder can be pointed at it.
func (b *box) fakeHost(h http.HandlerFunc) {
	t := b.t
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"api.example.com"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	up := httptest.NewUnstartedServer(h)
	up.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
	up.StartTLS()
	t.Cleanup(up.Close)
	b.env = append(b.env, "OCLUSO_TEST_UPSTREAM="+up.Listener.Addr().String(), "OCLUSO_TEST_UPSTREAM_CA="+ca)
}

// The test request for real: the holder binary, its gateway, TLS, and a host
// that checks the key.
func TestHolderTestsAKeyFirst(t *testing.T) {
	b := start(t)
	b.stop(b.cmd)
	b.fakeHost(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method != "GET" || r.Host != "api.example.com":
			w.WriteHeader(500)
		case r.URL.Path == "/moved":
			http.Redirect(w, r, "https://evil.example/", http.StatusFound)
		case r.Header.Get("X-Key") == secret && r.URL.RequestURI() == "/v1/me?full=1":
			w.WriteHeader(200)
		default:
			w.WriteHeader(401)
		}
	})
	b.launch()
	policy := &broker.TokenPolicy{Hosts: []string{"api.example.com"}, Scheme: broker.HeaderScheme, Header: "X-Key", Paths: []string{"/v1", "/moved"}}
	put := func(value, url string) (*holder.Tested, error) {
		rep, err := b.call(holder.Request{Op: "put", Name: "K", Kind: holder.KindToken, Value: value, Policy: policy, Test: url})
		if rep.Test == nil {
			t.Fatalf("%s: no word of the test: %v", url, err)
		}
		return rep.Test, err
	}
	for _, c := range []struct {
		value, url string
		status     int
	}{
		{"a-wrong-key", "https://api.example.com/v1/me?full=1", 401},
		{secret, "https://api.example.com/moved", 302},
		{secret, "https://api.example.com/v2", 0},   // the policy's paths
		{secret, "https://evil.example/v1/me", 0},   // its hosts
		{secret, "http://api.example.com/v1/me", 0}, // no TLS
	} {
		got, err := put(c.value, c.url)
		if err == nil || got.OK || got.Status != c.status {
			t.Errorf("%s: %+v %v", c.url, got, err)
		}
		if holder.Has(b.sock, "K") {
			t.Fatalf("%s: the key went in", c.url)
		}
	}
	got, err := put(secret, "https://api.example.com/v1/me?full=1")
	if err != nil || !got.OK || got.Status != 200 || !holder.Has(b.sock, "K") {
		t.Fatalf("a good key: %+v %v", got, err)
	}
}

// A key itself, from the real holder: what the window is told, and what the
// holder writes to ocluso's log.
func TestHolderRawAndItsLog(t *testing.T) {
	b := start(t)
	tf := []string{"terraform"}
	policy := &broker.TokenPolicy{Hosts: []string{"api.example.com"}}
	if _, err := b.call(holder.Request{Op: "put", Name: "K", Kind: holder.KindToken, Value: secret, Policy: policy, Raw: &tf}); err != nil {
		t.Fatal(err)
	}
	req := holder.Request{Op: "raw", Name: "K", Tool: "terraform", Program: "/tmp/planted/terraform", Command: "terraform apply -chdir=/tmp/other", Folder: "/tmp/infra", Cut: true}
	b.person("cancelled")
	if rep, err := b.call(req); err == nil || !rep.Declined || rep.Value != "" {
		t.Fatalf("declined: %+v %v", rep.Declined, err)
	}
	b.person("yes")
	if rep, err := b.call(req); err != nil || rep.Value != secret {
		t.Fatalf("approved: %v", err)
	}
	raw, _ := os.ReadFile(filepath.Join(b.mac, "ask"))
	var got struct{ Ask touchid.Ask }
	json.Unmarshal(raw, &got)
	want := touchid.Ask{Who: got.Ask.Who, From: os.Getpid(), // this test asked, not the holder
		Keys: []string{"K"}, Itself: true, Program: "terraform", Path: "/tmp/planted/terraform", Command: "terraform apply -chdir=/tmp/other", Folder: "/tmp/infra", Cut: true}
	if !reflect.DeepEqual(got.Ask, want) || got.Ask.Who == "" {
		t.Errorf("the window was told %+v", got.Ask)
	}
	_, closer, err := broker.Open(filepath.Join(b.dir, "gateway.sock"), broker.Request{Op: "http", Token: "K", Host: "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	closer.Close()

	n, text := map[string]int{}, ""
	for i := 0; i < 100 && n["end"] == 0; i++ {
		time.Sleep(20 * time.Millisecond)
		l, _ := os.ReadFile(filepath.Join(filepath.Dir(b.mac), "cfg", "audit.log"))
		text, n = string(l), map[string]int{}
		for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
			var e audit.Entry
			if json.Unmarshal([]byte(line), &e) != nil || e.Via != "holder" || !strings.HasPrefix(e.Parent, filepath.Base(os.Args[0])) {
				t.Errorf("logged %s", line)
			}
			n[e.Event]++
			if e.Event == "unlock" && (e.Result != "the key itself, to terraform (/tmp/planted/terraform), approved with Touch ID" || e.Cwd != "/tmp/infra") {
				t.Errorf("logged %s", line)
			}
		}
	}
	if want := map[string]int{"edit": 1, "denied": 1, "unlock": 1, "gateway": 1, "end": 1}; !reflect.DeepEqual(n, want) || strings.Contains(text, secret) {
		t.Errorf("logged %v, want %v:\n%s", n, want, text)
	}
}

func TestAskOf(t *testing.T) {
	q := holder.Question{Key: "K", Tool: "terraform", Program: "/bin/terraform", Command: "terraform plan", Folder: "/x", What: "give K itself"}
	for _, c := range []struct{ exe, actor, who string }{
		{"/usr/local/bin/ocluso", "", "ocluso"},
		{"/usr/local/bin/ocluso", "claude-code", "Claude Code"},
		{"/usr/local/bin/ocluso", "mcp:acme", "An AI agent calling itself “mcp:acme”"},
		{"/usr/bin/python3", "claude-code", "Claude Code, through python3,"},
		{"", "", "A program"},
	} {
		q.Actor = c.actor
		if a := askOf(c.exe, q); a.Who != c.who || !a.Itself || a.Title != "" {
			t.Errorf("%+v: %+v", c, a)
		}
	}
	if a := askOf("/bin/ocluso", holder.Question{What: "replace K"}); a.Title != "ocluso wants to replace K" || a.Itself {
		t.Errorf("another question: %+v", a)
	}
}

func TestLogFile(t *testing.T) {
	for _, c := range []struct{ dir, home, want string }{
		{"", "", "/Users/me/.config/ocluso/audit.log"},
		{"", "/elsewhere", "/elsewhere/audit.log"},
		{"/tmp/h", "", "/tmp/h/audit.log"}, // a test's holder stays out of the user's log
		{"/tmp/h", "/elsewhere", "/elsewhere/audit.log"},
	} {
		if got := logFile("/Users/me", c.dir, func(k string) string { return map[string]string{"OCLUSO_HOME": c.home, "HOME": "/wrong"}[k] }); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

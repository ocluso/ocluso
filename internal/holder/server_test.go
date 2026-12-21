package holder

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// Every value here is made up for the test.
const secret = "ghp_THROWAWAYtestVALUE0123456789abcdefXYZ"

type memStore struct {
	mu sync.Mutex
	m  map[string]Item
}

func (s *memStore) Get(n string) (Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it, ok := s.m[n]
	if !ok {
		return Item{}, ErrNotFound
	}
	return it, nil
}
func (s *memStore) Add(n string, it Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[n]; ok {
		return errors.New("exists")
	}
	s.m[n] = it
	return nil
}
func (s *memStore) Update(n string, it Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[n]; !ok {
		return ErrNotFound
	}
	s.m[n] = it
	return nil
}
func (s *memStore) Delete(n string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[n]; !ok {
		return ErrNotFound
	}
	delete(s.m, n)
	return nil
}
func (s *memStore) Names() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for n := range s.m {
		out = append(out, n)
	}
	return out, nil
}

type rig struct {
	t        *testing.T
	path     string
	store    *memStore
	actor    string
	confirm  error // what Confirm answers
	asked    []string
	question Question  // the last one
	wait     chan bool // if set, Confirm answers after it
	now      time.Time
	exported map[string]string
	exportE  error
	checkE   error
	logs     []audit.Entry
	changes  int
	try      func(name string, tp broker.TokenPolicy, value, url string) (int, error)
	mu       sync.Mutex
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir, err := os.MkdirTemp("", "hold")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	r := &rig{t: t, path: filepath.Join(dir, "h", "holder.sock"), store: &memStore{m: map[string]Item{}}, exported: map[string]string{}, now: time.Now()}
	s := &Server{
		Store: r.store,
		Check: func(c *net.UnixConn) (int, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			return 4242, r.checkE
		},
		Actor: func(int) string { r.mu.Lock(); defer r.mu.Unlock(); return r.actor },
		now:   func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.now },
		Confirm: func(_ int, q Question) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.asked, r.question = append(r.asked, q.What), q
			if w := r.wait; w != nil {
				r.mu.Unlock()
				<-w
				r.mu.Lock()
			}
			return r.confirm
		},
		Export: func(n, v string) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.exportE != nil {
				return r.exportE
			}
			r.exported[n] = v
			return nil
		},
		Try:     func(n string, tp broker.TokenPolicy, v, u string) (int, error) { return r.try(n, tp, v, u) },
		Log:     func(e audit.Entry) { r.mu.Lock(); r.logs = append(r.logs, e); r.mu.Unlock() },
		Changed: func() { r.mu.Lock(); r.changes++; r.mu.Unlock() },
		Info:    Status{Version: "test", Checks: "test"},
	}
	ln, err := Listen(r.path)
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve(ln)
	t.Cleanup(func() { s.Close() })
	if fi, err := os.Stat(r.path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode: %v %v", fi.Mode(), err)
	}
	if fi, err := os.Stat(filepath.Dir(r.path)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("socket folder mode: %v %v", fi.Mode(), err)
	}
	return r
}

// raw sends req and returns the answer's bytes, failing if they hold the
// secret: no op may give a value out.
func (r *rig) raw(req any) []byte {
	r.t.Helper()
	c, err := net.Dial("unix", r.path)
	if err != nil {
		r.t.Fatal(err)
	}
	defer c.Close()
	json.NewEncoder(c).Encode(req)
	line, _ := bufio.NewReader(c).ReadBytes('\n')
	if strings.Contains(string(line), secret) || strings.Contains(string(line), "PRIVATE KEY") {
		r.t.Fatalf("an answer carried a value: %s", line)
	}
	return line
}

func (r *rig) call(req Request) (Reply, error) {
	r.t.Helper()
	var rep Reply
	if err := json.Unmarshal(r.raw(req), &rep); err != nil { // raw checks the bytes
		r.t.Fatal(err)
	}
	if rep.Error != "" {
		return rep, errors.New(rep.Error)
	}
	return rep, nil
}

func (r *rig) set(f func()) { r.mu.Lock(); f(); r.mu.Unlock() }

var ghPolicy = &broker.TokenPolicy{Hosts: []string{"api.github.com"}}

func putToken(t *testing.T, r *rig, name string) {
	t.Helper()
	if _, err := Call(r.path, Request{Op: "put", Name: name, Kind: KindToken, Value: secret, Policy: ghPolicy}); err != nil {
		t.Fatal(err)
	}
}

func TestPutListNeverGivesValue(t *testing.T) {
	r := newRig(t)
	putToken(t, r, "GH")
	if r.store.m["GH"].Value != secret || r.store.m["GH"].Policy.Hosts[0] != "api.github.com" {
		t.Fatalf("stored %+v", r.store.m["GH"])
	}
	rep, err := r.call(Request{Op: "list"})
	if err != nil || len(rep.Keys) != 1 || rep.Keys[0].Name != "GH" || rep.Keys[0].Kind != KindToken {
		t.Fatalf("list = %+v, %v", rep, err)
	}
	rep, err = r.call(Request{Op: "status"})
	if err != nil || rep.Status.Keys != 1 {
		t.Fatalf("status = %+v, %v", rep, err)
	}
	if !Has(r.path, "GH") || Has(r.path, "NOPE") {
		t.Error("Has")
	}
	if r.changes != 1 {
		t.Errorf("Changed told %d times", r.changes)
	}
	if len(r.asked) != 0 {
		t.Errorf("a new key asked for Touch ID: %v", r.asked)
	}
	// A request can't ask for the value by any field.
	for _, req := range []string{`{"op":"get","name":"GH"}`, `{"op":"list","value":"x","reveal":true}`, `{"op":"export","name":"GH"}`} {
		var m map[string]any
		json.Unmarshal([]byte(req), &m)
		r.raw(m)
	}
}

func TestPutRefusals(t *testing.T) {
	r := newRig(t)
	for _, c := range []struct {
		req  Request
		want string
	}{
		{Request{Op: "put", Name: "A", Kind: KindToken, Value: secret}, "at least one allowed host"},
		{Request{Op: "put", Name: "A", Kind: KindToken, Value: secret, Policy: &broker.TokenPolicy{Hosts: []string{"https://evil.example/x"}}}, "must be a hostname"},
		{Request{Op: "put", Name: "A", Kind: KindToken, Value: "", Policy: ghPolicy}, "empty value"},
		{Request{Op: "put", Name: "A", Kind: "other", Value: secret, Policy: ghPolicy}, "unknown kind"},
		{Request{Op: "put", Name: "bad name", Kind: KindToken, Value: secret, Policy: ghPolicy}, "bad key name"},
		{Request{Op: "put", Name: "A", Kind: KindSSH, Value: secret}, "not an SSH private key"},
		{Request{Op: "nope"}, "unknown op"},
	} {
		_, err := r.call(c.req)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.req, err, c.want)
		}
	}
	if len(r.store.m) != 0 {
		t.Fatalf("stored %v", r.store.m)
	}
	// Unknown fields are refused, not ignored.
	if line := r.raw(map[string]any{"op": "list", "reveal": true}); !strings.Contains(string(line), "bad request") {
		t.Errorf("unknown field: %s", line)
	}
}

func TestAgentsCantMoveKeys(t *testing.T) {
	r := newRig(t)
	putToken(t, r, "GH")
	r.set(func() { r.actor = "claude-code" })
	for _, op := range []string{"put", "policy", "back", "remove"} {
		_, err := r.call(Request{Op: op, Name: "GH", Kind: KindToken, Value: secret, Policy: ghPolicy})
		if err == nil || !strings.Contains(err.Error(), "people only") {
			t.Errorf("%s by an agent: %v", op, err)
		}
	}
	if len(r.asked) != 0 || len(r.exported) != 0 || r.store.m["GH"].Value != secret {
		t.Fatalf("an agent got through: asked %v, exported %v", r.asked, r.exported)
	}
	denied := 0
	for _, e := range r.logs {
		if e.Event == "denied" && e.Actor == "claude-code" && e.Via == "holder" {
			denied++
		}
	}
	if denied != 4 {
		t.Errorf("%d denials logged, want 4", denied)
	}
}

func TestReplaceAndPolicyAskTouchID(t *testing.T) {
	r := newRig(t)
	putToken(t, r, "GH")
	r.set(func() { r.confirm = errors.New("the Touch ID prompt was declined") })
	if _, err := r.call(Request{Op: "put", Name: "GH", Kind: KindToken, Value: "other-value", Policy: ghPolicy}); err == nil {
		t.Fatal("replacing without Touch ID worked")
	}
	wide := &broker.TokenPolicy{Hosts: []string{"*.example.com"}, AgentAllowed: true}
	if _, err := r.call(Request{Op: "policy", Name: "GH", Policy: wide}); err == nil {
		t.Fatal("widening without Touch ID worked")
	}
	if it := r.store.m["GH"]; it.Value != secret || it.Policy.AgentAllowed || len(it.Policy.Hosts) != 1 {
		t.Fatalf("changed after a declined prompt: %+v", it)
	}
	r.set(func() { r.confirm = nil })
	if _, err := r.call(Request{Op: "policy", Name: "GH", Policy: wide}); err != nil {
		t.Fatal(err)
	}
	if it := r.store.m["GH"]; it.Value != secret || !it.Policy.AgentAllowed {
		t.Fatalf("policy not changed, or value lost: %+v", it)
	}
	if len(r.asked) != 3 || !strings.Contains(r.asked[0], "replace GH") || !strings.Contains(r.asked[2], "change what GH may do") {
		t.Errorf("asked %q", r.asked)
	}
	if _, err := r.call(Request{Op: "policy", Name: "NOPE", Policy: wide}); err == nil {
		t.Error("policy for a missing key")
	}
}

func TestBackWritesLoginKeychainFromInside(t *testing.T) {
	r := newRig(t)
	putToken(t, r, "GH")

	r.set(func() { r.confirm = errors.New("declined") })
	if _, err := r.call(Request{Op: "back", Name: "GH"}); err == nil {
		t.Fatal("back without Touch ID")
	}
	r.set(func() { r.confirm = nil; r.exportE = errors.New("keychain locked") })
	if _, err := r.call(Request{Op: "back", Name: "GH"}); err == nil || !strings.Contains(err.Error(), "stays in the key holder") {
		t.Fatalf("back with a failing export: %v", err)
	}
	if _, ok := r.store.m["GH"]; !ok {
		t.Fatal("a failed export lost the key")
	}
	r.set(func() { r.exportE = nil })
	if _, err := r.call(Request{Op: "back", Name: "GH"}); err != nil {
		t.Fatal(err)
	}
	if r.exported["GH"] != secret {
		t.Fatal("not exported")
	}
	if _, ok := r.store.m["GH"]; ok {
		t.Fatal("still in the holder after back")
	}
	if !strings.Contains(r.asked[len(r.asked)-1], "back to your login keychain") {
		t.Errorf("asked %q", r.asked)
	}

	putToken(t, r, "GH2")
	if _, err := r.call(Request{Op: "remove", Name: "GH2"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.store.m["GH2"]; ok || r.exported["GH2"] != "" {
		t.Fatal("remove")
	}
	if _, err := r.call(Request{Op: "remove", Name: "GH2"}); err == nil {
		t.Error("removing twice")
	}
}

func TestCallerCheckFirst(t *testing.T) {
	r := newRig(t)
	putToken(t, r, "GH")
	r.set(func() { r.checkE = errors.New("the caller's signature doesn't match") })
	for _, op := range []string{"list", "status", "put", "ssh-sign"} {
		if _, err := r.call(Request{Op: op, Name: "GH"}); err == nil || !strings.Contains(err.Error(), "answers only ocluso") {
			t.Errorf("%s from an unchecked caller: %v", op, err)
		}
	}
	last := r.logs[len(r.logs)-1]
	if last.Event != "denied" || last.Actor != "unverified" || !strings.Contains(last.Result, "signature") {
		t.Errorf("logged %+v", last)
	}
}

func sshKeyPEM(t *testing.T, rsaBits int) string {
	t.Helper()
	if rsaBits > 0 {
		k, err := rsa.GenerateKey(rand.Reader, rsaBits)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	b, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(b))
}

func TestSSHSign(t *testing.T) {
	r := newRig(t)
	key := sshKeyPEM(t, 0)
	if _, err := Call(r.path, Request{Op: "put", Name: "ssh-ed25519", Kind: KindSSH, Value: key}); err != nil {
		t.Fatal(err)
	}
	rep, err := r.call(Request{Op: "ssh-pub", Name: "ssh-ed25519"})
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rep.Pub))
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("git commit to sign")
	rep, err = r.call(Request{Op: "ssh-sign", Name: "ssh-ed25519", Data: data})
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, &ssh.Signature{Format: rep.Sig.Format, Blob: rep.Sig.Blob, Rest: rep.Sig.Rest}); err != nil {
		t.Fatalf("signature doesn't verify: %v", err)
	}
	list, _ := r.call(Request{Op: "list"})
	if list.Keys[0].Pub != rep.Pub && !strings.HasPrefix(list.Keys[0].Pub, "ssh-ed25519 ") {
		t.Errorf("list pub = %q", list.Keys[0].Pub)
	}

	// Agents only with agent_allowed; Touch ID each time when touch is on.
	r.set(func() { r.actor = "codex" })
	if _, err := r.call(Request{Op: "ssh-sign", Name: "ssh-ed25519", Data: data}); err == nil || !strings.Contains(err.Error(), "off-limits to agents") {
		t.Fatalf("agent signed: %v", err)
	}
	r.set(func() { r.actor = "" })
	on := true
	if _, err := r.call(Request{Op: "policy", Name: "ssh-ed25519", Touch: &on}); err != nil {
		t.Fatal(err)
	}
	r.set(func() { r.confirm = errors.New("declined"); r.asked = nil })
	if _, err := r.call(Request{Op: "ssh-sign", Name: "ssh-ed25519", Data: data}); err == nil {
		t.Fatal("signed past a declined Touch ID")
	}
	if len(r.asked) != 1 || !strings.Contains(r.asked[0], "sign with ssh-ed25519") {
		t.Errorf("asked %q", r.asked)
	}
	// SSH keys don't go back to the login keychain.
	r.set(func() { r.confirm = nil })
	if _, err := r.call(Request{Op: "back", Name: "ssh-ed25519"}); err == nil {
		t.Error("an SSH key went back")
	}
	// A token is not an SSH key.
	putToken(t, r, "GH")
	if _, err := r.call(Request{Op: "ssh-sign", Name: "GH", Data: data}); err == nil {
		t.Error("signed with a token")
	}
}

func TestSSHSignRSAFlags(t *testing.T) {
	r := newRig(t)
	if _, err := Call(r.path, Request{Op: "put", Name: "ssh-rsa", Kind: KindSSH, Value: sshKeyPEM(t, 2048)}); err != nil {
		t.Fatal(err)
	}
	for flags, want := range map[uint32]string{0: ssh.KeyAlgoRSA, uint32(sshagent.SignatureFlagRsaSha256): ssh.KeyAlgoRSASHA256, uint32(sshagent.SignatureFlagRsaSha512): ssh.KeyAlgoRSASHA512} {
		rep, err := r.call(Request{Op: "ssh-sign", Name: "ssh-rsa", Data: []byte("x"), Flags: flags})
		if err != nil || rep.Sig.Format != want {
			t.Errorf("flags %d: %+v %v, want %s", flags, rep.Sig, err, want)
		}
	}
}

func TestItemCoding(t *testing.T) {
	it := Item{Kind: KindToken, Value: secret, Policy: *ghPolicy}
	b, err := it.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeItem(b)
	if err != nil || got.Value != secret || got.Policy.Hosts[0] != "api.github.com" {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []string{`{"kind":"token","value":"x","extra":1}`, `{"kind":"weird","value":"x"}`, `not json`} {
		if _, err := DecodeItem([]byte(bad)); err == nil {
			t.Errorf("decoded %s", bad)
		}
	}
	if err := (Item{Kind: KindToken, Value: "x", Touch: true, Policy: *ghPolicy}).Check("A"); err == nil {
		t.Error("touch on a token should be refused for now")
	}
	for _, tp := range []broker.TokenPolicy{{Methods: []string{"GET"}}, {Paths: []string{"/a"}}} { // a limit on signing that isn't there
		if err := (Item{Kind: KindSSH, Value: sshKeyPEM(t, 0), Policy: tp}).Check("A"); err == nil {
			t.Errorf("an SSH key took %+v", tp)
		}
	}
	if err := (Item{Kind: KindSSH, Value: sshKeyPEM(t, 0), Policy: broker.TokenPolicy{Hosts: []string{"x.com"}}}).Check("A"); err == nil {
		t.Error("hosts on an SSH key")
	}
}

func TestListenRefusesLiveAndNonSockets(t *testing.T) {
	r := newRig(t)
	if _, err := Listen(r.path); err == nil || !strings.Contains(err.Error(), "already listening") {
		t.Errorf("second Listen: %v", err)
	}
	f := filepath.Join(filepath.Dir(r.path), "file")
	os.WriteFile(f, []byte("x"), 0o600)
	if _, err := Listen(f); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Errorf("Listen over a file: %v", err)
	}
	if _, err := Call(filepath.Join(filepath.Dir(r.path), "none.sock"), Request{Op: "status"}); !errors.Is(err, ErrNotRunning) {
		t.Errorf("Call with no holder: %v", err)
	}
}

func TestPaths(t *testing.T) {
	if got := SocketPath("/Users/x"); got != "/Users/x/Library/Application Support/ocluso-holder/holder.sock" {
		t.Error(got)
	}
	// Unix socket paths are limited to 104 bytes on macOS.
	if n := len(GatewayPath("/Users/a-rather-long-user-name-here")); n > 103 {
		t.Errorf("gateway path is %d bytes", n)
	}
}

// A test request goes out before the key is kept, before Touch ID, and under
// the policy it would have. Anything but 2xx keeps the key out.
func TestPutWithATest(t *testing.T) {
	r := newRig(t)
	status, tryErr, tries := 0, error(nil), 0
	r.try = func(n string, tp broker.TokenPolicy, v, u string) (int, error) {
		tries++
		if n != "GH" || v != secret || tp.Hosts[0] != "api.github.com" || len(r.asked) > 0 {
			t.Errorf("try(%s, %+v, %s), asked %v", n, tp, u, r.asked)
		}
		return status, tryErr
	}
	req := Request{Op: "put", Name: "GH", Kind: KindToken, Value: secret, Policy: ghPolicy, Test: "https://me:hunter2@api.github.com/user?q=private"}
	for _, c := range []struct {
		status int
		err    error
		want   string
	}{{401, nil, "refused the key"}, {403, nil, "refused the key"}, {404, nil, "HTTP 404"}, {302, nil, "elsewhere"}, {500, nil, "HTTP 500"}, {0, errors.New("could not reach it"), "could not reach it"}} {
		status, tryErr = c.status, c.err
		rep, err := Call(r.path, req)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "not moved") {
			t.Errorf("%+v: %v", c, err)
		}
		if rep.Test == nil || rep.Test.OK || rep.Test.Status != c.status || rep.Test.Method != "GET" || rep.Test.Error == "" {
			t.Errorf("%+v: %+v", c, rep.Test)
		}
		if len(r.store.m) != 0 {
			t.Fatalf("%+v: the key went in", c)
		}
	}
	status, tryErr = 204, nil
	rep, err := Call(r.path, req)
	if err != nil || rep.Test == nil || !rep.Test.OK || rep.Test.Status != 204 || r.store.m["GH"].Value != secret {
		t.Fatalf("a good test: %+v %v", rep.Test, err)
	}
	// Replacing a held key: tested first, so a failing one never asks.
	status = 401
	if _, err := Call(r.path, req); err == nil || len(r.asked) != 0 {
		t.Errorf("a failing replacement: %v, asked %v", err, r.asked)
	}
	if _, err := Call(r.path, Request{Op: "put", Name: "S", Kind: KindSSH, Value: sshKeyPEM(t, 0), Test: "https://github.com/"}); err == nil || !strings.Contains(err.Error(), "SSH") {
		t.Errorf("a test for an SSH key: %v", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if tries != 8 {
		t.Errorf("%d tries", tries)
	}
	for _, e := range r.logs {
		if strings.Contains(e.Result, "private") || strings.Contains(e.Result, "hunter2") || strings.Contains(e.Result, secret) || !strings.Contains(e.Result, "api.github.com/user") {
			t.Errorf("logged %q", e.Result)
		}
	}
}

// raw is the one op that gives a value out: only to a tool named for the key,
// only with Touch ID, each time.
func TestRaw(t *testing.T) {
	r := newRig(t)
	tf := []string{"tofu", "terraform", "tofu"}
	r.call(Request{Op: "put", Name: "PLAIN", Kind: KindToken, Value: secret, Policy: ghPolicy})
	if _, err := r.call(Request{Op: "put", Name: "GH", Kind: KindToken, Value: secret, Policy: ghPolicy, Raw: &tf}); err != nil {
		t.Fatal(err)
	}
	rep, _ := r.call(Request{Op: "list"})
	for _, k := range rep.Keys {
		if want := map[string]string{"GH": "terraform,tofu"}[k.Name]; strings.Join(k.Raw, ",") != want {
			t.Errorf("%s raw %v, want %s", k.Name, k.Raw, want)
		}
	}
	ask := func(change func(*Request)) Request {
		q := Request{Op: "raw", Name: "GH", Tool: "terraform", Program: "/opt/homebrew/bin/terraform", Command: "terraform plan", Folder: "/Users/me/infra"}
		if change != nil {
			change(&q)
		}
		return q
	}
	// Refused without asking; r.call fails the test if the value is in the answer.
	for what, change := range map[string]func(*Request){
		"a key with no tools": func(q *Request) { q.Name = "PLAIN" }, "another tool": func(q *Request) { q.Tool, q.Program = "curl", "/usr/bin/curl" },
		"no tool": func(q *Request) { q.Tool = "" }, "no such key": func(q *Request) { q.Name = "NONE" },
		"no program": func(q *Request) { q.Program = "" }, "a program without its folder": func(q *Request) { q.Program = "terraform" },
		"a program of another name": func(q *Request) { q.Program = "/usr/bin/python3" }, "a program too long to show": func(q *Request) { q.Program = "/" + strings.Repeat("x", 300) + "/terraform" },
		"no folder": func(q *Request) { q.Folder = "" }, "a folder too long to show": func(q *Request) { q.Folder = "/" + strings.Repeat("x", 300) },
		"no command": func(q *Request) { q.Command = "\u200b" },
	} {
		if rep, err := r.call(ask(change)); err == nil || rep.Value != "" || rep.Declined {
			t.Errorf("%s: %+v %v", what, rep, err)
		}
	}
	r.set(func() { r.actor = "claude-code" }) // the key is for people only
	if _, err := r.call(ask(nil)); err == nil || !strings.Contains(err.Error(), "off-limits") {
		t.Errorf("an agent: %v", err)
	}
	r.set(func() { r.actor = "" })
	if len(r.asked) != 0 {
		t.Fatalf("asked %v", r.asked)
	}
	r.set(func() { r.confirm = errors.New("declined") })
	if rep, err := r.call(ask(nil)); err == nil || !rep.Declined || rep.Value != "" {
		t.Errorf("declined: %+v %v", rep, err)
	}
	r.set(func() { r.confirm, r.asked = nil, nil })
	for i := 1; i <= 2; i++ { // each time; a person's own "no" makes nobody wait
		rep, err := Call(r.path, ask(func(q *Request) {
			q.Command = "terraform plan”\n\x1b[2J\u202e now\tharmless"
			q.Program, q.Folder = "/tmp/a\u200bb/terraform", "/tmp/in\nfra"
		}))
		if err != nil || rep.Value != secret || len(r.asked) != i {
			t.Fatalf("raw %d: %v, asked %v", i, err, r.asked)
		}
	}
	// What the person sees: all of it, and nothing that looks like something else.
	if q := r.question; q.Key != "GH" || q.Tool != "terraform" || q.Actor != "" || q.Cut || q.Command != "terraform plan\" [2J now harmless" ||
		q.Program != `/tmp/a\u{200b}b/terraform` || q.Folder != `/tmp/in\u{a}fra` || q.What != `give GH itself to terraform, the program /tmp/a\u{200b}b/terraform` {
		t.Errorf("the question: %+v", q)
	}
	r.mu.Lock()
	last := r.logs[len(r.logs)-1]
	r.mu.Unlock()
	if last.Event != "unlock" || last.Via != "holder" || !strings.Contains(last.Result, "the key itself, to terraform (/tmp/") || strings.Contains(last.Result, secret) || last.Cwd != `/tmp/in\u{a}fra` {
		t.Errorf("logged %+v", last)
	}
	// A command is shown to its end, or the question says that it isn't.
	for _, c := range []struct {
		command string
		said    bool // the caller says it cut the command
		cut     bool
	}{
		{"terraform apply " + strings.Repeat("-var a=b ", 40) + "-chdir=/tmp/other", false, false},
		{"terraform apply " + strings.Repeat("-var a=b ", 60) + "-chdir=/tmp/other", false, true},
		{"terraform apply …", true, true},
	} {
		if _, err := Call(r.path, ask(func(q *Request) { q.Command, q.Cut = c.command, c.said })); err != nil {
			t.Fatal(err)
		}
		if q := r.question; q.Cut != c.cut || !c.cut && !strings.HasSuffix(q.Command, "-chdir=/tmp/other") {
			t.Errorf("cut %v, want %v: %q", q.Cut, c.cut, q.Command)
		}
	}
}

// After a "no" the holder itself keeps agents from asking again for a while,
// about any key. "Nobody was there to ask" is no answer.
func TestRawWait(t *testing.T) {
	r := newRig(t)
	tf := []string{"terraform"}
	policy := &broker.TokenPolicy{Hosts: []string{"api.github.com"}, AgentAllowed: true}
	for _, n := range []string{"A", "B"} {
		if _, err := r.call(Request{Op: "put", Name: n, Kind: KindToken, Value: secret, Policy: policy, Raw: &tf}); err != nil {
			t.Fatal(err)
		}
	}
	step := func(what, actor, name string, answer error, asks bool, want string) {
		t.Helper()
		r.set(func() { r.actor, r.confirm, r.asked = actor, answer, nil })
		_, err := Call(r.path, Request{Op: "raw", Name: name, Tool: "terraform", Program: "/bin/terraform", Command: "terraform plan", Folder: "/"})
		if (len(r.asked) == 1) != asks || (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: asked %v, %v", what, r.asked, err)
		}
	}
	later := func(d time.Duration) { r.set(func() { r.now = r.now.Add(d) }) }
	step("nobody there", "claude-code", "A", keyring.ErrNotRead{Store: "Touch ID", Why: "needs Touch ID, and the screen is locked"}, true, "locked")
	step("still free to ask", "claude-code", "A", errors.New("the Touch ID prompt was declined"), true, "declined")
	step("at once", "claude-code", "A", nil, false, "a moment ago")
	step("another key", "claude-code", "B", nil, false, "a moment ago")
	step("another agent", "codex", "A", nil, false, "a moment ago")
	step("a person", "", "A", nil, true, "")
	later(agentPause - time.Second)
	step("just before the end", "claude-code", "A", nil, false, "a moment ago")
	later(2 * time.Second)
	step("after it", "claude-code", "A", nil, true, "")
}

// Requests at the same time don't stack up windows.
func TestRawOneAtATime(t *testing.T) {
	r := newRig(t)
	tf := []string{"terraform"}
	if _, err := r.call(Request{Op: "put", Name: "GH", Kind: KindToken, Value: secret, Policy: ghPolicy, Raw: &tf}); err != nil {
		t.Fatal(err)
	}
	r.set(func() { r.wait = make(chan bool) })
	ask := func() (Reply, error) {
		return Call(r.path, Request{Op: "raw", Name: "GH", Tool: "terraform", Program: "/bin/terraform", Command: "terraform plan", Folder: "/"})
	}
	first := make(chan error, 1)
	go func() { _, err := ask(); first <- err }()
	asked := func() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.asked) }
	for i := 0; asked() == 0 && i < 500; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	for range 5 {
		if rep, err := ask(); err == nil || rep.Declined || !strings.Contains(err.Error(), "waiting for the person's answer") {
			t.Errorf("a second request: %+v %v", rep, err)
		}
	}
	close(r.wait)
	if err := <-first; err != nil || asked() != 1 {
		t.Errorf("the first: %v, asked %d", err, asked())
	}
	if _, err := ask(); err != nil {
		t.Errorf("after it: %v", err)
	}
}

// Programs that run whatever they are given can't be named; tools that need the
// key can, also if their name only starts like one of those.
func TestCheckRawTool(t *testing.T) {
	for _, bad := range strings.Fields(`gh git GH Git
		sh bash zsh fish dash ksh csh tcsh pwsh nu nush busybox sudo su doas ssh security ocluso bash-5.2
		python python2 python3 python3.12 python3.13t Python PYTHON3 pypy3 node Node node22 node-22 nodejs deno bun ruby ruby3.3 perl perl5.34 php php8.3 lua lua5.4 luajit osascript OsaScript swift awk gawk mawk nawk expect tclsh8.6 java
		npx bunx uvx uv pipx pnpm pnpx yarn npm NPM go go1.25 cargo poetry nix direnv
		make gmake Make just task rake xcrun
		env exec command xargs find time gtime timeout gtimeout nice caffeinate script watch parallel nohup setsid launchctl open arch tmux screen
		docker podman vim less printenv cat
		pip pip3 pip3.12 pytest tox jupyter jupyter-lab ansible ansible-playbook lldb gdb dotenv dotenvx pre-commit hyperfine watchman aws-vault chamber doppler op sshpass autossh`) {
		if err := CheckRawTool(bad); err == nil {
			t.Errorf("%s was allowed", bad)
		}
	}
	for _, good := range strings.Fields(`terraform tofu Terraform terraform1.9.5 terraform-1.9 terragrunt pulumi aws gcloud glab helm kubectl kustomize flux vault packer opa ansible-lint
		acme-deploy gopass got goreleaser nodeinfo opentofu openssl pythia timescaledb-tune maker taskctl shfmt envoy rclone python-deploy deploy.sh`) {
		if err := CheckRawTool(good); err != nil {
			t.Error(err)
		}
	}
}

// Letting a tool have the key is what the prompt says, next to anything else
// that changes with it.
func TestRawPolicy(t *testing.T) {
	r := newRig(t)
	putToken(t, r, "GH")
	last := func() string { r.mu.Lock(); defer r.mu.Unlock(); return r.asked[len(r.asked)-1] }
	policy := func(p *broker.TokenPolicy, raw ...string) error {
		raw = append([]string{}, raw...) // [], not null: null changes nothing
		_, err := r.call(Request{Op: "policy", Name: "GH", Policy: p, Raw: &raw})
		return err
	}
	same := r.store.m["GH"].Policy
	if err := policy(&same, "terraform"); err != nil || !strings.Contains(last(), "let terraform have GH itself") || strings.Contains(last(), "Also") {
		t.Errorf("%v, asked %q", err, last())
	}
	if err := policy(&broker.TokenPolicy{Hosts: []string{"evil.example"}}, "terraform", "tofu"); err != nil || !strings.Contains(last(), "let tofu have GH itself") || !strings.Contains(last(), "Also change what else") {
		t.Errorf("%v, asked %q", err, last())
	}
	if _, err := r.call(Request{Op: "policy", Name: "GH", Policy: &same}); err != nil || len(r.store.m["GH"].Raw) != 2 {
		t.Errorf("a policy without raw changed it: %v %v", r.store.m["GH"].Raw, err)
	}
	if err := policy(&same); err != nil || r.store.m["GH"].Raw != nil {
		t.Errorf("no raw: %v %v", r.store.m["GH"].Raw, err)
	}
	n := len(r.asked)
	for _, bad := range []string{"gh", "git", "sh", "zsh", "env", "python3", "ocluso", "", "a b", "../terraform", "/bin/terraform", "-x"} {
		if err := policy(&same, bad); err == nil {
			t.Errorf("%q was allowed", bad)
		}
	}
	if len(r.asked) != n {
		t.Error("asked about a tool that can't be named")
	}
	if err := (Item{Kind: KindSSH, Value: sshKeyPEM(t, 0), Raw: []string{"terraform"}}).Check("A"); err == nil {
		t.Error("raw on an SSH key")
	}
}

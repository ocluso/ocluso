package e2e

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// logReceiver runs the example receiver from docs/ as logs.corp.example.
func logReceiver(t *testing.T, s *sandbox, token string) (env []string, lines func(want int) []map[string]any, stop func()) {
	t.Helper()
	dir := filepath.Join(s.root, "receiver")
	os.MkdirAll(dir, 0o700)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "logs"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"logs.corp.example"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	must(t, err == nil, "cert: %v", err)
	kd, _ := x509.MarshalECPrivateKey(k)
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	bin := filepath.Join(dir, "receiver")
	out, err := exec.Command("go", "build", "-o", bin, "../docs/log-receiver").CombinedOutput()
	must(t, err == nil, "build: %s", out)
	cmd := exec.Command(bin, "-addr", addr, "-cert", cert, "-key", key, "-dir", dir)
	cmd.Env = []string{"TOKEN=" + token}
	must(t, cmd.Start() == nil, "start")
	stop = func() { cmd.Process.Kill(); cmd.Wait() }
	t.Cleanup(stop)
	for range 100 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return []string{"OCLUSO_TEST_UPSTREAM=" + addr, "OCLUSO_TEST_UPSTREAM_CA=" + cert}, func(want int) []map[string]any {
		var all []map[string]any
		for range 160 { // the sender works in the background
			all = nil
			files, _ := filepath.Glob(filepath.Join(dir, "*.ndjson"))
			for _, f := range files {
				b, _ := os.ReadFile(f)
				for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
					var m map[string]any
					json.Unmarshal([]byte(l), &m)
					all = append(all, m)
				}
			}
			if len(all) >= want {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		return all
	}, stop
}

func TestLogTo(t *testing.T) {
	s := newSandbox(t)
	token := randomToken("wr-", 30)
	api, lines, stop := logReceiver(t, s, token)
	v := randomToken("ghp_", 36)
	s.tw(v, api, "add", "GITHUB_TOKEN")
	out, _, _ := s.tw("", api, "log", "--to")
	_, err := os.Stat(filepath.Join(s.home, ".config", "ocluso", "ship"))
	must(t, strings.Contains(out, "stays on this machine") && err != nil && len(lines(0)) == 0, "off by default: %s", out)

	to := []string{"log", "--to", "https://logs.corp.example/in", "--stdin", "--yes"}
	_, errb, code := s.tw(token, append(api, "CLAUDECODE=1"), to...)
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "agent: %s", errb)
	_, errb, code = s.tw("wrong-token-0123456789", api, to...)
	must(t, code != 0 && strings.Contains(errb, "not switched on") && strings.Contains(errb, "401"), "wrong token: %s", errb)
	_, errb, code = s.tw(token, api, to[:4]...)
	must(t, code != 0, "switched on without asking: %s", errb)
	out, errb, code = s.tw(token, api, to...)
	must(t, code == 0 && strings.Contains(out, "This device is"), "on: %s %s", out, errb)

	// A command that ends at once is not held up, and still arrives.
	start := time.Now()
	s.tw("", append(api, "CLAUDECODE=1"), "run", "-t", "GITHUB_TOKEN", "--", "true", "secret-project")
	must(t, time.Since(start) < 2*time.Second, "took %s", time.Since(start))
	got := lines(5) // device, log-to and heartbeat, access, end
	b, _ := json.Marshal(got)
	must(t, strings.Contains(string(b), `"event":"access"`) && strings.Contains(string(b), `"result":"exit 0"`) && strings.Contains(string(b), `"actor":"claude-code"`) && strings.Contains(string(b), "GITHUB_TOKEN"), "received: %s", b)
	must(t, !strings.Contains(string(b), "secret-project") && !strings.Contains(string(b), s.home) && !strings.Contains(string(b), v), "too much: %s", b)
	seen := map[float64]bool{}
	for _, m := range got {
		n := m["seq"].(float64)
		must(t, !seen[n] && m["device"] == got[0]["device"], "numbers: %s", b)
		seen[n] = true
	}

	// Everybody can see that it is on.
	out, _, _ = s.tw("", api, "log", "--to")
	must(t, strings.Contains(out, "https://logs.corp.example/in (you switched it on)") && strings.Contains(out, got[0]["device"].(string)), "status: %s", out)
	out, _, _ = s.tw("", api, "log", "--to", "--json")
	must(t, strings.Contains(out, `"on":true`) && strings.Contains(out, `"by":"you"`) && !strings.Contains(out, token), "json: %s", out)
	out, _, _ = s.tw("", api, "doctor")
	must(t, strings.Contains(out, "Activity sent to logs.corp.example"), "doctor: %s", out)
	out, _, _ = s.tw("", api, "log", "--to", "--preview")
	must(t, strings.Contains(out, `"event":"access"`) && !strings.Contains(out, "secret-project"), "preview: %s", out)
	out, _, _ = s.tw("", api, "log", "--to", "--preview", "--level", "full")
	must(t, strings.Contains(out, `"program":"true"`) && strings.Contains(out, `"cwd"`) && !strings.Contains(out, "secret-project"), "preview full: %s", out)

	// Another address in the settings file does not get the token.
	conf := filepath.Join(s.home, ".config", "ocluso", "tokens-extra.json")
	c, _ := os.ReadFile(conf)
	must(t, strings.Contains(string(c), "logs.corp.example"), "the address is not in %s", conf)
	os.WriteFile(conf, []byte(strings.Replace(string(c), "logs.corp.example", "evil.corp.example", 1)), 0o600)
	n := len(lines(0))
	s.tw("", api, "log", "--to", "--send")
	must(t, len(lines(0)) == n, "sent elsewhere")
	os.WriteFile(conf, c, 0o600)

	// The receiver is down: commands go on as usual and nothing is lost.
	_, errb, code = s.tw("", api, "log", "--to", "--send")
	must(t, code == 0, "send: %s", errb)
	n = len(lines(0))
	stop()
	start = time.Now()
	for range 5 {
		_, errb, code = s.tw("", api, "run", "-t", "GITHUB_TOKEN", "--", "true")
		must(t, code == 0 && errb == "", "offline: %s", errb)
	}
	must(t, time.Since(start) < 5*time.Second, "offline commands took %s", time.Since(start))
	out, _, _ = s.tw("", api, "log", "--to", "--json")
	must(t, strings.Contains(out, `"backlog":1`) && strings.Contains(out, `"dropped":0`), "backlog: %s", out) // 10 or a few more
	out, errb, code = s.tw("", api, "log", "--to", "off")
	must(t, code == 0 && strings.Contains(out, "Off.") && strings.Contains(out, "could not be told"), "off: %s %s", out, errb)
	out, _, _ = s.tw("", api, "log", "--to")
	must(t, strings.Contains(out, "stays on this machine"), "after off: %s", out)
	s.assertNoLeak(v)
}

func TestLogToByPolicy(t *testing.T) {
	s := newSandbox(t)
	token := randomToken("wr-", 30)
	api, lines, _ := logReceiver(t, s, token)
	dir := filepath.Join(s.root, "etc")
	os.MkdirAll(dir, 0o755)
	file := filepath.Join(dir, "policy.json")
	b, _ := json.Marshal(map[string]any{"version": 1, "log_to": "https://logs.corp.example", "log_token": token, "log_level": "full", "log_required": "block"})
	os.WriteFile(file, b, 0o644)
	api = append(api, "OCLUSO_TEST_POLICY="+file)
	s.tw(randomToken("ghp_", 36), api, "add", "GITHUB_TOKEN")
	s.tw("", api, "run", "-t", "GITHUB_TOKEN", "--", "true", "typed-by-hand")
	got, _ := json.Marshal(lines(5))
	must(t, strings.Contains(string(got), `"program":"true"`) && strings.Contains(string(got), `"cwd"`) && !strings.Contains(string(got), "typed-by-hand"), "received: %s", got)
	for _, c := range [][]string{{"log", "--to", "off"}, {"log", "--to", "--level", "names"}} {
		_, errb, code := s.tw("", api, c...)
		must(t, code != 0 && strings.Contains(errb, "company's policy"), "%v: %s", c, errb)
	}
	out, _, _ := s.tw("", api, "log", "--to")
	must(t, strings.Contains(out, "set by your company's policy"), "status: %s", out)
	out, _, _ = s.tw("", api, "policy")
	must(t, strings.Contains(out, "your activity is sent to https://logs.corp.example (full"), "policy: %s", out)
	out, _, _ = s.tw("", api, "policy", "--json")
	must(t, !strings.Contains(out, token), "the token is shown: %s", out)

	// The queue can't be written: the company chose to stop then.
	s.put(".env", "GITHUB_TOKEN=ocluso://GITHUB_TOKEN\n")
	_, errb, code := s.tw("", api, "trust", filepath.Join(s.home, ".env"), "--yes")
	must(t, code == 0, "trust: %s", errb)
	q := filepath.Join(s.home, ".config", "ocluso", "ship")
	instead := func(put func() error) { // a sender still at work after the last command can make the folder again
		t.Helper()
		var err error
		for range 100 {
			if err = errors.Join(os.RemoveAll(q), put()); err == nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("the queue's folder: %v", err)
	}
	instead(func() error { return os.WriteFile(q, nil, 0o600) })
	_, errb, code = s.tw("", api, "run", "-t", "GITHUB_TOKEN", "--", "true")
	must(t, code != 0 && strings.Contains(errb, "no key was used") && strings.Contains(errb, "log --to --send"), "blocked: %s", errb)
	blocked := func(why string) { // every way to a key
		t.Helper()
		for _, c := range [][]string{{"run", "-t", "GITHUB_TOKEN", "--", "echo", "RAN"}, {"run", "--env-file", filepath.Join(s.home, ".env"), "--", "sh", "-c", `echo "RAN ${#GITHUB_TOKEN}"`}, {"check", "GITHUB_TOKEN"}} {
			out, errb, code := s.tw("", api, c...)
			must(t, code != 0 && strings.Contains(out+errb, "no key was used") && !strings.Contains(out, "RAN"), "%s, %v: %s%s", why, c, out, errb)
		}
	}
	blocked("no folder")
	instead(func() error { return os.Mkdir(q, 0o500) })
	blocked("not writable")
	os.Remove(q)
	_, errb, code = s.tw("", api, "run", "-t", "GITHUB_TOKEN", "--", "true")
	must(t, code == 0, "again: %s", errb)
}

// The company's policy and the person's own address both get the log, each
// with its own device id, numbers and level. Switching one's own off leaves
// the company's.
func TestLogToCompanyAndOwn(t *testing.T) {
	s := newSandbox(t)
	token := randomToken("wr-", 30)
	api, lines, _ := logReceiver(t, s, token)
	file := s.put("policy.json", "")
	b, _ := json.Marshal(map[string]any{"version": 1, "log_to": "https://logs.corp.example/company", "log_token": token, "log_level": "full"})
	os.WriteFile(file, b, 0o644)
	api = append(api, "OCLUSO_TEST_POLICY="+file)
	s.tw(randomToken("ghp_", 36), api, "add", "GITHUB_TOKEN")
	out, errb, code := s.tw(token, api, "log", "--to", "https://logs.corp.example/own", "--stdin", "--yes")
	must(t, code == 0 && strings.Contains(out, "company's policy sends it to logs.corp.example as well"), "own: %s %s", out, errb)
	s.tw("", api, "run", "-t", "GITHUB_TOKEN", "--", "true")
	var st struct {
		By           string
		Destinations []struct{ To, Level, By, Device string }
	}
	out, _, _ = s.tw("", api, "log", "--to", "--json")
	json.Unmarshal([]byte(out), &st)
	must(t, st.By == "company" && len(st.Destinations) == 2 && st.Destinations[1].By == "you" && st.Destinations[0].Device != st.Destinations[1].Device, "json: %s", out)
	company, own := st.Destinations[0].Device, st.Destinations[1].Device
	ends := func() (c, o map[string]any) {
		for range 100 {
			for _, m := range lines(0) {
				if m["event"] == "end" && m["device"] == company {
					c = m
				}
				if m["event"] == "end" && m["device"] == own {
					o = m
				}
			}
			if c != nil && o != nil {
				return
			}
			s.tw("", api, "log", "--to", "--send")
		}
		return
	}
	c, o := ends()
	must(t, c != nil && o != nil && c["program"] == "true" && o["program"] == nil, "company %v, own %v", c, o)
	out, _, _ = s.tw("", api, "log", "--to")
	must(t, strings.Contains(out, "logs.corp.example/company (set by your company's policy)") && strings.Contains(out, "logs.corp.example/own (you switched it on)"), "status: %s", out)
	out, _, _ = s.tw("", api, "doctor")
	must(t, strings.Count(out, "Activity sent to logs.corp.example") == 2, "doctor: %s", out)

	out, errb, code = s.tw("", api, "log", "--to", "off")
	must(t, code == 0 && strings.Contains(out, "Off."), "off: %s %s", out, errb)
	out, _, _ = s.tw("", api, "log", "--to", "--json")
	json.Unmarshal([]byte(out), &st)
	must(t, len(st.Destinations) == 1 && st.Destinations[0].By == "company", "after off: %s", out)
	_, errb, code = s.tw("", api, "log", "--to", "off")
	must(t, code != 0 && strings.Contains(errb, "company's policy"), "company off: %s", errb)
}

// Before there could be two places, the person's own used the queue "ship".
// It moves, and the device id goes with it.
func TestLogToOwnQueueMoves(t *testing.T) {
	s := newSandbox(t)
	token := randomToken("wr-", 30)
	api, _, _ := logReceiver(t, s, token)
	_, errb, code := s.tw(token, api, "log", "--to", "https://logs.corp.example/in", "--stdin", "--yes")
	must(t, code == 0, "on: %s", errb)
	id := func() string {
		var x struct{ Device string }
		out, _, _ := s.tw("", api, "log", "--to", "--json")
		json.Unmarshal([]byte(out), &x)
		return x.Device
	}
	before := id()
	dir := filepath.Join(s.home, ".config", "ocluso")
	must(t, os.Rename(filepath.Join(dir, "ship-own"), filepath.Join(dir, "ship")) == nil, "no queue")
	must(t, id() == before && before != "", "device %q, before %q", id(), before)
	_, err := os.Stat(filepath.Join(dir, "ship"))
	must(t, err != nil, "the old queue is still there")
}

// A server with a certificate of its own: refused until its certificate is
// given, as PEM or DER. It stays when only the level or the path changes, can
// be taken away, and goes when sending is switched off.
func TestLogToPrivateCertificate(t *testing.T) {
	s := newSandbox(t)
	var got atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got.Add(1) }))
	defer srv.Close()
	der := srv.Certificate().Raw
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	pemCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	asDER := s.put("server.cer", string(der))
	withKey := s.put("both.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))+pemCert)
	nothing := s.put("notes.txt", "not a certificate")
	on := func(args ...string) (string, int) {
		_, errb, code := s.tw("", nil, append([]string{"log", "--to", srv.URL + "/in", "--yes"}, args...)...)
		return errb, code
	}
	copies := func() []string {
		l, _ := filepath.Glob(filepath.Join(s.home, ".config", "ocluso", "log-ca", "*", "*"))
		return l
	}
	name := func() string {
		var x struct{ CA string }
		out, _, _ := s.tw("", nil, "log", "--to", "--json")
		json.Unmarshal([]byte(out), &x)
		return x.CA
	}

	errb, code := on()
	must(t, code != 0 && strings.Contains(errb, "certificate") && got.Load() == 0, "without: %s", errb)
	errb, code = on("--ca-file", nothing)
	must(t, code != 0 && strings.Contains(errb, "holds no certificate") && len(copies()) == 0, "no certificate: %s", errb)
	errb, code = on("--ca-file", asDER)
	must(t, code == 0 && name() == "server.cer" && got.Load() > 0, "DER: %s", errb)
	errb, code = on("--ca-file", withKey)
	must(t, code == 0 && name() == "both.pem" && len(copies()) == 1, "PEM: %s %v", errb, copies())
	b, _ := os.ReadFile(copies()[0])
	must(t, string(b) == pemCert, "more than the certificate was copied")

	os.Remove(withKey)
	_, errb, code = s.tw("", nil, "log", "--to", srv.URL+"/other", "--level", "full", "--yes")
	must(t, code == 0 && name() == "both.pem", "another path and level: %s", errb)
	errb, code = on("--ca-file", "")
	must(t, code != 0 && name() == "both.pem", "taken away although it is needed: %s", errb)
	_, errb, code = s.tw("", nil, "log", "--to", "off")
	must(t, code == 0 && name() == "" && len(copies()) == 0, "off: %s %v", errb, copies())
}

// The certificates are gone: nothing can be sent, and doctor says so.
func TestLogToBrokenSetup(t *testing.T) {
	s := newSandbox(t)
	token := randomToken("wr-", 30)
	api, _, _ := logReceiver(t, s, token)
	ca := s.put("ca.pem", text(strings.TrimPrefix(api[1], "OCLUSO_TEST_UPSTREAM_CA=")))
	s.tw(randomToken("ghp_", 36), api, "add", "GITHUB_TOKEN")
	_, errb, code := s.tw(token, api, "log", "--to", "https://logs.corp.example", "--ca-file", ca, "--stdin", "--yes")
	must(t, code == 0, "on: %s", errb)
	_, errb, code = s.tw("", api, "log", "--to", "--level", "full", "--yes")
	must(t, code == 0, "the level alone: %s", errb)
	out, _, _ := s.tw("", api, "log", "--to", "--json")
	must(t, strings.Contains(out, `"level":"full"`), "level: %s", out)
	// The token is found wherever it was put when sending was switched on.
	_, errb, code = s.tw("", append(api, "OCLUSO_SERVICE=elsewhere"), "log", "--to", "--send")
	must(t, code == 0, "another service: %s", errb)
	// Ocluso has a copy: the file that was chosen may go.
	os.Remove(ca)
	s.tw("", api, "run", "-t", "GITHUB_TOKEN", "--", "true")
	out, _, _ = s.tw("", api, "doctor")
	must(t, !strings.Contains(out, "nothing can be sent"), "doctor: %s", out)
	copies, _ := filepath.Glob(filepath.Join(s.home, ".config", "ocluso", "log-ca", "*", "ca.pem"))
	must(t, len(copies) == 1, "copies: %v", copies)
	os.Remove(copies[0])
	out, _, _ = s.tw("", api, "doctor")
	must(t, strings.Contains(out, "nothing can be sent"), "doctor: %s", out)
}

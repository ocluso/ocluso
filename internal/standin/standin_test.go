package standin

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/redact"
)

const real = "sk-" + "real-key-0123456789abcdefghij"

func cert(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool, []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: hosts, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(p)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool, p
}

var testOptions Options

// start runs a fake provider and a listener in front of it.
func start(t *testing.T, provider string, h http.HandlerFunc) (*Server, string) {
	t.Helper()
	p := Find(provider)
	c, pool, _ := cert(t, p.host)
	up := httptest.NewUnstartedServer(h)
	up.TLS = &tls.Config{Certificates: []tls.Certificate{c}, NextProtos: []string{"h2", "http/1.1"}}
	up.EnableHTTP2 = true
	up.StartTLS()
	testUpstream = func() (string, *x509.CertPool) { return up.Listener.Addr().String(), pool }
	testProxyOff = true
	s, err := Start(p, []Key{{"K", real}}, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); up.CloseClientConnections(); up.Close(); testUpstream, testProxyOff = nil, false })
	return s, s.For(real)
}

func call(t *testing.T, s *Server, method, path, body string, head ...string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, "http://"+s.addr+path, strings.NewReader(body))
	for i := 0; i < len(head); i += 2 {
		if head[i] == "Host" {
			req.Host = head[i+1]
			continue
		}
		req.Header.Add(head[i], head[i+1])
	}
	tr := &http.Transport{DisableCompression: true}
	defer tr.CloseIdleConnections()
	r, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	return r, string(b)
}

func TestSwapsOnlyTheKeyHeader(t *testing.T) {
	var got *http.Request
	var body string
	s, st := start(t, "openai", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, body = r, string(b)
	})
	if s.BaseURL() != "http://"+s.addr+"/v1" || !strings.HasPrefix(st, "sk-") || !Is(st) || strings.Contains(st, real) {
		t.Fatal(s.BaseURL(), st)
	}
	r, _ := call(t, s, "POST", "/v1/a%2Fb?q="+st+";x&y=1", "body "+st, "Authorization", "Bearer "+st, "X-Other", st, "X-Api-Key", st, "X-Forwarded-For", "1.2.3.4", "Connection", "Authorization, X-Drop", "X-Drop", "1", "Proxy-Authorization", "x")
	if r.StatusCode != 200 || got.Header.Get("Authorization") != "Bearer "+real || got.Host != "api.openai.com" {
		t.Fatal(r.StatusCode, got.Host)
	}
	// The stand-in anywhere else stays what it is. Otherwise a program could
	// ask the model to spell the real key backwards.
	if body != "body "+st || got.Header.Get("X-Other") != st || got.Header.Get("X-Api-Key") != st || got.RequestURI != "/v1/a%2Fb?q="+st+";x&y=1" {
		t.Errorf("%q %q", body, got.RequestURI)
	}
	if got.Header.Get("X-Forwarded-For") != "" || got.Header.Get("X-Drop") != "" || got.Header.Get("Proxy-Authorization") != "" || got.ProtoMajor != 1 {
		t.Errorf("%v %s", got.Header, got.Proto)
	}
	s.Close()
	if _, err := net.DialTimeout("tcp", s.addr, time.Second); err == nil {
		t.Error("the port is still open")
	}
}

func TestRefusals(t *testing.T) {
	reached := false
	s, st := start(t, "openai", func(http.ResponseWriter, *http.Request) { reached = true })
	ok := []string{"Authorization", "Bearer " + st}
	for name, c := range map[string][]string{
		"no key":            {"GET"},
		"wrong key":         {"GET", "Authorization", "Bearer " + st + "x"},
		"real key":          {"GET", "Authorization", "Bearer " + real},
		"basic":             {"GET", "Authorization", "Basic " + st},
		"two keys":          {"GET", "Authorization", "Bearer " + st, "Authorization", "Bearer x"},
		"rebinding":         append([]string{"GET", "Host", "evil.example:80"}, ok...),
		"localhost":         append([]string{"GET", "Host", strings.Replace(s.addr, "127.0.0.1", "localhost", 1)}, ok...),
		"web page":          append([]string{"POST", "Origin", "https://evil.example"}, ok...),
		"sandboxed page":    append([]string{"POST", "Origin", "null"}, ok...),
		"page without CORS": append([]string{"GET", "Sec-Fetch-Site", "cross-site"}, ok...),
		"preflight":         {"OPTIONS", "Origin", "https://evil.example", "Access-Control-Request-Method", "POST"},
		"trace":             append([]string{"TRACE"}, ok...),
		"h2c":               append([]string{"GET", "Connection", "Upgrade", "Upgrade", "h2c"}, ok...),
	} {
		r, body := call(t, s, c[0], "/v1/models", "", c[1:]...)
		if r.StatusCode != 403 || !strings.Contains(body, `"message":"ocluso: `) || strings.Contains(body, st) || strings.Contains(body, real) || r.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: %d %s", name, r.StatusCode, body)
		}
	}
	if reached {
		t.Error("a refused request reached the provider")
	}
}

// Raw bytes, as a program would send them to confuse the listener.
func TestOddRequestsDoNotSlipThrough(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	s, st := start(t, "openai", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		mu.Lock()
		seen = append(seen, r.Method+" "+r.RequestURI+" "+r.Host)
		mu.Unlock()
	})
	auth := "Host: " + s.addr + "\r\nAuthorization: Bearer " + st + "\r\n"
	for _, raw := range []string{
		"GET http://evil.example/ HTTP/1.1\r\n" + auth + "\r\n",
		"GET https://" + s.addr + "/v1/abs HTTP/1.1\r\n" + auth + "\r\n",
		"CONNECT evil.example:443 HTTP/1.1\r\n" + auth + "\r\n",
		"GET * HTTP/1.1\r\n" + auth + "\r\n",
		"GET /v1/ten HTTP/1.0\r\nAuthorization: Bearer " + st + "\r\n\r\n",
		"GET /v1/two HTTP/1.1\r\nHost: evil\r\n" + auth + "\r\n",
		"POST /v1/cl HTTP/1.1\r\n" + auth + "Content-Length: 4\r\nContent-Length: 5\r\n\r\nabcde",
		"POST /v1/te HTTP/1.1\r\n" + auth + "Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
		"GET /v1/sp HTTP/1.1\r\n" + auth + "X : y\r\n\r\n",
	} {
		c, err := net.Dial("tcp", s.addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, raw)
		line, _ := bufio.NewReader(c).ReadString('\n')
		c.Close()
		if strings.Contains(line, " 200 ") {
			t.Errorf("%q: %s", strings.SplitN(raw, "\r", 2)[0], line)
		}
	}
	// Both lengths given: the hidden second request must not get a key.
	c, _ := net.Dial("tcp", s.addr)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "POST /v1/both HTTP/1.1\r\n"+auth+"Content-Length: 60\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /v1/hidden HTTP/1.1\r\nHost: "+s.addr+"\r\n\r\n")
	io.Copy(io.Discard, c)
	c.Close()
	mu.Lock()
	defer mu.Unlock()
	for _, x := range seen {
		if x != "POST /v1/both api.openai.com" {
			t.Errorf("the provider saw %s", x)
		}
	}
}

func TestBothAnthropicHeaders(t *testing.T) {
	var h http.Header
	s, st := start(t, "anthropic", func(_ http.ResponseWriter, r *http.Request) { h = r.Header })
	for _, head := range [][]string{{"X-Api-Key", st}, {"Authorization", "Bearer " + st}} {
		if r, _ := call(t, s, "POST", "/v1/messages", "{}", head...); r.StatusCode != 200 || !strings.HasSuffix(h.Get(head[0]), real) {
			t.Error(r.StatusCode, head[0])
		}
	}
	// A login of the program's own next to it: unclear which one counts.
	if r, _ := call(t, s, "POST", "/v1/messages", "{}", "X-Api-Key", st, "Authorization", "Bearer other"); r.StatusCode != 403 {
		t.Error(r.StatusCode)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	n := 0
	s, st := start(t, "openai", func(w http.ResponseWriter, r *http.Request) {
		n++
		http.Redirect(w, r, "https://evil.example/"+real, http.StatusTemporaryRedirect)
	})
	r, body := call(t, s, "GET", "/v1/models", "", "Authorization", "Bearer "+st)
	if r.StatusCode != 307 || n != 1 || strings.Contains(body+r.Header.Get("Location"), real) {
		t.Error(r.StatusCode, n, r.Header)
	}
}

func TestRepeatedKeyIsMasked(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("user:" + real))
	s, st := start(t, "openai", func(w http.ResponseWriter, r *http.Request) {
		text := "you sent " + r.Header.Get("Authorization") + " or " + b64 + " ok"
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		w.Header().Set("Trailer", "X-End")
		switch r.URL.Path {
		case "/v1/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			io.WriteString(z, text)
			z.Close()
		case "/v1/br":
			w.Header().Set("Content-Encoding", "br")
			io.WriteString(w, text)
		case "/v1/slow":
			for _, c := range []byte(text) {
				w.Write([]byte{c})
				w.(http.Flusher).Flush()
			}
		case "/v1/pause":
			i := strings.Index(text, real) + 5
			io.WriteString(w, text[:i])
			w.(http.Flusher).Flush()
			time.Sleep(4 * idle)
			io.WriteString(w, text[i:])
		default:
			io.WriteString(w, text)
		}
		w.Header().Set("X-End", real)
	})
	for _, p := range []string{"/v1/plain", "/v1/gzip", "/v1/slow", "/v1/pause", "/v1/br"} {
		r, body := call(t, s, "GET", p, "", "Authorization", "Bearer "+st)
		if strings.Contains(body, real[5:]) || strings.Contains(body, b64[12:32]) || strings.Contains(fmt.Sprint(r.Header, r.Trailer), real) {
			t.Errorf("%s shows the key: %s %v %v", p, body, r.Header, r.Trailer)
		}
		if p == "/v1/br" {
			if r.StatusCode != 502 {
				t.Error("an answer that can't be checked went through")
			}
		} else if !strings.HasPrefix(body, "you sent Bearer ") || !strings.HasSuffix(body, " ok") || len(body) != len("you sent Bearer  or  ok")+len(real)+len(b64) {
			t.Errorf("%s: %q", p, body)
		}
	}
}

func TestStreamsArriveAtOnce(t *testing.T) {
	next := make(chan bool)
	s, st := start(t, "openai", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, x := range []string{"data: one\n\n", "ends like a key: s", "sk-real", "\n\n"} {
			io.WriteString(w, x)
			w.(http.Flusher).Flush()
			<-next
		}
	})
	req, _ := http.NewRequest("POST", s.BaseURL()+"/responses", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+st)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	for _, want := range []string{"data: one\n\n", "ends like a key: s", "sk-real", "\n\n"} {
		got := make([]byte, len(want))
		done := make(chan error, 1)
		go func() { _, err := io.ReadFull(r.Body, got); done <- err }()
		select {
		case err := <-done:
			if err != nil || string(got) != want {
				t.Fatalf("%q %v", got, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%q did not arrive", want)
		}
		next <- true
	}
}

func TestLargeBodiesAndKeepAlive(t *testing.T) {
	big := bytes.Repeat([]byte("0123456789abcdef"), 2<<20) // 32 MB
	s, st := start(t, "openai", func(w http.ResponseWriter, r *http.Request) { b, _ := io.ReadAll(r.Body); w.Write(b) })
	addrs := map[string]bool{}
	tr := &http.Transport{DialContext: (&net.Dialer{}).DialContext}
	for range 3 {
		req, _ := http.NewRequest("POST", s.BaseURL()+"/files", bytes.NewReader(big))
		req.Header.Set("Authorization", "Bearer "+st)
		r, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if !bytes.Equal(b, big) {
			t.Fatal("body changed", len(b))
		}
	}
	s.mu.Lock()
	for c := range s.conns {
		addrs[c.RemoteAddr().String()] = true
	}
	s.mu.Unlock()
	if len(addrs) != 1 {
		t.Error("connections:", len(addrs))
	}
}

func TestWebSocket(t *testing.T) {
	var ext string
	s, st := start(t, "openai", func(w http.ResponseWriter, r *http.Request) {
		ext = r.Header.Get("Sec-WebSocket-Extensions")
		key := r.Header.Get("Authorization")
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		line, _ := rw.ReadString('\n')
		io.WriteString(c, line+key+"\n")
		rw.ReadString('\n') // until closed
	})
	c, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, "GET /v1/realtime?model=x HTTP/1.1\r\nHost: "+s.addr+"\r\nAuthorization: Bearer "+st+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
	br := bufio.NewReader(c)
	r, err := http.ReadResponse(br, nil)
	if err != nil || r.StatusCode != 101 || ext != "" {
		t.Fatal(r, err, ext)
	}
	io.WriteString(c, "hello\n")
	a, _ := br.ReadString('\n')
	b, _ := br.ReadString('\n')
	if a != "hello\n" || b != "Bearer "+strings.Repeat("*", len(real))+"\n" {
		t.Fatalf("%q %q", a, b)
	}
	s.Close()
	if _, err := br.ReadByte(); err == nil {
		t.Error("the WebSocket outlived the command")
	}
}

// Neither a wrong certificate nor one that a variable vouches for is trusted.
func TestForeignCertificates(t *testing.T) {
	reached := false
	s, st := start(t, "openai", func(http.ResponseWriter, *http.Request) { reached = true })
	_, other, file := cert(t, "api.openai.com")
	s.tr.CloseIdleConnections()
	s.tr.TLSClientConfig.RootCAs = other
	r, body := call(t, s, "GET", "/v1/models", "", "Authorization", "Bearer "+st)
	if r.StatusCode != 502 || reached || strings.Contains(body, real) || !strings.Contains(body, "could not reach api.openai.com") {
		t.Error(r.StatusCode, body)
	}
	f := filepath.Join(t.TempDir(), "evil.pem")
	os.WriteFile(f, file, 0o600)
	t.Setenv("SSL_CERT_FILE", f)
	t.Setenv("SSL_CERT_DIR", filepath.Dir(f))
	roots, err := systemRoots()
	if err == nil && roots != nil {
		block, _ := pem.Decode(file)
		c, _ := x509.ParseCertificate(block.Bytes)
		if _, err := c.Verify(x509.VerifyOptions{Roots: roots, DNSName: "api.openai.com"}); err == nil {
			t.Error("SSL_CERT_FILE is trusted")
		}
	}
	if p, err := rootsFrom([]string{"/nope", f}, nil); err != nil || p == nil {
		t.Error(err)
	}
	if _, err := rootsFrom(nil, []string{"/nope"}); err == nil {
		t.Error("no certificates, no error")
	}
}

func TestMaskerAtEverySplit(t *testing.T) {
	forms := redact.Forms(redact.Secret{Name: "K", Value: real})
	text := "a s sk- " + real + real + " sk-real-" + real + " end sk-re"
	want := strings.ReplaceAll(text, real, strings.Repeat("*", len(real)))
	for i := range text {
		for _, j := range []int{i, min(i+7, len(text))} {
			r := newMasker(io.MultiReader(strings.NewReader(text[:i]), strings.NewReader(text[i:j]), strings.NewReader(text[j:])), forms)
			if b, _ := io.ReadAll(r); string(b) != want {
				t.Fatalf("split at %d, %d: %q", i, j, b)
			}
		}
	}
}

func TestProxyVars(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if v := ProxyVars(env(nil)); v != nil {
		t.Error(v)
	}
	if v := ProxyVars(env(map[string]string{"HTTP_PROXY": "x", "NO_PROXY": "a.com, b.com"})); v["no_proxy"] != "a.com,b.com,127.0.0.1" || v["NO_PROXY"] != v["no_proxy"] {
		t.Error(v)
	}
	if v := ProxyVars(env(map[string]string{"http_proxy": "x", "no_proxy": "*"})); v != nil {
		t.Error(v)
	}
}

func TestUsual(t *testing.T) {
	for base, want := range map[string]bool{"https://api.openai.com/v1": true, "https://api.openai.com/v1/": true, "https://api.openai.com.evil/v1": false, "http://api.openai.com/v1": false, "": false} {
		if Find("openai").Usual(base) != want {
			t.Error(base)
		}
	}
	if Find("github") != nil || Find("") != nil {
		t.Error("unexpected provider")
	}
}

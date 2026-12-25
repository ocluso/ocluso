package hostlog

import (
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// It notes the host of https and http requests, and passes them on untouched.
func TestRecords(t *testing.T) {
	r, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "secure") }))
	defer secure.Close()
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "open") }))
	defer open.Close()
	p, _ := url.Parse(r.URL())
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(p), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	for _, u := range []string{secure.URL, secure.URL, open.URL} {
		resp, err := c.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "secure" && string(b) != "open" {
			t.Fatalf("passed on wrong: %q", b)
		}
	}
	c.CloseIdleConnections()
	got := r.Stop()
	want := []string{strings.TrimPrefix(secure.URL, "https://"), strings.TrimPrefix(open.URL, "http://")}
	if len(got) != 2 || got[0] != want[0] && got[1] != want[0] {
		t.Fatalf("hosts %v, want %v", got, want)
	}
}

// A proxy the user set stays theirs; local addresses go straight there.
func TestEnv(t *testing.T) {
	r, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	if e := r.Env([]string{"HTTPS_PROXY=http://corp:3128"}); e != nil {
		t.Fatalf("overrode the user's proxy: %v", e)
	}
	e := r.Env([]string{"NO_PROXY=.internal"})
	if e["HTTPS_PROXY"] != r.URL() || e["http_proxy"] != r.URL() || e["NO_PROXY"] != ".internal,localhost,127.0.0.1,::1" {
		t.Fatalf("env: %v", e)
	}
}

func TestNote(t *testing.T) {
	r := &Recorder{hosts: map[string]int{}}
	r.note("API.GitHub.com:443", "443")
	r.note("example.com:8443", "443")
	r.note("plain.test:80", "80")
	for _, h := range []string{"api.github.com", "example.com:8443", "plain.test"} {
		if r.hosts[h] != 1 {
			t.Fatalf("%s: %v", h, r.hosts)
		}
	}
}

// With a gate, a host it refuses gets no connection and isn't noted, and the
// command is told why. The others pass as before.
func TestGate(t *testing.T) {
	r, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); io.WriteString(w, "secure") }))
	defer secure.Close()
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); io.WriteString(w, "open") }))
	defer open.Close()
	refused := strings.TrimPrefix(open.URL, "http://")
	var mu sync.Mutex
	asked := map[string]int{}
	r.Gate(func(host string) error {
		mu.Lock()
		asked[host]++
		mu.Unlock()
		if host == refused {
			return errors.New("KEY asks before a new host")
		}
		return nil
	})
	p, _ := url.Parse(r.URL())
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(p), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := c.Get(secure.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = c.Get(open.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "ocluso: KEY asks before a new host") {
		t.Fatalf("refused host: %d %q", resp.StatusCode, b)
	}
	c.CloseIdleConnections()
	got := r.Stop()
	if hits.Load() != 1 || len(got) != 1 || got[0] != strings.TrimPrefix(secure.URL, "https://") {
		t.Fatalf("reached %d servers, noted %v", hits.Load(), got)
	}
	if asked[refused] != 1 || asked[strings.TrimPrefix(secure.URL, "https://")] != 1 {
		t.Fatalf("asked: %v", asked)
	}
	// A refused CONNECT: no tunnel.
	r2, _ := Start()
	defer r2.Stop()
	r2.Gate(func(string) error { return errors.New("no") })
	p2, _ := url.Parse(r2.URL())
	c2 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(p2), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if resp, err := c2.Get(secure.URL); err == nil {
		resp.Body.Close()
		t.Fatal("a refused https host was reached")
	}
	if hits.Load() != 1 {
		t.Fatalf("the refused host got a connection: %d", hits.Load())
	}
}

// What a gate adds to each new connection through the proxy, when it knows
// the host already: compare BenchmarkConnect/open and BenchmarkConnect/gate.
func BenchmarkConnect(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	known := map[string]error{strings.TrimPrefix(srv.URL, "http://"): nil}
	var mu sync.Mutex
	for _, gated := range []bool{false, true} {
		name := "open"
		if gated {
			name = "gate"
		}
		b.Run(name, func(b *testing.B) {
			r, err := Start()
			if err != nil {
				b.Fatal(err)
			}
			defer r.Stop()
			if gated {
				r.Gate(func(host string) error {
					mu.Lock()
					defer mu.Unlock()
					return known[host]
				})
			}
			p, _ := url.Parse(r.URL())
			c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(p), DisableKeepAlives: true}}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				resp, err := c.Get(srv.URL)
				if err != nil {
					b.Fatal(err)
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		})
	}
}

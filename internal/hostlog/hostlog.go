// Package hostlog notes where a command's connections go. It is a proxy on
// 127.0.0.1 that a command finds through HTTPS_PROXY and HTTP_PROXY. For
// https it sees only the host the command asks to reach (CONNECT host:443),
// then passes the encrypted bytes on untouched: nothing is decrypted or read,
// and no certificate is needed. A program that ignores those variables isn't
// seen, so what it records is what was asked through it, not proof.
package hostlog

import (
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Recorder is a running proxy and the hosts it saw.
type Recorder struct {
	ln    net.Listener
	srv   *http.Server
	mu    sync.Mutex
	hosts map[string]int
	conns sync.WaitGroup
	gate  func(host string) error
}

// Gate makes r ask fn before it connects anywhere: fn gets the host as it is
// noted (Name), and an error from it is the answer the command gets, with no
// connection made. Set it before the command starts. fn is called for every
// connection, from several goroutines at once, so it has to remember what it
// was told.
func (r *Recorder) Gate(fn func(host string) error) { r.gate = fn }

// Name is a host as it is noted: lower case, without the usual port.
func Name(hostport, defaultPort string) string {
	h := strings.ToLower(hostport)
	if host, port, err := net.SplitHostPort(h); err == nil && port == defaultPort {
		h = host
	}
	return h
}

// may asks the gate, and answers the command itself when the gate says no.
func (r *Recorder) may(w http.ResponseWriter, host string) bool {
	if r.gate == nil || host == "" {
		return true
	}
	if err := r.gate(host); err != nil {
		http.Error(w, "ocluso: "+err.Error(), http.StatusForbidden)
		return false
	}
	return true
}

// Start listens on a free port of 127.0.0.1.
func Start() (*Recorder, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r := &Recorder{ln: ln, hosts: map[string]int{}}
	r.srv = &http.Server{Handler: r, ReadHeaderTimeout: 30 * time.Second}
	go r.srv.Serve(ln)
	return r, nil
}

// URL is the address to give as HTTPS_PROXY and HTTP_PROXY.
func (r *Recorder) URL() string { return "http://" + r.ln.Addr().String() }

// proxyVars are the variables programs read a proxy from, in both spellings.
var proxyVars = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"}

// Env returns the variables that send a command's connections through r, or
// nil if base already names a proxy: that one is the user's, and stays.
func (r *Recorder) Env(base []string) map[string]string {
	noProxy := ""
	for _, kv := range base {
		k, v, _ := strings.Cut(kv, "=")
		for _, p := range proxyVars {
			if k == p && v != "" {
				return nil
			}
		}
		if (k == "NO_PROXY" || k == "no_proxy") && v != "" {
			noProxy = v
		}
	}
	// Local addresses go straight there: a stand-in or a dev server is no news.
	local := "localhost,127.0.0.1,::1"
	if noProxy != "" {
		local = noProxy + "," + local
	}
	u := r.URL()
	return map[string]string{"HTTPS_PROXY": u, "https_proxy": u, "HTTP_PROXY": u, "http_proxy": u, "NO_PROXY": local, "no_proxy": local}
}

// Stop ends the proxy, waits a moment for open connections, and returns the
// hosts it saw, most used first.
func (r *Recorder) Stop() []string {
	r.srv.Close()
	done := make(chan struct{})
	go func() { r.conns.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.hosts))
	for h := range r.hosts {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if r.hosts[out[i]] != r.hosts[out[j]] {
			return r.hosts[out[i]] > r.hosts[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}

func (r *Recorder) note(hostport, defaultPort string) {
	h := Name(hostport, defaultPort)
	if h == "" {
		return
	}
	r.mu.Lock()
	r.hosts[h]++
	r.mu.Unlock()
}

// The transport for plain http: never through another proxy, never to itself.
var plain = &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext, ResponseHeaderTimeout: 2 * time.Minute}

func (r *Recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.conns.Add(1)
	defer r.conns.Done()
	if req.Method == http.MethodConnect {
		if !r.may(w, Name(req.Host, "443")) {
			return
		}
		r.note(req.Host, "443")
		r.tunnel(w, req)
		return
	}
	if req.URL.Host == "" { // not a proxy request
		http.Error(w, "ocluso: this is a proxy", http.StatusBadRequest)
		return
	}
	if !r.may(w, Name(req.URL.Host, "80")) {
		return
	}
	r.note(req.URL.Host, "80")
	out := req.Clone(req.Context())
	out.RequestURI = ""
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Connection", "Keep-Alive", "Te", "Trailer", "Upgrade"} {
		out.Header.Del(h)
	}
	resp, err := plain.RoundTrip(out)
	if err != nil {
		http.Error(w, "ocluso: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// tunnel joins the command and the host it asked for, and only passes bytes.
func (r *Recorder) tunnel(w http.ResponseWriter, req *http.Request) {
	target, err := net.DialTimeout("tcp", req.Host, 15*time.Second)
	if err != nil {
		http.Error(w, "ocluso: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		target.Close()
		http.Error(w, "ocluso: can't tunnel", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		target.Close()
		return
	}
	client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // what the command already sent after its CONNECT is in buf
		defer wg.Done()
		io.Copy(target, buf)
		if c, ok := target.(*net.TCPConn); ok {
			c.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		io.Copy(client, target)
		if c, ok := client.(*net.TCPConn); ok {
			c.CloseWrite()
		}
	}()
	wg.Wait()
	client.Close()
	target.Close()
}

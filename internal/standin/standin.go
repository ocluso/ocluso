// Package standin lets a program use an API key without ever having it.
//
// The program gets a random stand-in where the key would be, and the
// provider's base-URL variable pointing at a listener on 127.0.0.1. The
// listener swaps the stand-in for the real key and forwards the request to
// that provider's own HTTPS host, nowhere else. Both last as long as the
// command.
//
// Everything the program sends is untrusted, and so is the environment ocluso
// was started in (a repository's script can start it): neither may choose the
// host, the certificates that are trusted, or what gets logged.
package standin

import (
	"compress/gzip"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/DeeAjayi/ocluso/internal/outgoing"
	"github.com/DeeAjayi/ocluso/internal/redact"
)

// Provider is an API whose own SDKs read their address from a variable.
type Provider struct {
	Name    string   // as in the checks package
	BaseVar string   // the variable
	Older   []string // other variables that some libraries read first
	Path    string   // what the SDK expects after the host
	host    string   // the only place the key goes
	headers []string // where the SDKs put the key
	prefix  string   // some tools check how a key starts
}

// The links are where the variable is documented.
var providers = []Provider{
	// https://github.com/openai/openai-python#configuring-the-http-client
	// https://github.com/openai/openai-node/blob/master/src/client.ts
	{Name: "openai", BaseVar: "OPENAI_BASE_URL", Older: []string{"OPENAI_API_BASE"}, Path: "/v1", host: "api.openai.com", headers: []string{"Authorization"}, prefix: "sk-"},
	// https://code.claude.com/docs/en/env-vars
	// https://github.com/anthropics/anthropic-sdk-typescript/blob/main/src/client.ts
	{Name: "anthropic", BaseVar: "ANTHROPIC_BASE_URL", host: "api.anthropic.com", headers: []string{"X-Api-Key", "Authorization"}, prefix: "sk-ant-"},
	// https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md
	// https://github.com/googleapis/python-genai/blob/main/google/genai/_base_url.py
	{Name: "gemini", BaseVar: "GOOGLE_GEMINI_BASE_URL", host: "generativelanguage.googleapis.com", headers: []string{"X-Goog-Api-Key"}, prefix: "AIza"},
	// https://github.com/groq/groq-typescript/blob/main/src/client.ts
	{Name: "groq", BaseVar: "GROQ_BASE_URL", host: "api.groq.com", headers: []string{"Authorization"}, prefix: "gsk_"},
}

// Find returns the provider, or nil if it can't work with a stand-in.
func Find(name string) *Provider {
	for i := range providers {
		if providers[i].Name == name {
			return &providers[i]
		}
	}
	return nil
}

// Names lists the providers.
func Names() []string {
	var out []string
	for _, p := range providers {
		out = append(out, p.Name)
	}
	return out
}

// Usual reports whether base is the provider's normal address, so replacing
// it changes nothing for the user.
func (p *Provider) Usual(base string) bool {
	return strings.TrimRight(base, "/") == "https://"+p.host+p.Path
}

const mark = "ocluso-standin-"

// Is reports whether v is a stand-in made by ocluso.
func Is(v string) bool { return strings.Contains(v, mark) }

// Key is one real key behind a stand-in.
type Key struct{ Name, Value string }

// Options change where and how requests are forwarded.
type Options struct {
	Base    *url.URL    // the address to send to; nil: the provider itself
	CA      []byte      // extra root certificates (PEM)
	Headers http.Header // added to every request; not secret
	// Check returns what looks for keys in requests, once it is ready.
	// Nil: requests are not looked at.
	Check func() *outgoing.Checker
	Block bool // refuse a request with a key in it instead of replacing the key
	// Allow, if set, is asked about every request that carries the stand-in,
	// before it is sent, with its method and escaped path below the gateway's
	// own address. A non-empty answer refuses the request with that reason.
	Allow func(method, escPath string) string
}

// Stats counts what went through. Nothing about the content is kept.
type Stats struct {
	Requests, Errors, Found int64
	Names                   map[string]int64 // which keys were found
	Unchecked               int64            // WebSockets, which are not looked into
}

// Server forwards one provider's requests.
type Server struct {
	o    Options
	base *url.URL

	stats Stats
	p     *Provider
	keys  map[string]Key // stand-in -> key
	addr  string
	http  *http.Server
	tr    *http.Transport

	mu    sync.Mutex
	conns map[net.Conn]bool // open ones, WebSockets included
}

// Start opens the listener for keys of provider p.
func Start(p *Provider, keys []Key, o Options) (*Server, error) {
	base := o.Base
	if base == nil {
		base = p.Address()
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("can't listen on 127.0.0.1: %w", err)
	}
	tr, err := transport(o.CA)
	if err != nil {
		l.Close()
		return nil, err
	}
	s := &Server{o: o, base: base, p: p, keys: map[string]Key{}, addr: l.Addr().String(), tr: tr, conns: map[net.Conn]bool{}}
	var hide []redact.Secret
	for _, k := range keys {
		if strings.ContainsFunc(k.Value, func(r rune) bool { return r <= ' ' || r > '~' }) {
			l.Close()
			return nil, fmt.Errorf("%s can't be sent as a header; is it the right value?", k.Name)
		}
		s.keys[p.prefix+mark+rand.Text()+rand.Text()] = k
		hide = append(hide, redact.Secret{Name: k.Name, Value: k.Value})
	}
	var forms [][]byte
	for _, h := range hide {
		forms = append(forms, redact.Forms(h)...)
	}
	quiet := log.New(io.Discard, "", 0)
	proxy := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1, // streamed answers arrive word by word
		ErrorLog:      quiet,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host, r.Out.Host = "https", base.Host, base.Host
			r.Out.URL.Path, r.Out.URL.RawPath = s.upstreamPath(r.In.URL)
			r.Out.URL.RawQuery = r.In.URL.RawQuery
			for k, vs := range o.Headers {
				r.Out.Header[k] = vs
			}
			// Compressed answers would hide a key the provider repeats.
			r.Out.Header.Set("Accept-Encoding", "identity")
			r.Out.Header.Del("Sec-Websocket-Extensions")
			for _, h := range p.headers {
				v := r.In.Header.Get(h)
				r.Out.Header.Del(h)
				if k, ok := s.match(h, v); ok {
					if h == "Authorization" {
						r.Out.Header.Set(h, "Bearer "+k.Value)
					} else {
						r.Out.Header.Set(h, k.Value)
					}
				}
			}
		},
		ModifyResponse: func(r *http.Response) error {
			if r.StatusCode >= 400 {
				s.count(func(x *Stats) { x.Errors++ })
			}
			return hideKey(r, forms)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.count(func(x *Stats) { x.Errors++ })
			var refused refusal
			if errors.As(err, &refused) {
				refuse(w, http.StatusBadGateway, string(refused))
				return
			}
			why := "" // certificates are the usual trouble in companies
			var unknown x509.UnknownAuthorityError
			var host x509.HostnameError
			if errors.As(err, &unknown) || errors.As(err, &host) {
				why = ", because its certificate is not trusted on this machine (for a company certificate: ocluso edit NAME --ca-file FILE)"
			}
			w.Header().Set("X-Should-Retry", fmt.Sprint(why == "")) // a network hiccup may pass
			refuse(w, http.StatusBadGateway, "could not reach "+base.Host+why)
		},
	}
	s.http = &http.Server{Handler: s.guard(proxy), ReadHeaderTimeout: 30 * time.Second, MaxHeaderBytes: 1 << 20, ErrorLog: quiet}
	s.http.ConnState = func(c net.Conn, st http.ConnState) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if st == http.StateNew {
			s.conns[c] = true
		} else if st == http.StateClosed {
			delete(s.conns, c)
		}
	}
	// HTTP/1.1 only: there is no TLS here, and the fewer ways in the better.
	s.http.Protocols = new(http.Protocols)
	s.http.Protocols.SetHTTP1(true)
	go s.http.Serve(l)
	return s, nil
}

// BaseURL is the value for the provider's variable.
func (s *Server) BaseURL() string { return "http://" + s.addr + s.p.Path }

// Stats returns the counts so far.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.stats
	x.Names = map[string]int64{}
	for k, v := range s.stats.Names {
		x.Names[k] = v
	}
	return x
}

func (s *Server) count(f func(*Stats)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.stats)
}

// Host is where requests go.
func (s *Server) Host() string { return s.base.Host }

// Address is the provider's own API address.
func (p *Provider) Address() *url.URL { return &url.URL{Scheme: "https", Host: p.host, Path: p.Path} }

// KeyHeader is the header the provider's own SDKs put the key in.
func (p *Provider) KeyHeader() string { return p.headers[0] }

// ParseBase checks an address for requests. Only https, and nothing in it
// that could be a secret or change where it leads.
func ParseBase(s string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(s, "/"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" || dots(u.Path) ||
		strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, errors.New("the address must look like https://ai.example.com/v1, without a user name, ? or #")
	}
	return u, nil
}

func dots(path string) bool {
	for _, x := range strings.Split(strings.ReplaceAll(path, "\\", "/"), "/") {
		if x == "." || x == ".." {
			return true
		}
	}
	return false
}

// upstreamPath puts the part of the path after our own address behind the
// upstream's.
func (s *Server) upstreamPath(in *url.URL) (path, raw string) {
	esc := s.base.EscapedPath() + strings.TrimPrefix(in.EscapedPath(), s.p.Path)
	plain, err := url.PathUnescape(esc)
	if err != nil {
		return esc, ""
	}
	return plain, esc
}

// For returns the stand-in for the real key value.
func (s *Server) For(value string) string {
	for st, k := range s.keys {
		if k.Value == value {
			return st
		}
	}
	return ""
}

// Close stops the listener and every connection.
func (s *Server) Close() {
	s.http.Close()
	s.mu.Lock()
	for c := range s.conns { // http.Server forgets about WebSockets
		c.Close()
	}
	s.mu.Unlock()
	s.tr.CloseIdleConnections()
}

// match finds the key for a header that holds exactly a stand-in.
func (s *Server) match(header, v string) (Key, bool) {
	if header == "Authorization" {
		scheme, rest, ok := strings.Cut(v, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			return Key{}, false
		}
		v = rest
	}
	for st, k := range s.keys {
		if subtle.ConstantTimeCompare([]byte(st), []byte(v)) == 1 {
			return k, true
		}
	}
	return Key{}, false
}

type refusal string

func (r refusal) Error() string { return string(r) }

// refuse answers in the shape these APIs use for errors, so SDKs show it.
func refuse(w http.ResponseWriter, code int, msg string) {
	b, _ := json.Marshal(map[string]any{"error": map[string]string{"type": "ocluso", "message": "ocluso: " + msg}})
	w.Header().Set("Content-Type", "application/json")
	if w.Header().Get("X-Should-Retry") == "" {
		w.Header().Set("X-Should-Retry", "false")
	}
	w.WriteHeader(code)
	w.Write(b)
}

// guard lets only the command's own requests through. Any program, and any
// web page, can reach a port on this machine.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deny := func(msg string) {
			w.Header().Set("Connection", "close")
			refuse(w, http.StatusForbidden, msg)
		}
		// A page whose name was made to resolve to 127.0.0.1 sends that name.
		if r.Host != s.addr {
			deny("this address is only for the command it was made for")
			return
		}
		// Browsers add these to what a page sends; SDKs don't.
		if len(r.Header["Origin"]) > 0 || len(r.Header["Sec-Fetch-Site"]) > 0 {
			deny("web pages can't use this address")
			return
		}
		// TRACE would send the key back. CONNECT and full addresses are for
		// ordinary proxies, which this is not.
		if r.Method == http.MethodTrace || r.Method == http.MethodConnect || r.Method == http.MethodOptions || r.URL.Host != "" || r.URL.Scheme != "" || !strings.HasPrefix(r.URL.Path, "/") {
			deny("this kind of request is not forwarded")
			return
		}
		if u := r.Header.Get("Upgrade"); u != "" && !strings.EqualFold(u, "websocket") {
			deny("this kind of request is not forwarded")
			return
		}
		// Stay below the upstream's address: a company gateway may have more
		// behind the same name.
		rest, under := strings.CutPrefix(r.URL.EscapedPath(), s.p.Path)
		if !under || rest != "" && rest[0] != '/' {
			deny("this address is only for the command it was made for")
			return
		}
		if dots(r.URL.Path) {
			deny("this kind of request is not forwarded")
			return
		}
		found := false
		for _, h := range s.p.headers {
			vs := r.Header[h]
			if len(vs) == 0 {
				continue
			}
			if _, ok := s.match(h, vs[0]); !ok || len(vs) > 1 {
				deny("the " + h + " header does not hold the stand-in key of this run. Use only the key ocluso gave this command, and only while it runs")
				return
			}
			found = true
		}
		if !found {
			deny("the request has no key. Send the one ocluso gave this command in the " + s.p.headers[0] + " header")
			return
		}
		s.count(func(x *Stats) { x.Requests++ })
		if s.o.Allow != nil {
			if rest == "" {
				rest = "/"
			}
			if why := s.o.Allow(r.Method, rest); why != "" {
				s.count(func(x *Stats) { x.Errors++ })
				deny(why)
				return
			}
		}
		if s.o.Check != nil && !s.check(w, r) {
			s.count(func(x *Stats) { x.Errors++ })
			return
		}
		// The provider may answer, or refuse, before it has read everything.
		http.NewResponseController(w).EnableFullDuplex()
		next.ServeHTTP(w, r)
	})
}

// hideKey masks the real key in an answer, should the provider repeat it. The
// mask is as long as the key, so lengths and WebSocket frames stay right.
func hideKey(r *http.Response, forms [][]byte) error {
	r.Header.Del("Alt-Svc") // would lead the SDK to another address
	for _, vs := range r.Header {
		for i := range vs {
			vs[i] = string(mask([]byte(vs[i]), forms))
		}
	}
	if r.StatusCode == http.StatusSwitchingProtocols {
		rw, ok := r.Body.(io.ReadWriteCloser)
		if !ok {
			return refusal("the provider's answer could not be forwarded")
		}
		r.Body = struct {
			io.Reader
			io.Writer
			io.Closer
		}{newMasker(rw, forms), rw, rw}
		return nil
	}
	body := r.Body
	src := io.Reader(body)
	switch enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))); enc {
	case "", "identity":
	case "gzip":
		if r.Request.Method == http.MethodHead || r.StatusCode == http.StatusNoContent || r.StatusCode == http.StatusNotModified {
			return nil
		}
		z, err := gzip.NewReader(body)
		if err != nil {
			return refusal("the provider's answer could not be read")
		}
		src = z
		r.Header.Del("Content-Encoding")
		r.Header.Del("Content-Length")
		r.ContentLength = -1
	default:
		return refusal("the provider's answer is compressed in a way ocluso can't check")
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{atEnd{newMasker(src, forms), func() {
		for _, vs := range r.Trailer { // known only now
			for i := range vs {
				vs[i] = string(mask([]byte(vs[i]), forms))
			}
		}
	}}, body}
	return nil
}

// atEnd calls done when the reader is finished.
type atEnd struct {
	io.Reader
	done func()
}

func (a atEnd) Read(p []byte) (int, error) {
	n, err := a.Reader.Read(p)
	if err != nil {
		a.done()
	}
	return n, err
}

// ProxyVars returns the NO_PROXY variables a child needs so that its requests
// to the listener don't go through the HTTP proxy set in env.
func ProxyVars(env func(string) string) map[string]string {
	if env("HTTP_PROXY")+env("http_proxy")+env("ALL_PROXY")+env("all_proxy") == "" {
		return nil
	}
	list := []string{}
	for _, v := range []string{env("no_proxy"), env("NO_PROXY")} {
		for _, x := range strings.Split(v, ",") {
			if x = strings.TrimSpace(x); x != "" {
				list = append(list, x)
			}
		}
	}
	for _, x := range list {
		if x == "*" {
			return nil
		}
	}
	v := strings.Join(append(list, "127.0.0.1"), ",")
	return map[string]string{"NO_PROXY": v, "no_proxy": v}
}

// upstreamProxy is the proxy for the way out. A proxy only sees the encrypted
// connection, so the environment may choose it.
func upstreamProxy(r *http.Request) (*url.URL, error) {
	if testProxyOff {
		return nil, nil
	}
	return http.ProxyFromEnvironment(r)
}

// HideKey masks the forms of a key (redact.Forms) in an answer, headers and
// body, as the listener does: for another gateway that forwards with a key.
func HideKey(r *http.Response, forms [][]byte) error { return hideKey(r, forms) }

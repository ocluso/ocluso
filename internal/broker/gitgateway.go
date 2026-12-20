package broker

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

func quietLog() *log.Logger { return log.New(io.Discard, "", 0) }

// gitGateway is a loopback reverse proxy for git-over-HTTPS. git is pointed at
// it with `url.<base>.insteadOf https://<host>/`; the gateway attaches HTTP
// Basic auth with the real token and forwards to the one allowlisted host over
// verified TLS. The token never reaches the git process.
//
// Any program on this machine can connect to a loopback port, so the address
// git is given starts with a random path only the caller was told, and only
// git's own requests are forwarded (see gitRequest): the token can clone,
// fetch and push, but is not a general pass to everything else the host
// serves. The gateway closes when the caller disconnects.
type gitGateway struct {
	srv    *http.Server
	tr     *http.Transport
	addr   string
	prefix string // "/<random>", the first part of every path
	reqs   atomic.Int64
	errs   atomic.Int64
	allow  func(method, escPath string) string
}

// startGitGateway opens the listener. base is the upstream (https://host in
// production) and tr its transport (standin.Transport in production, an
// httptest client in tests), so the host pinning and TLS policy live in one
// place and the gateway stays testable.
//
// allow, if set, is asked about every git request with the method it counts
// as (gitMethod) and its escaped path below the gateway's prefix; a non-empty
// answer refuses it.
func startGitGateway(gitUser, token string, base *url.URL, tr *http.Transport, allow func(method, escPath string) string) (*gitGateway, error) {
	if strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, errors.New("token can't be sent as an HTTP header")
	}
	if strings.ContainsFunc(gitUser, func(r rune) bool { return r <= ' ' || r > '~' || r == ':' }) {
		return nil, errors.New("the git user name can't be sent as an HTTP header")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	g := &gitGateway{addr: l.Addr().String(), tr: tr, prefix: "/" + rand.Text() + rand.Text(), allow: allow}
	cred := "Basic " + base64.StdEncoding.EncodeToString([]byte(gitUser+":"+token))
	basePath := strings.TrimRight(base.EscapedPath(), "/")
	proxy := &httputil.ReverseProxy{
		Transport: tr,
		ErrorLog:  quietLog(),
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host, r.Out.Host = base.Scheme, base.Host, base.Host
			esc := basePath + strings.TrimPrefix(r.In.URL.EscapedPath(), g.prefix)
			if plain, err := url.PathUnescape(esc); err == nil {
				r.Out.URL.Path, r.Out.URL.RawPath = plain, esc
			} else {
				r.Out.URL.Path, r.Out.URL.RawPath = esc, ""
			}
			r.Out.Header.Set("Authorization", cred)
			r.Out.Header.Set("Accept-Encoding", "identity")
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode >= 400 {
				g.errs.Add(1)
			}
			g.keepHere(resp, base, basePath)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			g.errs.Add(1)
			http.Error(w, "ocluso: could not reach "+base.Host, http.StatusBadGateway)
		},
	}
	g.srv = &http.Server{Handler: g.guard(proxy), ReadHeaderTimeout: 30 * time.Second, MaxHeaderBytes: 1 << 20, ErrorLog: quietLog()}
	g.srv.Protocols = new(http.Protocols)
	g.srv.Protocols.SetHTTP1(true)
	go g.srv.Serve(l)
	return g, nil
}

// keepHere points a redirect to the upstream itself (a renamed repository)
// back at the gateway. git would otherwise follow it to the real host, where
// it has no credential. A redirect anywhere else is passed on as it is: git
// follows it without the token.
func (g *gitGateway) keepHere(resp *http.Response, base *url.URL, basePath string) {
	loc := resp.Header.Get("Location")
	if loc == "" {
		return
	}
	u, err := url.Parse(loc)
	if err != nil || u.Scheme != base.Scheme || !strings.EqualFold(u.Host, base.Host) || !strings.HasPrefix(u.EscapedPath(), basePath+"/") {
		return
	}
	esc := g.prefix + strings.TrimPrefix(u.EscapedPath(), basePath)
	plain, err := url.PathUnescape(esc)
	if err != nil {
		return
	}
	u.Scheme, u.Host, u.Path, u.RawPath = "http", g.addr, plain, esc
	resp.Header.Set("Location", u.String())
}

// guard lets only a local git client that was given this gateway's address
// through: not a browser, not a proxy-style request, not another program that
// found the port, and nothing but git's own requests.
func (g *gitGateway) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deny := func(msg string) {
			w.Header().Set("Connection", "close")
			http.Error(w, "ocluso: "+msg, http.StatusForbidden)
		}
		esc := r.URL.EscapedPath()
		n := len(g.prefix)
		if r.Host != g.addr || len(r.Header["Origin"]) > 0 || len(r.Header["Sec-Fetch-Site"]) > 0 ||
			r.URL.Host != "" || r.URL.Scheme != "" ||
			len(esc) <= n || esc[n] != '/' || subtle.ConstantTimeCompare([]byte(esc[:n]), []byte(g.prefix)) != 1 {
			deny("this address is only for the git command it was made for")
			return
		}
		path, err := url.PathUnescape(esc[n:])
		if err != nil || !gitRequest(r.Method, path, r.URL.Query().Get("service")) {
			deny("only git's own requests (clone, fetch, push, LFS) are forwarded here")
			return
		}
		g.reqs.Add(1)
		if g.allow != nil {
			m, err := gitMethod(r, path)
			why := ""
			if err != nil {
				why = err.Error()
			} else {
				why = g.allow(m, esc[n:])
			}
			if why != "" {
				g.errs.Add(1)
				deny(why)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// maxLFSBatch is how much of an LFS batch request is read to see what it asks.
const maxLFSBatch = 1 << 20

// gitMethod is the method a git request counts as for a policy's "methods":
// GET for what only reads (ref listing and fetch for upload-pack, an LFS
// download), POST for what writes (anything for receive-pack, an LFS upload,
// lock or verify). git fetches with POST, so the request's own method would
// make "methods": ["GET"] stop every clone rather than every push.
func gitMethod(r *http.Request, path string) (string, error) {
	switch {
	case strings.HasSuffix(path, "/info/refs"):
		if r.URL.Query().Get("service") == "git-receive-pack" {
			return http.MethodPost, nil
		}
		return http.MethodGet, nil
	case strings.HasSuffix(path, "/git-upload-pack"):
		return http.MethodGet, nil
	case strings.HasSuffix(path, "/git-receive-pack"):
		return http.MethodPost, nil
	case strings.HasSuffix(path, "/info/lfs/objects/batch") && r.Method == http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(r.Body, maxLFSBatch+1))
		r.Body.Close()
		if err != nil || len(body) > maxLFSBatch {
			return "", errors.New("the LFS request could not be read to check it against the broker policy")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var batch struct {
			Operation string `json:"operation"`
		}
		if json.Unmarshal(body, &batch) != nil {
			return "", errors.New("the LFS request is not one the broker can read")
		}
		if batch.Operation == "download" {
			return http.MethodGet, nil
		}
		return http.MethodPost, nil
	}
	return r.Method, nil
}

// gitRequest reports whether a request is one git's smart-HTTP protocol or
// Git LFS makes. Everything else a host serves under the same name (its REST
// API, its web pages) is not what a git token was allowed here for.
func gitRequest(method, path, service string) bool {
	for _, seg := range strings.Split(strings.ReplaceAll(path, "\\", "/"), "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	switch {
	case strings.HasSuffix(path, "/info/refs"):
		return method == http.MethodGet && (service == "git-upload-pack" || service == "git-receive-pack")
	case strings.HasSuffix(path, "/git-upload-pack"), strings.HasSuffix(path, "/git-receive-pack"):
		return method == http.MethodPost
	case strings.Contains(path, "/info/lfs/"):
		return method == http.MethodGet || method == http.MethodPost
	}
	return false
}

func (g *gitGateway) baseURL() string { return "http://" + g.addr + g.prefix + "/" }

func (g *gitGateway) close() {
	g.srv.Close()
	g.tr.CloseIdleConnections()
}

func (g *gitGateway) stats() (reqs, errs, red int64) { return g.reqs.Load(), g.errs.Load(), 0 }

package broker

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/standin"
)

// ghGateway serves gh's own API traffic on a unix socket. gh's setting
// http_unix_socket makes it send every request, for every host, as plain HTTP
// down that socket (RULES.md phase 0, A and D): no certificate to trust, and
// the socket tells who is calling, which a loopback port can't.
//
// Each request is routed by its Host:
//   - a host the token's policy allows gets the real key in place of the
//     stand-in gh sends, after the policy's methods and paths are checked;
//   - one of GitHub's download hosts (where gh is redirected for release
//     assets and archives) is forwarded without any key;
//   - anything else is refused.
//
// Upstream it is verified TLS to that host, as for the other gateways.
type ghGateway struct {
	srv  *http.Server
	tr   *http.Transport
	ln   net.Listener
	path string
	reqs atomic.Int64
	errs atomic.Int64
}

// ghBareHosts are GitHub's hosts that gh follows redirects to for downloads.
// They are reached without a key: gh drops it on a redirect to another host,
// and the gateway would not add it.
var ghBareHosts = map[string]bool{
	"objects.githubusercontent.com": true, "release-assets.githubusercontent.com": true,
	"github-releases.githubusercontent.com": true, "codeload.github.com": true,
	"media.githubusercontent.com": true, "avatars.githubusercontent.com": true,
}

// ghOptions are what tests change: where a host is reached, and how.
type ghOptions struct {
	owner    int                        // the uid allowed to connect
	mode     os.FileMode                // of the socket
	upstream func(host string) *url.URL // nil: https://host
	tr       *http.Transport            // nil: standin.Transport
	allow    func(method, path string) string
}

// startGHGateway opens a socket in dir for token's value under policy tp. The
// caller gives gh standIn as its token; it is worth nothing without the socket.
func startGHGateway(dir string, tp TokenPolicy, value, standIn string, o ghOptions) (*ghGateway, error) {
	if strings.ContainsFunc(value, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, errors.New("token can't be sent as an HTTP header")
	}
	tr := o.tr
	if tr == nil {
		var err error
		if tr, err = standin.Transport(nil); err != nil {
			return nil, err
		}
	}
	upstream := o.upstream
	if upstream == nil {
		upstream = func(host string) *url.URL { return &url.URL{Scheme: "https", Host: host} }
	}
	path := filepath.Join(dir, "gh-"+rand.Text()+".sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, o.mode); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, err
	}
	g := &ghGateway{tr: tr, ln: ln, path: path}
	forms := redact.Forms(redact.Secret{Name: "key", Value: value})

	type route struct {
		host string
		key  bool
	}
	type routeKey struct{}
	proxy := &httputil.ReverseProxy{
		Transport: tr,
		ErrorLog:  quietLog(),
		Rewrite: func(r *httputil.ProxyRequest) {
			rt := r.In.Context().Value(routeKey{}).(route)
			up := upstream(rt.host)
			r.Out.URL.Scheme, r.Out.URL.Host, r.Out.Host = up.Scheme, up.Host, rt.host
			r.Out.Header.Set("Accept-Encoding", "identity") // a key repeated in a compressed answer would go unseen
			r.Out.Header.Del("Authorization")
			if rt.key {
				scheme, _, _ := strings.Cut(r.In.Header.Get("Authorization"), " ")
				r.Out.Header.Set("Authorization", scheme+" "+value)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode >= 400 {
				g.errs.Add(1)
			}
			return standin.HideKey(resp, forms)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			g.errs.Add(1)
			http.Error(w, "ocluso: could not reach "+r.Host, http.StatusBadGateway)
		},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deny := func(msg string) {
			g.errs.Add(1)
			w.Header().Set("Connection", "close")
			http.Error(w, "ocluso: "+msg, http.StatusForbidden)
		}
		g.reqs.Add(1)
		host, err := cleanHost(r.Host)
		if err != nil || r.URL.Host != "" || r.URL.Scheme != "" || r.Method == http.MethodConnect || r.Method == http.MethodTrace || dots(r.URL.Path) {
			deny("this kind of request is not forwarded")
			return
		}
		auth := r.Header.Get("Authorization")
		rt := route{host: host}
		switch {
		case hostAllowed(tp, host):
			_, given, _ := strings.Cut(auth, " ")
			if len(r.Header["Authorization"]) != 1 || subtle.ConstantTimeCompare([]byte(given), []byte(standIn)) != 1 {
				deny("the request does not carry the stand-in ocluso gave this command")
				return
			}
			if o.allow != nil {
				if why := o.allow(r.Method, r.URL.EscapedPath()); why != "" {
					deny(why)
					return
				}
			}
			rt.key = true
		case ghBareHosts[host] && auth == "":
		default:
			deny(fmt.Sprintf("the broker does not forward requests for %s with this key", host))
			return
		}
		next := r.WithContext(context.WithValue(r.Context(), routeKey{}, rt))
		proxy.ServeHTTP(w, next)
	})
	g.srv = &http.Server{Handler: handler, ReadHeaderTimeout: 30 * time.Second, MaxHeaderBytes: 1 << 20, ErrorLog: quietLog()}
	g.srv.Protocols = new(http.Protocols)
	g.srv.Protocols.SetHTTP1(true)
	go g.srv.Serve(ownerOnly{ln, o.owner})
	return g, nil
}

// hostAllowed reports whether tp's allowlist names host.
func hostAllowed(tp TokenPolicy, host string) bool {
	for _, pat := range tp.Hosts {
		if hostMatch(pat, host) {
			return true
		}
	}
	return false
}

func dots(path string) bool {
	for _, x := range strings.Split(strings.ReplaceAll(path, "\\", "/"), "/") {
		if x == "." || x == ".." {
			return true
		}
	}
	return false
}

// ownerOnly drops connections from any uid but owner's before a byte is read.
type ownerOnly struct {
	net.Listener
	owner int
}

func (l ownerOnly) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := c.(*net.UnixConn)
		if !ok {
			c.Close()
			continue
		}
		if _, uid, err := agent.Peer(uc); err != nil || uid != l.owner {
			c.Close()
			continue
		}
		return c, nil
	}
}

func (g *ghGateway) close() {
	g.srv.Close()
	os.Remove(g.path)
	g.tr.CloseIdleConnections()
}

func (g *ghGateway) stats() (int64, int64, int64) { return g.reqs.Load(), g.errs.Load(), 0 }

package standin

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/outgoing"
	"github.com/DeeAjayi/ocluso/internal/redact"
)

const stored = "corp-7Kq2mZ9xW4vB8nR3tY6u"

func with(t *testing.T, o Options) {
	testOptions = o
	t.Cleanup(func() { testOptions = Options{} })
}

func checking(block bool) Options {
	c := outgoing.New([]redact.Secret{{Name: "DB", Value: stored}})
	return Options{Check: func() *outgoing.Checker { return c }, Block: block}
}

func zipped(s string) string {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	io.WriteString(z, s)
	z.Close()
	return b.String()
}

func TestCompanyAddress(t *testing.T) {
	var got []string
	var h http.Header
	base, err := ParseBase("https://api.openai.com/team a/openai/v1/")
	if err == nil {
		t.Fatal("a space in the address")
	}
	if base, err = ParseBase("https://api.openai.com/team/openai/v1/"); err != nil {
		t.Fatal(err)
	}
	with(t, Options{Base: base, Headers: http.Header{"X-Team": {"ml"}}})
	s, st := start(t, "openai", func(_ http.ResponseWriter, r *http.Request) { got, h = append(got, r.RequestURI), r.Header })
	for _, p := range []string{"/v1/chat/completions", "/v1/models/a%2Fb?x=1", "/v1"} {
		if r, b := call(t, s, "GET", p, "", "Authorization", "Bearer "+st, "X-Team", "mine"); r.StatusCode != 200 {
			t.Error(p, r.StatusCode, b)
		}
	}
	if strings.Join(got, " ") != "/team/openai/v1/chat/completions /team/openai/v1/models/a%2Fb?x=1 /team/openai/v1" || strings.Join(h["X-Team"], ",") != "ml" {
		t.Error(got, h)
	}
	got = nil
	for _, p := range []string{"/v1/../../admin", "/v1/%2e%2e/%2e%2e/admin", "/v1/..%2f..%2fadmin", "/v1/..%5c..%5cadmin", "/v2/x", "/v1x", "/"} {
		if r, _ := call(t, s, "GET", p, "", "Authorization", "Bearer "+st); r.StatusCode != 403 {
			t.Error(p, r.StatusCode)
		}
	}
	if len(got) > 0 {
		t.Error("the gateway saw", got)
	}
}

func TestAddresses(t *testing.T) {
	for _, s := range []string{"", "ai.example.com", "http://ai.example.com", "https://", "https://u:p@ai.example.com", "https://ai.example.com?key=x", "https://ai.example.com/#x", "https://ai.example.com/a/../b", "https://ai.example.com/%2e", "https://ai.ex\nample.com", "file:///x"} {
		if u, err := ParseBase(s); err == nil {
			t.Errorf("%q -> %v", s, u)
		}
	}
	if u, err := ParseBase("https://ai.example.com:8443/v1/"); err != nil || u.String() != "https://ai.example.com:8443/v1" {
		t.Error(u, err)
	}
}

func TestKeysAreTakenOut(t *testing.T) {
	var body, enc string
	var h http.Header
	var length int64
	with(t, checking(false))
	s, st := start(t, "openai", func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body, enc, length, h = string(b), r.Header.Get("Content-Encoding"), r.ContentLength, r.Header
	})
	auth := []string{"Authorization", "Bearer " + st}
	doc := `{"messages":[{"content":"my db: ` + stored + `"}], "n" : 1}`
	clean := `{"messages":[{"content":"my db: [REDACTED:DB]"}], "n" : 1}`
	for name, c := range map[string]struct {
		in, want string
		head     []string
	}{
		"json":      {doc, clean, []string{"Content-Type", "application/json"}},
		"no type":   {doc, clean, nil},
		"gzip":      {zipped(doc), clean, []string{"Content-Type", "application/json", "Content-Encoding", "gzip"}},
		"clean":     {`{"a":  1}`, `{"a":  1}`, []string{"Content-Type", "application/json; charset=utf-8"}},
		"multipart": {"--b\r\n\r\n" + stored + "\r\n--b--", "--b\r\n\r\n" + strings.Repeat("*", len(stored)) + "\r\n--b--", []string{"Content-Type", "multipart/form-data; boundary=b"}},
		"broken":    {`{"a":"` + stored, `{"a":"` + strings.Repeat("*", len(stored)), []string{"Content-Type", "application/json"}},
	} {
		r, out := call(t, s, "POST", "/v1/x", c.in, append(c.head, auth...)...)
		if r.StatusCode != 200 || body != c.want || enc != "" || length != int64(len(c.want)) {
			t.Errorf("%s: %d %s: %q %q %d", name, r.StatusCode, out, body, enc, length)
		}
	}
	call(t, s, "GET", "/v1/x", "", append([]string{"X-Note", "a " + stored}, auth...)...)
	if h.Get("X-Note") != "a [REDACTED:DB]" || h.Get("Authorization") != "Bearer "+real {
		t.Error("headers")
	}
	x := s.Stats()
	if x.Requests != 7 || x.Found != 6 || x.Names["DB"] != 6 || x.Errors != 0 {
		t.Errorf("%+v", x)
	}
	body = "untouched"
	for name, c := range map[string][]string{"address": {"/v1/x?q=" + stored}, "encoded address": {"/v1/x?q=%63" + stored[1:]}, "zstd": {"/v1/x", "Content-Encoding", "zstd"}, "two": {"/v1/x", "Content-Encoding", "gzip, gzip"}} {
		r, out := call(t, s, "POST", c[0], "{}", append(c[1:], auth...)...)
		if r.StatusCode < 400 || strings.Contains(out, stored) || body != "untouched" {
			t.Errorf("%s: %d %s", name, r.StatusCode, out)
		}
	}
}

func TestKeysAreBlocked(t *testing.T) {
	reached := false
	with(t, checking(true))
	s, st := start(t, "openai", func(http.ResponseWriter, *http.Request) { reached = true })
	for name, c := range map[string][]string{"body": {"x " + stored}, "header": {"", "X-A", stored}, "websocket": {"", "Connection", "Upgrade", "Upgrade", "websocket"}} {
		r, out := call(t, s, "POST", "/v1/x", c[0], append(c[1:], "Authorization", "Bearer "+st)...)
		if r.StatusCode != 400 || reached || strings.Contains(out, stored) || !json.Valid([]byte(out)) {
			t.Errorf("%s: %d %s", name, r.StatusCode, out)
		}
	}
	if r, _ := call(t, s, "POST", "/v1/x", "fine", "Authorization", "Bearer "+st); r.StatusCode != 200 {
		t.Error(r.StatusCode)
	}
}

func TestLargeRequests(t *testing.T) {
	j, o := maxJSON, maxOther
	maxJSON, maxOther = 1<<20, 1<<20
	t.Cleanup(func() { maxJSON, maxOther = j, o })
	var got []byte
	for _, block := range []bool{false, true} {
		t.Run(fmt.Sprint(block), func(t *testing.T) {
			with(t, checking(block))
			s, st := start(t, "openai", func(_ http.ResponseWriter, r *http.Request) { got, _ = io.ReadAll(r.Body) })
			big := strings.Repeat("0123456789abcdef", 200_000) // 3 MB
			big = big[:1<<20-7] + stored + big + stored
			r, _ := call(t, s, "POST", "/v1/files", big, "Content-Type", "application/octet-stream", "Authorization", "Bearer "+st)
			if block && r.StatusCode != 413 || !block && (r.StatusCode != 200 || len(got) != len(big) || bytes.Contains(got, []byte(stored)) || s.Stats().Found == 0) {
				t.Error("upload", r.StatusCode, len(got), s.Stats())
			}
			for _, b := range []string{`"` + big + `"`, zipped(`"` + big + `"`)} { // the second is a small file that unpacks to a large one
				enc := "identity"
				if b[0] != '"' {
					enc = "gzip"
				}
				if r, _ := call(t, s, "POST", "/v1/x", b, "Content-Type", "application/json", "Content-Encoding", enc, "Authorization", "Bearer "+st); r.StatusCode != 413 {
					t.Error("JSON", enc, r.StatusCode)
				}
			}
		})
	}
}

// A Claude login of the program's own is not passed on, whatever comes with it.
func TestOwnLoginIsRefused(t *testing.T) {
	reached := false
	s, st := start(t, "anthropic", func(http.ResponseWriter, *http.Request) { reached = true })
	own := "Bearer sk-ant-" + "oat01-" + strings.Repeat("aB3dE5fG7h", 9)
	for _, h := range [][]string{{"Authorization", own}, {"Authorization", own, "X-Api-Key", st}} {
		if r, b := call(t, s, "POST", "/v1/messages", "{}", append(h, "Anthropic-Beta", "oauth-1")...); r.StatusCode != 403 || reached || strings.Contains(b, own) {
			t.Error(r.StatusCode, b)
		}
	}
}

func TestErrorsPassThrough(t *testing.T) {
	s, st := start(t, "openai", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(429)
		io.WriteString(w, `{"error":{"message":"slow down"}}`)
	})
	r, b := call(t, s, "POST", "/v1/x", "{}", "Authorization", "Bearer "+st)
	if r.StatusCode != 429 || r.Header.Get("Retry-After") != "7" || b != `{"error":{"message":"slow down"}}` || s.Stats().Errors != 1 {
		t.Error(r.StatusCode, r.Header, b)
	}
}

// The network is down: SDKs may try again. A certificate problem stays.
func TestUnreachable(t *testing.T) {
	_, other, _ := cert(t, "x")
	s2, st2 := start(t, "openai", func(http.ResponseWriter, *http.Request) {})
	s2.tr.TLSClientConfig.RootCAs = other
	r, b := call(t, s2, "GET", "/v1/x", "", "Authorization", "Bearer "+st2)
	if r.StatusCode != 502 || r.Header.Get("X-Should-Retry") != "false" || !strings.Contains(b, "--ca-file") {
		t.Error(r.StatusCode, r.Header, b)
	}
	testUpstream = func() (string, *x509.CertPool) { return "127.0.0.1:1", other }
	s3, err := Start(Find("openai"), []Key{{"K", real}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s3.Close()
	r, b = call(t, s3, "GET", "/v1/x", "", "Authorization", "Bearer "+s3.For(real))
	if r.StatusCode != 502 || r.Header.Get("X-Should-Retry") != "true" || strings.Contains(b, real) {
		t.Error(r.StatusCode, r.Header, b)
	}
}

func TestExtraCertificates(t *testing.T) {
	_, _, file := cert(t, "api.openai.com")
	if tr, err := transport(file); err != nil || tr.TLSClientConfig.RootCAs == nil {
		t.Error(err)
	}
	if _, err := transport([]byte("nothing")); err == nil {
		t.Error("a file without a certificate")
	}
	// Trusted because of the file, and only then.
	c, _, pemFile := cert(t, "localhost")
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{c}}
	up.StartTLS()
	defer up.Close()
	for _, ca := range [][]byte{nil, pemFile} {
		tr, err := transport(ca)
		if err != nil {
			t.Skip(err) // no system certificates here
		}
		_, port, _ := strings.Cut(up.Listener.Addr().String(), ":")
		_, err = tr.RoundTrip(httptest.NewRequest("GET", "https://localhost:"+port, nil))
		if (err == nil) != (ca != nil) {
			t.Error(ca != nil, err)
		}
	}
}

func TestManyStreamsAtOnce(t *testing.T) {
	const n = 100
	var gone atomic.Int32
	all := make(chan struct{})
	var in atomic.Int32
	with(t, checking(false))
	s, st := start(t, "openai", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Write(b)
		w.(http.Flusher).Flush()
		if in.Add(1) == n {
			close(all) // every stream is open at the same time
		}
		<-all
		if strings.HasPrefix(string(b), "leave") {
			<-r.Context().Done()
			gone.Add(1)
			return
		}
		for range 20 {
			time.Sleep(5 * time.Millisecond)
			fmt.Fprint(w, ".")
			w.(http.Flusher).Flush()
		}
	})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			text := fmt.Sprintf("stay %d", i)
			if i%10 == 0 {
				text = fmt.Sprintf("leave %d", i)
			}
			req, _ := http.NewRequestWithContext(ctx, "POST", s.BaseURL()+"/x", strings.NewReader(text))
			req.Header.Set("Authorization", "Bearer "+st)
			r, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer r.Body.Close()
			if i%10 == 0 { // the program gives up: the provider must notice
				<-all
				return
			}
			b, err := io.ReadAll(r.Body)
			if err != nil || string(b) != text+strings.Repeat(".", 20) {
				t.Errorf("%q %v", b, err)
			}
		}()
	}
	wg.Wait()
	for range 100 {
		if gone.Load() == n/10 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("the provider kept working for programs that left:", gone.Load())
}

func TestAllowIsAskedAboutEveryRequest(t *testing.T) {
	var asked []string
	with(t, Options{Allow: func(method, path string) string {
		asked = append(asked, method+" "+path)
		if method != "GET" {
			return "only GET here"
		}
		return ""
	}})
	var seen []string
	s, st := start(t, "openai", func(_ http.ResponseWriter, r *http.Request) { seen = append(seen, r.Method+" "+r.URL.EscapedPath()) })
	if r, b := call(t, s, "GET", "/v1/models/a%2Fb", "", "Authorization", "Bearer "+st); r.StatusCode != 200 {
		t.Fatal(r.StatusCode, b)
	}
	r, b := call(t, s, "DELETE", "/v1/models/x", "", "Authorization", "Bearer "+st)
	if r.StatusCode != http.StatusForbidden || !strings.Contains(b, "only GET here") {
		t.Errorf("DELETE: %d %s", r.StatusCode, b)
	}
	// Strangers are turned away before the policy is asked.
	if r, _ := call(t, s, "GET", "/v1/models", "", "Authorization", "Bearer sk-not-it"); r.StatusCode != http.StatusForbidden {
		t.Errorf("no stand-in: %d", r.StatusCode)
	}
	if strings.Join(asked, ",") != "GET /models/a%2Fb,DELETE /models/x" {
		t.Errorf("asked %v; want the method and the escaped path below the address", asked)
	}
	if len(seen) != 1 || seen[0] != "GET /v1/models/a%2Fb" {
		t.Errorf("upstream saw %v", seen)
	}
	if st := s.Stats(); st.Requests != 2 || st.Errors != 1 {
		t.Errorf("stats %+v", st)
	}
}

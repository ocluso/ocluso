//go:build logtools

package shiplog

// The log products themselves, in Docker: make logtools-test. Lines go
// through the same code as in ocluso, over HTTPS, and are read back with the
// product's own search. Products that can't run here, such as Datadog, are
// skipped.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
)

const (
	lokiAt    = "http://127.0.0.1:13100"
	elasticAt = "http://127.0.0.1:19200"
	otelAt    = "http://127.0.0.1:14318"
	otelFile  = "http://127.0.0.1:14319/logs.json"
	splunkHEC = "http://127.0.0.1:18088"
	splunkAPI = "https://127.0.0.1:18089"
	password  = "logtools-only"
	hecToken  = "00000000-0000-4000-8000-0000000c1050"
)

// front puts HTTPS before a product, as it would be in real life, and
// returns the address for ocluso and the certificate to trust.
func front(t *testing.T, backend string) (host string, ca []byte) {
	t.Helper()
	u, _ := url.Parse(backend)
	s := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(u))
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "https://"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

func destFor(t *testing.T, kind, backend, path, token string) *Dest {
	t.Helper()
	host, ca := front(t, backend)
	u, err := ParseDest(kind + "+https://" + host + path)
	if err != nil {
		t.Fatal(err)
	}
	return &Dest{URL: u, Level: "trace", Token: token, CA: ca}
}

// traced is a line of level trace, as a company would collect it. One is
// from a laptop that was off for three days.
func traced(i int) Record {
	r := Record{Time: time.Now().UTC(), Event: "access", Actor: "claude-code", Via: "shim", Tokens: []string{"GITHUB_TOKEN"}, Program: "gh", Cwd: "/Users/jane/shop",
		ID: fmt.Sprintf("use%06d", i), User: "jane", Host: "Janes-MacBook", Session: "0b7f9c9e-3a55-4b7e-9a51-6f1f0d6f2f11", To: "github:acme/shop",
		Keys: []audit.Key{{Name: "GITHUB_TOKEN", Provider: "github", Print: "sha256:ZYBtpvP9xoXsjZE6F0GavU0bTMvcif9eeBnFEfc3C7w="}}}
	if i == 0 {
		r.Time = r.Time.Add(-72 * time.Hour)
	}
	return r
}

// ship queues the records and sends them as ocluso's sender does. It
// returns the device id.
func ship(t *testing.T, d *Dest, rs ...Record) (string, Info) {
	t.Helper()
	q := Queue{filepath.Join(t.TempDir(), "ship")}
	for _, r := range rs {
		if err := q.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	err := q.Run(ctx, func() (*Dest, error) { return d, nil }, func(bool) Record { return Record{Version: "logtools"} }, 0)
	x, _ := q.Info()
	if err != nil {
		t.Fatalf("not sent: %v (%+v)", err, x)
	}
	if x.Backlog != 0 {
		t.Fatalf("still waiting: %+v", x)
	}
	return x.Device, x
}

// eventually asks until got returns want lines, or a minute is over.
func eventually(t *testing.T, want int, got func() []Record) []Record {
	t.Helper()
	var rs []Record
	for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(time.Second) {
		if rs = got(); len(rs) >= want {
			return rs
		}
	}
	var seqs []int64
	for _, r := range rs {
		seqs = append(seqs, r.Seq)
	}
	t.Fatalf("%d of %d lines arrived: %v", len(rs), want, seqs)
	return nil
}

// complete checks that every number from 1 to n came once, except skip.
func complete(t *testing.T, rs []Record, device string, n int64, skip ...int64) {
	t.Helper()
	seen := map[int64]int{}
	for _, r := range rs {
		if r.Device == device {
			seen[r.Seq]++
		}
	}
	for i := int64(1); i <= n; i++ {
		want := 1
		for _, s := range skip {
			if s == i {
				want = 0
			}
		}
		if seen[i] != want {
			t.Errorf("line %d arrived %d times, want %d", i, seen[i], want)
		}
	}
	for _, r := range rs {
		if r.Device == device && r.Event == "access" && (r.User != "jane" || r.Session == "" || len(r.Keys) != 1 || r.Keys[0].Print == "") {
			t.Errorf("fields missing: %+v", r)
		}
	}
}

func call(t *testing.T, method, u, user string, body any, out any) int {
	t.Helper()
	var b io.Reader
	switch x := body.(type) {
	case nil:
	case string:
		b = strings.NewReader(x)
	default:
		j, _ := json.Marshal(x)
		b = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, u, b)
	if _, isForm := body.(string); isForm {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, password)
	}
	// Only here, for the products' own management ports on this machine.
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	r, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, u, err)
	}
	defer r.Body.Close()
	raw, _ := io.ReadAll(r.Body)
	if out != nil {
		if p, ok := out.(*[]byte); ok {
			*p = raw
		} else if err := json.Unmarshal(raw, out); err != nil && r.StatusCode/100 == 2 {
			t.Fatalf("%s %s: %v in %.300s", method, u, err, raw)
		}
	}
	return r.StatusCode
}

func up(t *testing.T, u string) {
	t.Helper()
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if r, err := c.Get(u); err == nil {
		r.Body.Close()
		return
	}
	t.Skipf("%s is not running: make logtools-test", u)
}

func TestLogtoolsLoki(t *testing.T) {
	up(t, lokiAt+"/ready")
	d := destFor(t, "loki", lokiAt, "", "") // Loki itself has no sign-in
	var rs []Record
	for i := range 20 {
		rs = append(rs, traced(i))
	}
	// Longer than Loki takes (256 KB): it refuses this line, not the others.
	big := traced(99)
	big.Tokens = []string{strings.Repeat("A", 300<<10)}
	rs = append(rs[:10], append([]Record{big}, rs[10:]...)...)
	device, _ := ship(t, d, rs...)
	read := func() []Record {
		var x struct {
			Data struct {
				Result []struct{ Values [][2]string }
			}
		}
		q := url.Values{"query": {`{service_name="ocluso"} |= "` + device + `"`}, "limit": {"1000"},
			"start": {fmt.Sprint(time.Now().Add(-time.Hour).UnixNano())}, "end": {fmt.Sprint(time.Now().Add(time.Hour).UnixNano())}}
		call(t, "GET", lokiAt+"/loki/api/v1/query_range?"+q.Encode(), "", nil, &x)
		var out []Record
		for _, s := range x.Data.Result {
			for _, v := range s.Values {
				var r Record
				json.Unmarshal([]byte(v[1]), &r)
				out = append(out, r)
			}
		}
		return out
	}
	got := eventually(t, 22, read) // device, 20 of 21 (one refused), the heartbeat that tells it
	complete(t, got, device, 23, 12)
	for _, r := range got {
		if r.Event == "heartbeat" && r.Refused == 1 && len(r.RefusedSeq) == 1 && r.RefusedSeq[0] == 12 {
			return
		}
	}
	t.Errorf("no heartbeat tells line 12: %+v", got)
}

func TestLogtoolsElasticsearch(t *testing.T) {
	up(t, elasticAt)
	// The key from docs/LOGS.md: it can add documents, nothing else.
	var key struct{ Encoded string }
	call(t, "POST", elasticAt+"/_security/api_key", "elastic", map[string]any{"name": "ocluso-logtools",
		"role_descriptors": map[string]any{"add": map[string]any{"indices": []any{map[string]any{"names": []string{"ocluso-activity", "ocluso-strict"}, "privileges": []string{"create_doc", "auto_configure"}}}}}}, &key)
	if key.Encoded == "" {
		t.Fatal("no API key")
	}
	read := func(index, device string) func() []Record {
		return func() []Record {
			call(t, "POST", elasticAt+"/"+index+"/_refresh", "elastic", nil, nil)
			var x struct {
				Hits struct {
					Hits []struct {
						Source struct{ Ocluso Record } `json:"_source"`
					}
				}
			}
			call(t, "GET", elasticAt+"/"+index+"/_search?size=1000&q=ocluso.device:"+device, "elastic", nil, &x)
			var out []Record
			for _, h := range x.Hits.Hits {
				out = append(out, h.Source.Ocluso)
			}
			return out
		}
	}

	t.Run("stored once", func(t *testing.T) {
		d := destFor(t, "elastic", elasticAt, "/ocluso-activity", key.Encoded)
		var rs []Record
		for i := range 30 {
			rs = append(rs, traced(i))
		}
		device, x := ship(t, d, rs...)
		complete(t, eventually(t, 32, read("ocluso-activity", device)), device, x.Seq)
		// The same lines again, as after a lost answer: no doubles.
		var again [][]byte
		for _, r := range read("ocluso-activity", device)() {
			b, _ := json.Marshal(r)
			again = append(again, b)
		}
		if err := d.Send(context.Background(), again); err != nil {
			t.Fatal(err)
		}
		if n := len(read("ocluso-activity", device)()); n != 32 {
			t.Errorf("%d documents after sending twice", n)
		}
		// The key can't read what it wrote.
		req, _ := http.NewRequest("GET", elasticAt+"/ocluso-activity/_search", nil)
		req.Header.Set("Authorization", "ApiKey "+key.Encoded)
		if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != http.StatusForbidden {
			t.Errorf("the key can read: %v %v", r.Status, err)
		}
	})

	t.Run("a line it can't take", func(t *testing.T) {
		// An index where somebody made "cwd" a number: lines with a folder fail.
		call(t, "DELETE", elasticAt+"/ocluso-strict", "elastic", nil, nil)
		if c := call(t, "PUT", elasticAt+"/ocluso-strict", "elastic", map[string]any{"mappings": map[string]any{"properties": map[string]any{
			"ocluso": map[string]any{"properties": map[string]any{"cwd": map[string]string{"type": "long"}}}}}}, nil); c != 200 {
			t.Fatalf("index: %d", c)
		}
		d := destFor(t, "elastic", elasticAt, "/ocluso-strict", key.Encoded)
		plain := Record{Event: "check", Tokens: []string{"GITHUB_TOKEN"}, Time: time.Now().UTC()}
		bad := traced(1)
		device, x := ship(t, d, plain, plain, bad, plain, plain)
		got := eventually(t, int(x.Seq)-1, read("ocluso-strict", device))
		seen := map[int64]bool{}
		var told bool
		for _, r := range got {
			seen[r.Seq] = true
			told = told || r.Event == "heartbeat" && r.Refused == 1 && len(r.RefusedSeq) == 1 && r.RefusedSeq[0] == 4
		}
		if seen[4] || !seen[3] || !seen[5] || !told {
			t.Errorf("line 4 is the refused one: %+v", got)
		}
	})
}

func TestLogtoolsOpenTelemetry(t *testing.T) {
	up(t, otelFile)
	d := destFor(t, "otlp", otelAt, "", "")
	var rs []Record
	for i := range 15 {
		rs = append(rs, traced(i))
	}
	device, x := ship(t, d, rs...)
	read := func() []Record {
		var raw []byte
		call(t, "GET", otelFile, "", nil, &raw)
		var out []Record
		for _, l := range bytes.Split(raw, []byte("\n")) {
			var req struct {
				ResourceLogs []struct {
					ScopeLogs []struct {
						LogRecords []struct {
							Body       struct{ StringValue string }
							Attributes []struct {
								Key   string
								Value map[string]any
							}
						}
					}
				}
			}
			if json.Unmarshal(l, &req) != nil {
				continue
			}
			for _, rl := range req.ResourceLogs {
				for _, sl := range rl.ScopeLogs {
					for _, lr := range sl.LogRecords {
						var r Record
						json.Unmarshal([]byte(lr.Body.StringValue), &r)
						attrs := map[string]any{}
						for _, a := range lr.Attributes {
							attrs[a.Key] = a.Value
						}
						if attrs["ocluso.device"] == nil || r.Event == "access" && (attrs["user.name"] == nil || attrs["session.id"] == nil || attrs["ocluso.keys.print"] == nil) {
							t.Errorf("attributes missing: %v", attrs)
						}
						out = append(out, r)
					}
				}
			}
		}
		return out
	}
	complete(t, eventually(t, int(x.Seq), func() []Record {
		var mine []Record
		for _, r := range read() {
			if r.Device == device {
				mine = append(mine, r)
			}
		}
		return mine
	}), device, x.Seq)
}

func TestLogtoolsSplunk(t *testing.T) {
	up(t, splunkHEC+"/services/collector/health")
	read := func(device string) func() []Record {
		return func() []Record {
			var raw []byte
			form := url.Values{"search": {`search index=main source=ocluso device=` + device}, "earliest_time": {"0"}, "output_mode": {"json"}}
			call(t, "POST", splunkAPI+"/services/search/jobs/export", "admin", form.Encode(), &raw)
			var out []Record
			for _, l := range bytes.Split(raw, []byte("\n")) {
				var x struct {
					Result struct {
						Raw string `json:"_raw"`
					}
				}
				var r Record
				if json.Unmarshal(l, &x) == nil && json.Unmarshal([]byte(x.Result.Raw), &r) == nil && r.Device != "" {
					out = append(out, r)
				}
			}
			return out
		}
	}
	setAck := func(on string) bool {
		c := call(t, "POST", splunkAPI+"/servicesNS/nobody/splunk_httpinput/data/inputs/http/splunk_hec_token", "admin", url.Values{"useACK": {on}}.Encode(), nil)
		return c == 200
	}
	for _, ack := range []string{"0", "1"} {
		t.Run("ack "+ack, func(t *testing.T) {
			if !setAck(ack) {
				t.Skip("the token can't be changed")
			}
			d := destFor(t, "splunk", splunkHEC, "", hecToken)
			var rs []Record
			for i := range 10 {
				rs = append(rs, traced(i))
			}
			device, x := ship(t, d, rs...)
			complete(t, eventually(t, int(x.Seq), read(device)), device, x.Seq)
		})
	}
	setAck("0")
}

// Datadog needs an account: OCLUSO_LOGTOOLS_DATADOG=http-intake.logs.datadoghq.eu
// and the API key in DD_API_KEY. Reading back takes an application key, so
// this only checks that Datadog takes the lines.
func TestLogtoolsDatadog(t *testing.T) {
	site, key := os.Getenv("OCLUSO_LOGTOOLS_DATADOG"), os.Getenv("DD_API_KEY")
	if site == "" || key == "" {
		t.Skip("no Datadog account given")
	}
	u, err := ParseDest("datadog+https://" + site)
	if err != nil {
		t.Fatal(err)
	}
	ship(t, &Dest{URL: u, Level: "trace", Token: key}, traced(0), traced(1))
}

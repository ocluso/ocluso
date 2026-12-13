package shiplog

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
)

// product plays one log product the way its documentation describes it.
type product struct {
	*httptest.Server
	t    *testing.T
	kind string

	mu     sync.Mutex
	stored map[string]int // line -> how often it was stored
	ids    map[string]bool
	calls  int
	auth   string
	fail   string // what goes wrong, until it is ""
	acks   bool   // Splunk: indexer acknowledgment
	asked  int
}

func newProduct(t *testing.T, kind string) *product {
	p := &product{t: t, kind: kind, stored: map[string]int{}, ids: map[string]bool{}}
	p.Server = httptest.NewTLSServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.Close)
	return p
}

func (p *product) dest(token string) *Dest {
	path := map[string]string{"elastic": "/ocluso-activity"}[p.kind]
	u, err := ParseDest(p.kind + "+" + p.URL + path)
	if err != nil {
		p.t.Fatal(err)
	}
	return &Dest{URL: u, Level: "names", Token: token, CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Certificate().Raw})}
}

// lines takes the records out of a request, and their ids for Elasticsearch.
func (p *product) lines(b []byte) (out, ids []string) {
	must := func(err error) {
		if err != nil {
			p.t.Errorf("%s: %v in %s", p.kind, err, b)
		}
	}
	switch p.kind {
	case "splunk":
		for d := json.NewDecoder(bytes.NewReader(b)); ; {
			var x struct {
				Time  float64
				Event json.RawMessage
			}
			if err := d.Decode(&x); err == io.EOF {
				return
			} else if must(err); err != nil || x.Time == 0 {
				p.t.Error("no time", err)
				return
			}
			out = append(out, string(x.Event))
		}
	case "datadog":
		var x []struct {
			Message, Hostname, Status string
			Ocluso                    json.RawMessage
		}
		must(json.Unmarshal(b, &x))
		for _, l := range x {
			if l.Message == "" || l.Status == "" {
				p.t.Errorf("no message, host or status: %+v", l)
			}
			out = append(out, string(l.Ocluso))
		}
	case "loki":
		var x struct {
			Streams []struct{ Values [][2]string }
		}
		must(json.Unmarshal(b, &x))
		for _, v := range x.Streams[0].Values {
			ns, _ := strconv.ParseInt(v[0], 10, 64)
			if age := time.Since(time.Unix(0, ns)); age > time.Hour || age < -10*time.Minute {
				p.t.Errorf("Loki would refuse a line that is %s old", age)
			}
			out = append(out, v[1])
		}
	case "elastic":
		ls := bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
		for i := 0; i+1 < len(ls); i += 2 {
			var op map[string]map[string]string
			var doc struct {
				At     time.Time `json:"@timestamp"`
				Ocluso json.RawMessage
			}
			must(json.Unmarshal(ls[i], &op))
			must(json.Unmarshal(ls[i+1], &doc))
			out, ids = append(out, string(doc.Ocluso)), append(ids, op["create"]["_id"])
		}
	case "otlp":
		var x struct {
			ResourceLogs []struct {
				ScopeLogs []struct {
					LogRecords []struct {
						TimeUnixNano, ObservedTimeUnixNano string
						Body                               struct{ StringValue string }
					}
				}
			}
		}
		must(json.Unmarshal(b, &x))
		for _, r := range x.ResourceLogs[0].ScopeLogs[0].LogRecords {
			if r.ObservedTimeUnixNano == "" {
				p.t.Error("no time")
			}
			out = append(out, r.Body.StringValue)
		}
	}
	return out, ids
}

var endpoints = map[string]string{"splunk": "/services/collector/event", "datadog": "/api/v2/logs", "loki": "/loki/api/v1/push", "elastic": "/ocluso-activity/_bulk", "otlp": "/v1/logs"}

func (p *product) serve(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.URL.Path == "/services/collector/ack" {
		p.asked++
		if r.URL.Query().Get("channel") == "" || string(b) != `{"acks":[7]}` {
			p.t.Errorf("ack: %s %s", r.URL, b)
		}
		fmt.Fprintf(w, `{"acks":{"7":%v}}`, p.asked > 2 && p.fail != "no-ack")
		return
	}
	p.calls++
	p.auth = r.Header.Get("Authorization") + r.Header.Get("DD-API-KEY")
	if r.URL.Path != endpoints[p.kind] || r.Method != http.MethodPost {
		p.t.Errorf("%s: %s %s", p.kind, r.Method, r.URL)
	}
	if n, err := strconv.Atoi(p.fail); err == nil {
		w.Header().Set("Location", "https://127.0.0.1:1/")
		w.WriteHeader(n)
		return
	}
	lines, ids := p.lines(b)
	if p.fail == "small" && len(lines) > 3 {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	if p.fail == "cut-before" {
		panic(http.ErrAbortHandler)
	}
	refused := 0
	items := []any{}
	for i, l := range lines {
		status := 201
		switch {
		case p.fail == "partial" && i%2 == 1:
			status = 429
			refused++
		case len(ids) > 0 && p.ids[ids[i]]:
			status = 409
		default:
			p.stored[l]++
			if len(ids) > 0 {
				p.ids[ids[i]] = true
			}
		}
		it := map[string]any{"status": status}
		if status > 400 {
			it["error"] = map[string]string{"type": map[int]string{409: "version_conflict_engine_exception", 429: "es_rejected_execution_exception"}[status]}
		}
		items = append(items, map[string]any{"create": it})
	}
	if p.fail == "cut-after" { // stored, but we never hear about it
		panic(http.ErrAbortHandler)
	}
	if p.fail == "cut-answer" {
		w.Header().Set("Content-Length", "1000")
		w.Write([]byte(`{"`))
		return
	}
	if p.fail == "web-page" {
		w.Write([]byte("<html>Welcome</html>"))
		return
	}
	switch p.kind {
	case "splunk":
		switch {
		case refused > 0: // the ones before the bad one are in
			w.WriteHeader(400)
			fmt.Fprint(w, `{"text":"Invalid data format","code":6,"invalid-event-number":1}`)
		case p.acks:
			fmt.Fprint(w, `{"text":"Success","code":0,"ackId":7}`)
		default:
			fmt.Fprint(w, `{"text":"Success","code":0}`)
		}
	case "datadog":
		if refused > 0 {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(202)
		fmt.Fprint(w, `{}`)
	case "loki":
		if refused > 0 {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(204)
	case "elastic":
		json.NewEncoder(w).Encode(map[string]any{"errors": refused > 0, "items": items})
	case "otlp":
		if refused > 0 {
			fmt.Fprintf(w, `{"partialSuccess":{"rejectedLogRecords":"%d","errorMessage":"no"}}`, refused)
			return
		}
		fmt.Fprint(w, `{"partialSuccess":{}}`)
	}
}

// Whatever goes wrong, every line is stored in the end, and none leaves the
// queue before.
func TestPlacesLoseNothing(t *testing.T) {
	for _, kind := range slices.Sorted(maps.Keys(places)) {
		for _, fail := range []string{"", "partial", "301", "307", "400", "401", "403", "413", "429", "500", "503", "cut-before", "cut-after", "cut-answer", "web-page"} {
			t.Run(kind+" "+fail, func(t *testing.T) {
				p, q := newProduct(t, kind), Queue{filepath.Join(t.TempDir(), "ship")}
				for i := range 9 {
					at := time.Now()
					if i < 3 {
						at = at.Add(-100 * 24 * time.Hour) // the laptop was off for long
					} else if i == 3 {
						at = at.Add(1000 * time.Hour) // and its clock was wrong
					}
					q.Add(Record{Event: "access", Time: at, Tokens: []string{fmt.Sprint("K", i, `<&"`)}})
				}
				p.fail = fail
				// Loki, Splunk and OTLP say that they refused lines, not that they are
				// busy: smaller batches get them in at once.
				lineLevel := fail == "partial" && (kind == "loki" || kind == "splunk" || kind == "otlp")
				for try := 0; fail != "" && !lineLevel && try < 2; try++ {
					if err := run(q, p.dest("s3same")); err == nil || strings.Contains(err.Error(), "s3same") {
						t.Fatalf("counted as delivered, or says the token: %v", err)
					}
					if x, _ := q.Info(); x.Backlog != 10 || x.OK != nil || x.Error == "" {
						t.Fatalf("left the queue too early: %+v", x)
					}
				}
				p.fail = ""
				if err := run(q, p.dest("s3same")); err != nil {
					t.Fatal(err)
				}
				x, _ := q.Info()
				seen := map[int64]bool{}
				for l, n := range p.stored {
					var r Record
					if json.Unmarshal([]byte(l), &r) != nil || r.Device != x.Device {
						t.Errorf("stored %q", l)
					}
					seen[r.Seq] = true
					if kind == "elastic" && n != 1 {
						t.Errorf("%d times in Elasticsearch: %s", n, l)
					}
				}
				if int64(len(seen)) != x.Seq || x.Backlog != 0 || x.Dropped != 0 || x.Seq != 11 { // device, 9, heartbeat
					t.Errorf("%d stored, %+v", len(seen), x)
				}
			})
		}
	}
}

func TestPlacesSmallerBatches(t *testing.T) {
	for kind := range places {
		p, q := newProduct(t, kind), Queue{filepath.Join(t.TempDir(), "ship")}
		p.fail = "small"
		for range 20 {
			q.Add(Record{Event: "access", Time: time.Now()})
		}
		if err := run(q, p.dest("")); err != nil || len(p.stored) != 22 {
			t.Errorf("%s: %v, %d stored", kind, err, len(p.stored))
		}
	}
}

func TestPlacesSignIn(t *testing.T) {
	for _, c := range [][3]string{{"splunk", "abc", "Splunk abc"}, {"datadog", "abc", "abc"}, {"loki", "abc", "Bearer abc"}, {"loki", "12:abc", "Basic MTI6YWJj"}, {"elastic", "abc=", "ApiKey abc="}, {"elastic", "u:abc", "Basic dTphYmM="}, {"otlp", "abc", "Bearer abc"}, {"otlp", "abc", "Bearer abc"}, {"otlp", "12:abc", "Basic MTI6YWJj"}, {"otlp", "", ""}} {
		p := newProduct(t, c[0])
		if err := p.dest(c[1]).Send(t.Context(), [][]byte{[]byte(`{"time":"2026-12-09T08:00:00Z"}`)}); err != nil || p.auth != c[2] {
			t.Errorf("%v: %q %v", c, p.auth, err)
		}
	}
}

// With indexer acknowledgment, "Success" is not enough.
func TestSplunkAck(t *testing.T) {
	a, b := ackWait, ackPause
	ackWait, ackPause = 300*time.Millisecond, 10*time.Millisecond
	defer func() { ackWait, ackPause = a, b }()
	p, q := newProduct(t, "splunk"), Queue{filepath.Join(t.TempDir(), "ship")}
	p.acks, p.fail = true, "no-ack"
	q.Add(Record{Event: "access", Time: time.Now()})
	if err := run(q, p.dest("x")); err == nil || !strings.Contains(err.Error(), "did not confirm") {
		t.Error(err)
	}
	if x, _ := q.Info(); x.Backlog != 2 {
		t.Errorf("%+v", x)
	}
	p.fail, p.asked = "", 0
	if err := run(q, p.dest("x")); err != nil || p.asked < 3 {
		t.Error(err, p.asked)
	}
}

func TestPlaceAddresses(t *testing.T) {
	for s, want := range map[string]string{
		"splunk+https://h:8088":                            "splunk+https://h:8088",
		"splunk+https://h:8088/services/collector/event":   "splunk+https://h:8088",
		"datadog+https://http-intake.logs.datadoghq.eu/":   "datadog+https://http-intake.logs.datadoghq.eu",
		"loki+https://logs-1.grafana.net/loki/api/v1/push": "loki+https://logs-1.grafana.net",
		"loki+https://h/tenant":                            "loki+https://h/tenant",
		"elastic+https://h:9243/ocluso-activity":           "elastic+https://h:9243/ocluso-activity",
		"elastic+https://h/es/ocluso-activity/_bulk":       "elastic+https://h/es/ocluso-activity",
		"otlp+https://otlp-gateway-x.grafana.net/otlp":     "otlp+https://otlp-gateway-x.grafana.net/otlp",
		"elastic+https://h:9243":                           "",
		"elastic+https://h/_all":                           "",
		"elastic+https://h/A":                              "",
		"splunk+https://h/else":                            "",
		"splunk+http://h":                                  "",
		"splunk://h":                                       "",
		"loki+https://u:p@h":                               "",
		"loki+https://h?x=y":                               "",
		"nobody+https://h":                                 "",
		"+https://h":                                       "",
	} {
		u, err := ParseDest(s)
		if (err == nil) != (want != "") || err == nil && u.String() != want {
			t.Errorf("%q: %v %v", s, u, err)
			continue
		}
		if err == nil { // and it can be read again
			if v, err := ParseDest(u.String()); err != nil || *v != *u {
				t.Errorf("%q: %v %v", s, v, err)
			}
		}
	}
}

// With a session (level trace), OTLP records carry a trace id per session and a span id per use.
func TestOTLPTraceIDs(t *testing.T) {
	now := time.Now()
	body := places["otlp"].body([]line{
		{text: []byte(`{}`), Record: Record{Seq: 1, Time: now, Event: "access", ID: "use1", Session: "s-1"}},
		{text: []byte(`{}`), Record: Record{Seq: 2, Time: now, Event: "end", ID: "use1", Session: "s-1"}},
		{text: []byte(`{}`), Record: Record{Seq: 3, Time: now, Event: "denied", Session: "s-1"}},
		{text: []byte(`{}`), Record: Record{Seq: 4, Time: now, Event: "access", ID: "use2"}},
	}, now)
	var x struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				LogRecords []struct{ TraceID, SpanID string } `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	if err := json.Unmarshal(body, &x); err != nil {
		t.Fatal(err)
	}
	r := x.ResourceLogs[0].ScopeLogs[0].LogRecords
	if len(r[0].TraceID) != 32 || len(r[0].SpanID) != 16 || r[0].TraceID != r[2].TraceID || r[0].SpanID != r[1].SpanID || r[0].SpanID == r[2].SpanID {
		t.Fatalf("ids: %+v", r)
	}
	if r[3].TraceID != "" || r[3].SpanID != "" {
		t.Fatalf("no session, but ids: %+v", r[3])
	}
}

// A trace line's fields arrive as fields, not only in the text.
func TestFieldsAreFields(t *testing.T) {
	r := Record{Device: "d1", Seq: 7, Event: "access", Actor: "claude-code", Via: "shim", Tokens: []string{"GITHUB_TOKEN"}, Program: "gh", Cwd: "/w",
		User: "jane", Host: "Janes-Mac", Session: "0b7f9c9e-3a55-4b7e-9a51-6f1f0d6f2f11", To: "github:acme/shop",
		Keys: []audit.Key{{Name: "GITHUB_TOKEN", Print: "sha256:x"}, {Name: "AWS", ID: "AKIAX"}}}
	text, _ := json.Marshal(r)
	got := map[string]any{}
	for _, a := range attributes(r) {
		v := a["value"].(kv)
		if x, ok := v["arrayValue"]; ok {
			var vals []string
			for _, e := range x.(kv)["values"].([]kv) {
				vals = append(vals, e["stringValue"].(string))
			}
			got[a["key"].(string)] = strings.Join(vals, ",")
			continue
		}
		got[a["key"].(string)] = cmp.Or(v["stringValue"], v["intValue"])
	}
	for k, want := range map[string]string{"ocluso.device": "d1", "ocluso.seq": "7", "ocluso.event": "access", "ocluso.tokens": "GITHUB_TOKEN", "user.name": "jane",
		"host.name": "Janes-Mac", "session.id": r.Session, "process.executable.name": "gh", "ocluso.to": "github:acme/shop", "ocluso.keys.print": "sha256:x", "ocluso.keys.id": "AKIAX"} {
		if got[k] != want {
			t.Errorf("%s: %v, want %s", k, got[k], want)
		}
	}
	if _, ok := got["ocluso.reason"]; ok {
		t.Error("empty fields are sent")
	}
	var dd []map[string]any
	json.Unmarshal(places["datadog"].body([]line{{text: text, Record: r}}, time.Now()), &dd)
	if dd[0]["message"] != "access GITHUB_TOKEN by claude-code via shim" || dd[0]["hostname"] != "Janes-Mac" || dd[0]["ocluso"].(map[string]any)["user"] != "jane" {
		t.Errorf("%v", dd)
	}
}

package shiplog

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Log products that don't take plain lines. The address says which:
// splunk+https://host:8088. Each has a small formatter, and its own idea of
// what "stored" means: lines only leave the queue when that is certain.

type place struct {
	path   string // what follows the address
	body   func(lines []line, now time.Time) []byte
	auth   func(h http.Header, token string)
	stored func(code int, answer []byte, n int) error // after a 2xx
}

// line is one record, as it is and as ocluso reads it.
type line struct {
	text []byte
	Record
}

var places = map[string]*place{
	// https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.0/get-data-with-http-event-collector/format-events-for-http-event-collector
	"splunk": {path: "/services/collector/event", auth: func(h http.Header, t string) { h.Set("Authorization", "Splunk "+t) },
		body: func(ls []line, _ time.Time) []byte {
			return each(ls, func(l line) any {
				host := l.Host
				if host == "" {
					host = l.Device
				}
				return map[string]any{"time": json.Number(fmt.Sprintf("%d.%03d", l.Time.Unix(), l.Time.Nanosecond()/1e6)), "host": host, "source": "ocluso", "sourcetype": "_json", "event": json.RawMessage(l.text)}
			})
		},
		stored: func(_ int, b []byte, _ int) error {
			// 24 and 25 are "Success, but the queue is filling up".
			// https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.0/get-data-with-http-event-collector/troubleshoot-http-event-collector
			var x struct{ Code *int }
			if json.Unmarshal(b, &x) != nil || x.Code == nil {
				return errNotIt
			}
			if c := *x.Code; c != 0 && c != 24 && c != 25 {
				return fmt.Errorf("it did not take the lines (code %d)", c)
			}
			return nil
		}},
	// https://docs.datadoghq.com/api/latest/logs/#send-logs . The fields are
	// attributes under "ocluso", so @ocluso.user finds them; the message says in
	// short what happened. "time" is not a name Datadog takes for the log's
	// date: it rejects dates more than 18 hours back, and a laptop can be off
	// that long. https://docs.datadoghq.com/logs/log_configuration/pipelines/
	"datadog": {path: "/api/v2/logs", auth: func(h http.Header, t string) { h.Set("DD-API-KEY", t) },
		body: func(ls []line, _ time.Time) []byte {
			out := make([]map[string]any, len(ls))
			for i, l := range ls {
				status := "info"
				if l.Event == "denied" {
					status = "warn"
				}
				out[i] = map[string]any{"ddsource": "ocluso", "service": "ocluso", "status": status, "message": cmp.Or(summary(l.Record), "ocluso"), "ocluso": json.RawMessage(l.text)}
				if h := cmp.Or(l.Host, l.Device); h != "" {
					out[i]["hostname"] = h
				}
			}
			b, _ := json.Marshal(out)
			return b
		},
		stored: func(code int, _ []byte, _ int) error {
			if code != http.StatusAccepted {
				return errNotIt
			}
			return nil
		}},
	// https://grafana.com/docs/loki/latest/reference/loki-http-api/#ingest-logs
	"loki": {path: "/loki/api/v1/push", auth: basicOr("Bearer "),
		body: func(ls []line, now time.Time) []byte {
			values := make([][2]string, len(ls))
			for i, l := range ls {
				// Loki drops a line that it has with the same time: a retry. An old
				// line gets a time near now that stays the same for ten minutes,
				// and its number keeps the order.
				at := now.Truncate(10 * time.Minute).Add(time.Duration(l.Seq))
				if recent(l.Time, now) {
					at = l.Time
				}
				values[i] = [2]string{fmt.Sprint(at.UnixNano()), string(l.text)}
			}
			b, _ := json.Marshal(map[string]any{"streams": []any{map[string]any{"stream": map[string]string{"service_name": "ocluso"}, "values": values}}})
			return b
		},
		stored: func(code int, _ []byte, _ int) error {
			if code != http.StatusNoContent { // 260, or any other, if an administrator stopped it taking lines
				return fmt.Errorf("it answered %d, and only 204 means that the lines are stored", code)
			}
			return nil
		}},
	// https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk
	"elastic": {path: "/_bulk?filter_path=errors,items.*.status,items.*.error.type", auth: basicOr("ApiKey "),
		body: func(ls []line, _ time.Time) []byte {
			return each(ls, func(l line) any {
				// The text counts too: one number with two texts means that the laptop
				// was set back, and both are kept.
				h := sha256.Sum256(l.text)
				return map[string]any{"create": map[string]string{"_id": fmt.Sprintf("%s-%d-%s", l.Device, l.Seq, hex.EncodeToString(h[:6]))}}
			}, func(l line) any {
				// Under one name: "host" and "user" are objects in Elastic's own templates.
				return map[string]any{"@timestamp": l.Time, "ocluso": json.RawMessage(l.text)}
			})
		},
		stored: func(_ int, b []byte, n int) error {
			var x struct {
				Items []map[string]struct {
					Status int
					Error  struct{ Type string }
				}
			}
			if json.Unmarshal(b, &x) != nil || len(x.Items) != n {
				return errNotIt
			}
			bad, why, theirs := 0, "", true
			for _, it := range x.Items {
				c := it["create"]
				if c.Status/100 == 2 || c.Status == http.StatusConflict { // there already, from a try before
					continue
				}
				bad++
				theirs = theirs && c.Status/100 == 4 && c.Status != http.StatusTooManyRequests // a line it can't take, as opposed to a full cluster
				why = fmt.Sprint(c.Status)
				if word := regexp.MustCompile(`^[a-z_]{1,60}$`); word.MatchString(c.Error.Type) {
					why += " " + c.Error.Type
				}
			}
			if bad > 0 && theirs {
				return &refused{fmt.Errorf("it did not store %d of %d lines (%s)", bad, n, why)}
			}
			if bad > 0 {
				return fmt.Errorf("it did not store %d of %d lines (%s)", bad, n, why)
			}
			return nil
		}},
	// https://opentelemetry.io/docs/specs/otlp/#otlphttp
	"otlp": {path: "/v1/logs", auth: basicOr("Bearer "),
		body: func(ls []line, now time.Time) []byte {
			recs := make([]kv, len(ls))
			for i, l := range ls {
				level := 9 // info
				if l.Event == "denied" {
					level = 13 // warning
				}
				recs[i] = kv{"observedTimeUnixNano": fmt.Sprint(now.UnixNano()), "severityNumber": level, "body": kv{"stringValue": string(l.text)},
					"attributes": attributes(l.Record)}
				if recent(l.Time, now) { // receivers refuse old ones; without it the observed time counts
					recs[i]["timeUnixNano"] = fmt.Sprint(l.Time.UnixNano())
				}
				// Level trace knows the agent's session: each session is one trace, and each
				// use of a key one span in it, so the receiver can show a session as a trace.
				if l.Session != "" {
					recs[i]["traceId"] = idHex(l.Session, 16)
					recs[i]["spanId"] = idHex(firstOf(l.ID, fmt.Sprint(l.Device, l.Seq)), 8)
				}
			}
			b, _ := json.Marshal(kv{"resourceLogs": []kv{{"resource": kv{"attributes": []kv{str("service.name", "ocluso")}}, "scopeLogs": []kv{{"scope": kv{"name": "ocluso"}, "logRecords": recs}}}}})
			return b
		},
		stored: func(_ int, b []byte, n int) error {
			if len(bytes.TrimSpace(b)) == 0 {
				return nil
			}
			var x struct {
				PartialSuccess struct{ RejectedLogRecords json.RawMessage }
			}
			if json.Unmarshal(b, &x) != nil {
				return errNotIt
			}
			// The protocol says not to send a partly refused request again. For a log
			// of who used which key, a double is better than a hole.
			if r := strings.Trim(string(x.PartialSuccess.RejectedLogRecords), `"`); r != "" && r != "0" && r != "null" {
				return &refused{fmt.Errorf("it did not store all of %d lines", n)}
			}
			return nil
		}},
}

type kv = map[string]any

func str(k, v string) kv { return kv{"key": k, "value": kv{"stringValue": v}} }

// attributes are a record's fields as OTLP has them, so that a log tool can
// filter by them without reading the body. The names of OpenTelemetry's
// conventions where there is one, https://opentelemetry.io/docs/specs/semconv/registry/attributes/ ,
// and ocluso.… for the rest.
func attributes(r Record) []kv {
	var out []kv
	add := func(k, v string) {
		if v != "" {
			out = append(out, str(k, v))
		}
	}
	num := func(k string, n int64) {
		if n != 0 {
			out = append(out, kv{"key": k, "value": kv{"intValue": fmt.Sprint(n)}})
		}
	}
	list := func(k string, vs []string) {
		var vals []kv
		for _, v := range vs {
			if v != "" {
				vals = append(vals, kv{"stringValue": v})
			}
		}
		if len(vals) > 0 {
			out = append(out, kv{"key": k, "value": kv{"arrayValue": kv{"values": vals}}})
		}
	}
	add("ocluso.device", r.Device)
	out = append(out, kv{"key": "ocluso.seq", "value": kv{"intValue": fmt.Sprint(r.Seq)}}) // 0 is the test
	add("ocluso.event", r.Event)
	add("ocluso.actor", r.Actor)
	add("ocluso.via", r.Via)
	list("ocluso.tokens", r.Tokens)
	add("ocluso.result", r.Result)
	add("ocluso.id", r.ID)
	num("ocluso.duration_ms", r.DurationMS)
	add("process.executable.name", r.Program)
	add("process.working_directory", r.Cwd)
	add("user.name", r.User)
	add("host.name", r.Host)
	add("session.id", r.Session)
	add("ocluso.client", r.Client)
	add("ocluso.to", r.To)
	add("ocluso.reason", r.Reason)
	var prints, ids []string
	for _, k := range r.Keys {
		prints, ids = append(prints, k.Print), append(ids, k.ID)
	}
	list("ocluso.keys.print", prints)
	list("ocluso.keys.id", ids)
	add("ocluso.version", r.Version)
	num("ocluso.dropped", r.Dropped)
	num("ocluso.refused", r.Refused)
	num("ocluso.removed", int64(r.Removed))
	return out
}

// summary says in one line what a record is about, for where a log tool shows
// a message: "access GITHUB_TOKEN by claude-code via shim: exit 0".
func summary(r Record) string {
	s := r.Event
	if len(r.Tokens) > 0 {
		s += " " + strings.Join(r.Tokens, ", ")
	}
	if r.Actor != "" {
		s += " by " + r.Actor
	}
	if r.Via != "" {
		s += " via " + r.Via
	}
	if r.Result != "" {
		s += ": " + r.Result
	}
	return s
}

var errNotIt = errors.New("its answer is not that of such a log server. Is the address right?")

// recent reports whether a log server takes t as a line's time. Loki's limits
// are an hour behind the newest line and ten minutes ahead.
func recent(t, now time.Time) bool {
	return t.After(now.Add(-30*time.Minute)) && !t.After(now.Add(time.Minute))
}

// basicOr signs in with user:password, or with a token after scheme.
func basicOr(scheme string) func(http.Header, string) {
	return func(h http.Header, t string) {
		if strings.Contains(t, ":") {
			scheme, t := "Basic ", base64.StdEncoding.EncodeToString([]byte(t))
			h.Set("Authorization", scheme+t)
			return
		}
		h.Set("Authorization", scheme+t)
	}
}

// each writes one line of JSON for every record and f.
func each(ls []line, fs ...func(line) any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, l := range ls {
		for _, f := range fs {
			enc.Encode(f(l))
		}
	}
	return b.Bytes()
}

// placeOf splits splunk+https into its place, or nil for plain https.
func placeOf(scheme string) *place {
	kind, _ := strings.CutSuffix(scheme, "+https")
	return places[kind]
}

var indexRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,200}$`)

// parsePlace checks the address of a log product. What follows the host is
// added by ocluso; it doesn't hurt if somebody copied it along.
func parsePlace(kind string, u *url.URL) (*url.URL, error) {
	end, _, _ := strings.Cut(places[kind].path, "?")
	u.Path = strings.TrimRight(strings.TrimSuffix(strings.TrimRight(u.Path, "/"), end), "/")
	u.RawPath = ""
	switch {
	case kind == "elastic" && !indexRe.MatchString(u.Path[strings.LastIndex(u.Path, "/")+1:]):
		return nil, errors.New("the address needs the name of the index or data stream: elastic+https://host:9243/ocluso-activity")
	case (kind == "splunk" || kind == "datadog") && u.Path != "":
		return nil, fmt.Errorf("the address must look like %s+https://%s", kind, u.Host)
	}
	u.Scheme = kind + "+https"
	return u, nil
}

func (d *Dest) sendTo(ctx context.Context, p *place, tr http.RoundTripper, lines [][]byte) error {
	ls := make([]line, len(lines))
	for i, l := range lines {
		ls[i].text = l
		json.Unmarshal(l, &ls[i].Record)
	}
	id := make([]byte, 16)
	rand.Read(id)
	channel := fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	post := func(path string, body []byte) (int, []byte, error) {
		ctx, cancel := context.WithTimeout(ctx, attempt)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+d.URL.Host+d.URL.EscapedPath()+path, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "ocluso")
		if d.URL.Scheme == "elastic+https" {
			req.Header.Set("Content-Type", "application/x-ndjson")
		}
		if d.URL.Scheme == "splunk+https" {
			req.Header.Set("X-Splunk-Request-Channel", channel)
		}
		if d.Token != "" {
			p.auth(req.Header, d.Token)
		}
		r, err := tr.RoundTrip(req) // follows no redirects
		if err != nil {
			return 0, nil, fmt.Errorf("%s can't be reached: %w", d.URL.Host, brief(err))
		}
		defer r.Body.Close()
		b, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if r.StatusCode/100 != 2 {
			return 0, nil, &status{d.URL.Host, r.StatusCode}
		}
		if err != nil { // cut off before it said what it stored
			return 0, nil, fmt.Errorf("%s stopped answering: %w", d.URL.Host, brief(err))
		}
		return r.StatusCode, b, nil
	}
	code, answer, err := post(p.path, p.body(ls, time.Now()))
	if err != nil {
		return err
	}
	if err := p.stored(code, answer, len(lines)); err != nil {
		if r, ok := err.(*refused); ok {
			return &refused{fmt.Errorf("%s: %w", d.URL.Host, r.err)}
		}
		return fmt.Errorf("%s: %w", d.URL.Host, err)
	}
	if d.URL.Scheme == "splunk+https" {
		return d.splunkAck(ctx, answer, func(b []byte) ([]byte, error) {
			_, out, err := post("/services/collector/ack?channel="+channel, b)
			return out, err
		})
	}
	return nil
}

// ackWait is how long Splunk gets to confirm, and ackPause the longest break
// between two questions. Splunk suggests 5 minutes and 10 seconds.
var ackWait, ackPause = 5 * time.Minute, 10 * time.Second

// splunkAck waits until Splunk says that the lines are on its disks, if the
// token has indexer acknowledgment. Otherwise "Success" is all there is.
// https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.0/get-data-with-http-event-collector/about-http-event-collector-indexer-acknowledgment
func (d *Dest) splunkAck(ctx context.Context, answer []byte, ask func([]byte) ([]byte, error)) error {
	var x struct{ AckID *json.Number } // "ackId" or "ackID"
	if json.Unmarshal(answer, &x) != nil {
		return fmt.Errorf("%s: %w", d.URL.Host, errNotIt)
	}
	if x.AckID == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, ackWait)
	defer cancel()
	for pause := min(time.Second, ackPause); ; pause = min(2*pause, ackPause) {
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s did not confirm that the lines are stored", d.URL.Host)
		case <-time.After(pause):
		}
		b, err := ask([]byte(`{"acks":[` + x.AckID.String() + `]}`))
		if err != nil {
			return err
		}
		var y struct{ Acks map[string]bool }
		if json.Unmarshal(b, &y) == nil && y.Acks[x.AckID.String()] {
			return nil
		}
	}
}

// idHex makes a stable OpenTelemetry id of n bytes from s, in hex as OTLP/JSON wants it.
// Not all zeros: receivers treat that as no id.
func idHex(s string, n int) string {
	h := sha256.Sum256([]byte("ocluso-trace\x00" + s))
	if bytes.Count(h[:n], []byte{0}) == n {
		h[0] = 1
	}
	return hex.EncodeToString(h[:n])
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

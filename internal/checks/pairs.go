package checks

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// A Pair is a credential of two values that are of use only together. Its
// halves get names that go together, are stored in one step (add --pair) and
// are checked as one.
type Pair struct {
	Provider string
	Title    string            // "AWS access key"
	Names    [][2]string       // the usual names. What follows one goes on the other: …_ID_WORK, …_KEY_WORK
	Labels   [2]string         // what each half is called
	Shapes   [2]*regexp.Regexp // what a half looks like, where that is known
	Wrong    [2]string         // said of a half that must have its shape and doesn't
	Strict   [2]bool           // without its shape, the half is refused
	Guard    int               // the half that Touch ID goes on: the one a thief needs
	OneHour  bool              // commands can get a key made from it that ends by itself
}

// Pairs is every pair ocluso knows.
var Pairs = []Pair{
	{Provider: "aws", Title: "AWS access key", Names: [][2]string{{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}},
		Labels: [2]string{"Access key ID", "Secret access key"},
		Shapes: [2]*regexp.Regexp{regexp.MustCompile(`^AKIA[A-Z0-9]{16}$`), regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)},
		Wrong:  [2]string{"An access key ID starts with AKIA and has 20 characters", "A secret access key has 40 characters"},
		Strict: [2]bool{true, true}, Guard: 1, OneHour: true},
	// The ID's shape is not documented, so it is only told from the secret.
	{Provider: "tailscale", Title: "Tailscale OAuth client", Names: [][2]string{{"TAILSCALE_OAUTH_CLIENT_ID", "TAILSCALE_OAUTH_CLIENT_SECRET"}},
		Labels: [2]string{"Client ID", "Client secret"},
		Shapes: [2]*regexp.Regexp{nil, regexp.MustCompile(`^tskey-client-[A-Za-z0-9-]+$`)},
		Wrong:  [2]string{"", "A client secret starts with tskey-client-"},
		Strict: [2]bool{false, true}, Guard: 1},
	// The API key only sends data in. The application key reads and changes things.
	{Provider: "datadog", Title: "Datadog key pair", Names: [][2]string{{"DD_API_KEY", "DD_APP_KEY"}, {"DATADOG_API_KEY", "DATADOG_APP_KEY"}},
		Labels: [2]string{"API key", "Application key"},
		Shapes: [2]*regexp.Regexp{regexp.MustCompile(`^[0-9a-f]{32}$`), regexp.MustCompile(`^[0-9a-f]{40}$`)},
		Guard:  1},
}

// PairOf finds the pair that a key's name is one half of: which half, and the
// name that the other half has. AWS_ACCESS_KEY_ID_WORK goes with AWS_SECRET_ACCESS_KEY_WORK.
func PairOf(name string) (p *Pair, half int, other string) {
	for i := range Pairs {
		for _, n := range Pairs[i].Names {
			for h := range n {
				if tail, ok := strings.CutPrefix(name, n[h]); ok && (tail == "" || tail[0] == '_') {
					return &Pairs[i], h, n[1-h] + tail
				}
			}
		}
	}
	return nil, 0, ""
}

// Bases gives the usual names of a half and of the other half, for a name
// that may have more after it: DD_APP_KEY and DD_API_KEY for DD_APP_KEY_EU.
func (p *Pair) Bases(name string) (base, other string) {
	for _, n := range p.Names {
		for h := range n {
			if tail, ok := strings.CutPrefix(name, n[h]); ok && (tail == "" || tail[0] == '_') {
				return n[h], n[1-h]
			}
		}
	}
	return "", ""
}

// Said gives a half's label for inside a sentence: "secret access key", but "API key" as it is.
func (p *Pair) Said(h int) string {
	l := p.Labels[h]
	if len(l) > 1 && l[1] >= 'A' && l[1] <= 'Z' {
		return l
	}
	return strings.ToLower(l[:1]) + l[1:]
}

// PairFor finds a provider's pair.
func PairFor(provider string) *Pair {
	for i := range Pairs {
		if Pairs[i].Provider == provider {
			return &Pairs[i]
		}
	}
	return nil
}

// Is reports whether value has the shape of half h. Without a known shape, no value has.
func (p *Pair) Is(h int, value string) bool {
	return p.Shapes[h] != nil && p.Shapes[h].MatchString(value)
}

// Half says which half value is by its shape alone, or -1.
func (p *Pair) Half(value string) int {
	switch a, b := p.Is(0, value), p.Is(1, value); {
	case a && !b:
		return 0
	case b && !a:
		return 1
	}
	return -1
}

// Halves puts two values in their places. Their shapes decide; where those
// say nothing, a is half first and b is the other.
func (p *Pair) Halves(a, b string, first int) (v [2]string, err error) {
	if a == b {
		return v, errors.New("that is the same value twice. Nothing was stored")
	}
	v[first], v[1-first] = a, b
	score := func(v [2]string) (n int) {
		for h, x := range v {
			if p.Is(h, x) {
				n++
			}
			if p.Is(1-h, x) {
				n--
			}
		}
		return n
	}
	if swapped := [2]string{v[1], v[0]}; score(swapped) > score(v) {
		v = swapped
	}
	for h, x := range v {
		switch {
		case p.Strict[h] && !p.Is(h, x):
			return v, errors.New(p.Wrong[h] + ". Nothing was stored")
		case !p.Is(h, x) && p.Is(1-h, x):
			return v, errors.New("both values look like the " + p.Said(1-h) + ". Nothing was stored")
		}
	}
	return v, nil
}

// otherHalf loads the half that goes with t: the first --with token, or the
// one its name leads to.
func otherHalf(t *store.Token, e Env) (value string, other string, half int, secrets []redact.Secret, problem *Result) {
	half = -1
	for _, n := range append([]string{t.Name}, t.Env...) {
		if p, h, o := PairOf(n); p != nil && p.Provider == t.Provider && other == "" {
			other, half = o, h
		}
	}
	if t.Check != nil && len(t.Check.With) > 0 {
		other = t.Check.With[0]
	}
	if other == "" || half < 0 {
		return "", "", half, nil, &Result{Status: "skipped", Message: "this is half of a key, and ocluso can't tell which key has the other half; name it with --with"}
	}
	if e.Lookup == nil {
		return "", other, half, nil, &Result{Status: "error", Message: "cannot load the other half of the key"}
	}
	v, o, err := e.Lookup(other)
	if err != nil {
		return "", other, half, nil, &Result{Status: "skipped", Message: "this key has two halves; store the other one as " + other + " to check it"}
	}
	return v, other, half, []redact.Secret{{Name: o.Name, Value: v}}, nil
}

// send makes one request that never follows a redirect, so that a key goes nowhere else.
func send(e Env, req *http.Request) (*http.Response, []byte, error) {
	req.Header.Set("User-Agent", "ocluso-check")
	client := *e.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, unreachable(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp, body, nil
}

// tailscaleKey checks an API key by itself, and an OAuth client by asking for
// a token with both halves. That token is not kept.
func tailscaleKey(ctx context.Context, t *store.Token, value string, e Env) Result {
	p := PairFor("tailscale")
	named := false
	for _, n := range append([]string{t.Name}, t.Env...) {
		x, _, _ := PairOf(n)
		named = named || x == p
	}
	if !named && !p.Is(1, value) {
		return generic(ctx, find("tailscale"), t, value, e)
	}
	other, _, half, secrets, problem := otherHalf(t, e)
	if problem != nil {
		return *problem
	}
	v := [2]string{value, other}
	if half == 1 {
		v = [2]string{other, value}
	}
	form := url.Values{"client_id": {v[0]}, "client_secret": {v[1]}, "grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api(t)+"/api/v2/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, body, err := send(e, req)
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	var r Result
	switch {
	case resp.StatusCode == 200 && strings.Contains(string(body), "access_token"):
		r = Result{Status: "valid", Message: "accepted by Tailscale (both halves of the OAuth client)"}
	case resp.StatusCode == 400 || resp.StatusCode == 401: // invalid_client
		r = Result{Status: "invalid", Unsure: true, Message: "Tailscale refused this OAuth client: the ID and the secret don't go together, or it was revoked"}
	default:
		r = statusResult(resp, body)
	}
	r.Message = redact.String(r.Message, secrets)
	return r
}

// datadogKey checks an API key by itself, and an application key together
// with its API key: Datadog takes one only with the other.
func datadogKey(ctx context.Context, t *store.Token, value string, e Env) Result {
	app := false
	for _, n := range append([]string{t.Name}, t.Env...) {
		p, h, _ := PairOf(n)
		app = app || p != nil && p.Provider == "datadog" && h == 1
	}
	if !app {
		return generic(ctx, find("datadog"), t, value, e)
	}
	apiKey, other, _, secrets, problem := otherHalf(t, e)
	if problem != nil {
		return *problem
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api(t)+"/api/v2/validate_keys", nil)
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	req.Header.Set("DD-API-KEY", apiKey)
	req.Header.Set("DD-APPLICATION-KEY", value)
	resp, body, err := send(e, req)
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	var r Result
	switch resp.StatusCode {
	case 200:
		r = Result{Status: "valid", Message: "accepted by Datadog, together with " + other}
	case 401, 403: // also what keys for another region get
		r = Result{Status: "invalid", Unsure: true, Message: "Datadog refused it together with " + other + ": one of the two is wrong or revoked. If your account is on another Datadog site, set its API URL"}
	default:
		r = statusResult(resp, body)
	}
	r.Message = redact.String(r.Message, secrets)
	return r
}

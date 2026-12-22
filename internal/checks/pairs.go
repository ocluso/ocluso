package checks

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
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
	Open     [2]bool           // the half is no secret, and can be shown as it is typed
	Extra    *Extra            // a third value that both halves need
}

// An Extra is a value that a pair is of no use without and that is no secret,
// such as the tenant an Azure service principal belongs to. It is asked for
// and stored with the halves, under a name that goes with theirs.
type Extra struct {
	Names []string       // its usual names, one for each of the pair's Names
	Label string         // "Tenant ID"
	Shape *regexp.Regexp // what it must look like
	Wrong string         // said when it doesn't
}

// guid is how Microsoft writes the IDs of apps and tenants.
const guid = `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`

// Pairs is every pair ocluso knows.
var Pairs = []Pair{
	{Provider: "aws", Title: "AWS access key", Names: [][2]string{{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}},
		Labels: [2]string{"Access key ID", "Secret access key"},
		Shapes: [2]*regexp.Regexp{regexp.MustCompile(`^AKIA[A-Z0-9]{16}$`), regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)},
		Wrong:  [2]string{"An access key ID starts with AKIA and has 20 characters", "A secret access key has 40 characters"},
		Strict: [2]bool{true, true}, Guard: 1, OneHour: true},
	// The ID's shape is not documented, so it is only told from the secret.
	// The names are those of cli/shortauto.go, which makes its one-hour keys.
	{Provider: "tailscale", Title: "Tailscale OAuth client",
		Names:  [][2]string{{"TAILSCALE_OAUTH_CLIENT_ID", "TAILSCALE_OAUTH_CLIENT_SECRET"}, {"TS_API_CLIENT_ID", "TS_API_CLIENT_SECRET"}, {"TS_OAUTH_CLIENT_ID", "TS_OAUTH_CLIENT_SECRET"}},
		Labels: [2]string{"Client ID", "Client secret"},
		Shapes: [2]*regexp.Regexp{nil, regexp.MustCompile(`^tskey-client-[A-Za-z0-9-]+$`)},
		Wrong:  [2]string{"", "A client secret starts with tskey-client-"},
		Strict: [2]bool{false, true}, Guard: 1, OneHour: true},
	// The API key only sends data in. The application key reads and changes things.
	{Provider: "datadog", Title: "Datadog key pair", Names: [][2]string{{"DD_API_KEY", "DD_APP_KEY"}, {"DATADOG_API_KEY", "DATADOG_APP_KEY"}},
		Labels: [2]string{"API key", "Application key"},
		Shapes: [2]*regexp.Regexp{regexp.MustCompile(`^[0-9a-f]{32}$`), regexp.MustCompile(`^[0-9a-f]{40}$`)},
		Guard:  1},
	// Docker Hub takes a token only with the account it belongs to. An
	// organization's token goes with the organization's name. A password can
	// stand where the token does, so the token's shape is not insisted on.
	{Provider: "docker", Title: "Docker Hub login", Names: [][2]string{{"DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN"}, {"DOCKER_HUB_USERNAME", "DOCKER_HUB_TOKEN"}},
		Labels: [2]string{"Username", "Access token"},
		Shapes: [2]*regexp.Regexp{nil, regexp.MustCompile(`^dckr_(?:pat|oat)_[A-Za-z0-9_-]+$`)},
		Guard:  1, Open: [2]bool{true, false}},
	// A service principal with a secret: Azure's SDKs read the AZURE_ names,
	// Terraform's providers the ARM_ ones. The client ID and the tenant ID look
	// alike, so their order decides. Microsoft doesn't document what a secret
	// looks like; the shape here is what its portal has made for some years,
	// and is only used to tell the secret from the IDs.
	{Provider: "azure", Title: "Azure service principal", Names: [][2]string{{"AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"}, {"ARM_CLIENT_ID", "ARM_CLIENT_SECRET"}},
		Labels: [2]string{"Client ID", "Client secret"},
		Shapes: [2]*regexp.Regexp{regexp.MustCompile(`^` + guid + `$`), regexp.MustCompile(`^[A-Za-z0-9_~.-]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}$`)},
		Wrong:  [2]string{"A client ID looks like 00000000-0000-0000-0000-000000000000", ""},
		Strict: [2]bool{true, false}, Guard: 1, Open: [2]bool{true, false},
		Extra: &Extra{Names: []string{"AZURE_TENANT_ID", "ARM_TENANT_ID"}, Label: "Tenant ID",
			Shape: regexp.MustCompile(`^(?:` + guid + `|[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+)$`),
			Wrong: "A tenant ID looks like 00000000-0000-0000-0000-000000000000, or is a domain such as contoso.onmicrosoft.com"}},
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

// Family finds the pair that name belongs to, as a half or as the extra, and
// the names of all its parts: AZURE_TENANT_ID_CI goes with AZURE_CLIENT_ID_CI
// and AZURE_CLIENT_SECRET_CI. extra is empty for a pair without one.
func Family(name string) (p *Pair, halves [2]string, extra string) {
	for i := range Pairs {
		p := &Pairs[i]
		for r, n := range p.Names {
			parts := []string{n[0], n[1]}
			if p.Extra != nil {
				parts = append(parts, p.Extra.Names[r])
			}
			for _, base := range parts {
				tail, ok := strings.CutPrefix(name, base)
				if !ok || tail != "" && tail[0] != '_' {
					continue
				}
				if p.Extra != nil {
					extra = p.Extra.Names[r] + tail
				}
				return p, [2]string{n[0] + tail, n[1] + tail}, extra
			}
		}
	}
	return nil, halves, ""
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
func (p *Pair) Said(h int) string { return said(p.Labels[h]) }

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

// family loads the values that go with t's own: the other half, and the extra
// where the pair has one. v and names are the two halves and then the extra.
func family(p *Pair, t *store.Token, value string, e Env) (v, names [3]string, secrets []redact.Secret, problem *Result) {
	mine := -1
	for _, n := range append([]string{t.Name}, t.Env...) {
		x, halves, extra := Family(n)
		if x != p || mine >= 0 {
			continue
		}
		names = [3]string{halves[0], halves[1], extra}
		for i, m := range names {
			if m == n {
				mine = i
			}
		}
	}
	labels := [3]string{p.Said(0), p.Said(1), ""}
	usual := p.Names[0][0] + " and " + p.Names[0][1]
	if p.Extra != nil {
		labels[2] = said(p.Extra.Label)
		usual = p.Names[0][0] + ", " + p.Names[0][1] + " and " + p.Extra.Names[0]
	}
	if mine < 0 {
		return v, names, nil, &Result{Status: "skipped", Message: "ocluso checks " + articled(p.Title) + " with all its parts, and can't tell from this name which ones go with it. Their usual names: " + usual}
	}
	if e.Lookup == nil {
		return v, names, nil, &Result{Status: "error", Message: "cannot load the other parts of the key"}
	}
	for i, n := range names {
		switch {
		case i == mine:
			v[i] = value
		case n != "":
			x, o, err := e.Lookup(n)
			if err != nil {
				return v, names, nil, &Result{Status: "skipped", Message: "this is one part of " + articled(p.Title) + "; store the " + labels[i] + " as " + n + " to check it"}
			}
			v[i] = x
			secrets = append(secrets, redact.Secret{Name: o.Name, Value: x})
		}
	}
	return v, names, secrets, nil
}

// said gives a label for inside a sentence: "tenant ID", but "API key" as it is.
func said(l string) string {
	if len(l) > 1 && l[1] >= 'A' && l[1] <= 'Z' {
		return l
	}
	return strings.ToLower(l[:1]) + l[1:]
}

// articled puts "a" or "an" before a title: "an Azure service principal".
func articled(title string) string {
	if strings.ContainsRune("AEIOU", rune(title[0])) {
		return "an " + title
	}
	return "a " + title
}

// dockerKey checks a Docker Hub token together with its username, by asking
// for a short-lived token that is not kept.
// https://docs.docker.com/reference/api/hub/latest/operations/AuthCreateAccessToken/
func dockerKey(ctx context.Context, t *store.Token, value string, e Env) Result {
	v, names, secrets, problem := family(PairFor("docker"), t, value, e)
	if problem != nil {
		return *problem
	}
	body, _ := json.Marshal(map[string]string{"identifier": v[0], "secret": v[1]})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api(t)+"/v2/auth/token", strings.NewReader(string(body)))
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, answer, err := send(e, req)
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	var r Result
	switch {
	case resp.StatusCode == 200 && strings.Contains(string(answer), "access_token"):
		r = Result{Status: "valid", Message: "accepted by Docker Hub, together with " + names[0]}
	case resp.StatusCode == 401:
		r = Result{Status: "invalid", Unsure: true, Message: "Docker Hub refused " + names[0] + " and " + names[1] + " together: one of them is wrong, or the token was deleted. An organization's token goes with the organization's name"}
	default:
		r = statusResult(resp, answer)
	}
	r.Message = redact.String(r.Message, secrets)
	return r
}

// azureKey checks a service principal by asking Microsoft for a token with
// its client ID and secret, in its tenant. That token is not kept.
// https://learn.microsoft.com/entra/identity-platform/v2-oauth2-client-creds-grant-flow
func azureKey(ctx context.Context, t *store.Token, value string, e Env) Result {
	p := PairFor("azure")
	v, names, secrets, problem := family(p, t, value, e)
	if problem != nil {
		return *problem
	}
	if !p.Extra.Shape.MatchString(v[2]) { // it becomes part of the address
		return Result{Status: "error", Message: names[2] + " is not a tenant ID. " + p.Extra.Wrong}
	}
	form := url.Values{"client_id": {v[0]}, "client_secret": {v[1]}, "grant_type": {"client_credentials"}, "scope": {"https://graph.microsoft.com/.default"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api(t)+"/"+url.PathEscape(v[2])+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, body, err := send(e, req)
	if err != nil {
		return Result{Status: "error", Message: err.Error()}
	}
	var answer struct {
		Token string `json:"access_token"`
		Codes []int  `json:"error_codes"`
	}
	_ = json.Unmarshal(body, &answer)
	has := func(code int) bool {
		for _, c := range answer.Codes {
			if c == code {
				return true
			}
		}
		return false
	}
	// The numbers are Microsoft's: learn.microsoft.com/entra/identity-platform/reference-error-codes
	var r Result
	switch {
	case resp.StatusCode == 200 && answer.Token != "":
		r = Result{Status: "valid", Message: "accepted by Microsoft, with " + names[0] + " in " + names[2]}
	case has(7000222):
		r = Result{Status: "invalid", Message: "Microsoft says this client secret has expired. Make a new one for the app, then: ocluso rotate " + names[1]}
	case has(7000215):
		r = Result{Status: "invalid", Message: "Microsoft says this is not a secret of the app in " + names[0] + ". It wants the secret's Value, not its Secret ID"}
	case has(700016):
		r = Result{Status: "invalid", Unsure: true, Message: "Microsoft found no app with the ID in " + names[0] + " in this tenant: the client ID or the tenant ID is wrong"}
	case has(90002):
		r = Result{Status: "invalid", Unsure: true, Message: "Microsoft knows no tenant with the ID in " + names[2]}
	case has(53003):
		r = Result{Status: "error", Message: "a Conditional Access policy of the tenant blocks sign-in from here, so ocluso can't tell whether the secret works"}
	case resp.StatusCode == 400 || resp.StatusCode == 401:
		r = Result{Status: "invalid", Unsure: true, Message: "Microsoft refused this service principal" + codes(answer.Codes)}
	default:
		r = statusResult(resp, body)
	}
	r.Message = redact.String(r.Message, secrets)
	return r
}

// codes names Microsoft's error numbers, which can be looked up. Its own text
// is left out: it repeats what was sent.
func codes(n []int) string {
	if len(n) == 0 {
		return ""
	}
	out := make([]string, len(n))
	for i, c := range n {
		out[i] = "AADSTS" + strconv.Itoa(c)
	}
	return " (" + strings.Join(out, ", ") + ")"
}

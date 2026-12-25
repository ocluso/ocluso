package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/redact"
	"github.com/ocluso/ocluso/internal/standin"
	"github.com/ocluso/ocluso/internal/store"
)

// The places besides GitHub that `ocluso send` can write to (see sites.go for
// what is special about each). Ocluso talks to their HTTPS API itself: their
// tools can't tell when a value was changed, and some only take it as an
// argument. It signs in with a token the user keeps in ocluso, never with the
// tool's own login, and sends both only to that vendor's address.

// there is what a place looks like just before something is sent to it.
type there struct {
	place  string // its name, as the vendor writes it
	what   string // "a private project"
	who    string // who can use and read the key there
	when   string // when the new value counts
	also   string // what else would be replaced
	exists bool   // there is a value with that name
	day    string // its last change, for people; "" = not known
	// state changes when the value is changed there; "" = it can't be told.
	state string
	vague bool // state also changes for other reasons
	id    string
	in    string // the project's id, or the account it is in
	num   int
}

type outside interface {
	look(c store.Copy) (there, error)
	// put stores value and returns the state from then on, "" if it can't be told.
	put(c store.Copy, was there, value string) (string, error)
}

// site is a vendor. Its id is the one in "vercel:shop", and its provider in checks.
type site struct {
	id, label string
	api       string   // the only address its token and the key go to
	form      string   // how a place is written
	vars      []string // the variable its token is usually in, for its tool
	tool      string
	page      string   // where to make a token
	env       string   // --env if none is given
	envs      []string // what --env can be; nil = there is no --env
	scoped    bool     // --env is free text
	rights    string   // what the token must be allowed to do
	parse     func(rest string) (string, bool)
	open      func(x *siteAPI) outside
}

// siteOf is the vendor in "vercel:shop", nil for GitHub and everything else.
func siteOf(place string) *site {
	id, _, ok := strings.Cut(place, ":")
	for i := range sites {
		if ok && sites[i].id == strings.ToLower(id) {
			return &sites[i]
		}
	}
	return nil
}

func siteNames() string {
	var l []string
	for _, s := range sites {
		l = append(l, s.id)
	}
	return strings.Join(l, ", ")
}

// siteForms says how each place is written, for the help.
func siteForms() string {
	var l []string
	for _, s := range sites {
		l = append(l, s.label+" ("+s.form+")")
	}
	return strings.Join(l, "; ")
}

// parseSite reads vercel:shop and the like.
func parseSite(s string) (*site, string, error) {
	st := siteOf(s)
	if st == nil {
		return nil, "", nil
	}
	_, rest, _ := strings.Cut(s, ":")
	p, ok := st.parse(strings.TrimSuffix(rest, "/"))
	if !ok || len(p) > 180 || printable(p) != p {
		return st, "", fmt.Errorf("write it as %s", st.form)
	}
	return st, st.id + ":" + p, nil
}

var siteVarRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,254}$`)

// siteCopyOK reports whether c, from a file, is a copy ocluso could have made.
func siteCopyOK(c store.Copy) bool {
	s, place, err := parseSite(c.Place)
	if s == nil || err != nil || place != c.Place || c.App != "" || !siteVarRe.MatchString(c.Secret) || c.Login != "" && validName(c.Login) != nil {
		return false
	}
	return s.envOK(c.Env) && (s.env == "" || c.Env != "")
}

func (s *site) envOK(e string) bool {
	if s.scoped {
		return len(e) <= 255 && printable(e) == e
	}
	return e == "" || contains(s.envs, e)
}

// --- signing in -----------------------------------------------------------------

// signsIn reports whether t can be a token for s. A key of another provider
// never is, whatever it is called.
func (s *site) signsIn(t *store.Token) bool {
	plain := t.AWSProfile == "" && t.Kube == nil && t.KeyFile == nil && t.BaseURL == "" && t.Login == ""
	return plain && (t.Provider == s.id || t.Provider == "" || t.Provider == "custom") && (t.APIURL == "" || s.id == "gitlab")
}

// siteBase is where t may be sent: the vendor, or the user's own GitLab.
func (s *site) siteBase(t *store.Token, place string) (string, error) {
	if s.id != "gitlab" {
		return s.api, nil
	}
	want := firstNonEmpty(gitlabHost(place), "gitlab.com")
	base := strings.TrimRight(firstNonEmpty(t.APIURL, "https://gitlab.com"), "/")
	u, err := url.Parse(base)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.EqualFold(u.Host, want) {
		return "", fmt.Errorf("%s is not a token for %s. The address of a GitLab server belongs to its token: ocluso add NAME --provider gitlab --api-url https://%s", t.Name, want, want)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("the address of %s doesn't start with https, so no key is sent there", t.Name)
	}
	return base, nil
}

// siteLogin chooses the token that signs in to s: the one named, the one this
// folder uses, or the only one there is.
func (a *App) siteLogin(f *store.File, s *site, place, named string) (*store.Token, string, error) {
	if named != "" {
		t := f.Get(named)
		if t == nil {
			return nil, "", fmt.Errorf("%s, which signs in to %s, isn't in ocluso any more. Name another one: --login NAME", named, s.label)
		}
		if !s.signsIn(t) {
			return nil, "", fmt.Errorf("%s is not a token for %s", named, s.label)
		}
		base, err := s.siteBase(t, place)
		return t, base, err
	}
	var found []string
	for _, t := range f.Tokens {
		fits := t.Provider == s.id
		for _, v := range t.EnvFor(s.tool) {
			fits = fits || contains(s.vars, v)
		}
		// A repository's own entry could belong to somebody else's account.
		if !fits || !s.signsIn(t) || t.Repo != "" {
			continue
		}
		if _, err := s.siteBase(t, place); err == nil {
			found = append(found, t.Name)
		}
	}
	sel := applyUses(f, ".", s.tool, found, nil, false, false)
	for _, v := range s.vars {
		if n := sel.aliases[v]; n != "" {
			return a.siteLogin(f, s, place, n)
		}
	}
	switch len(found) {
	case 1:
		return a.siteLogin(f, s, place, found[0])
	case 0:
		add, page := "ocluso add "+s.vars[0], s.page
		if h := gitlabHost(place); s.id == "gitlab" && h != "" && h != "gitlab.com" {
			add, page = add+" --provider gitlab --api-url https://"+h, "https://"+h+"/-/user_settings/personal_access_tokens"
		}
		return nil, "", fmt.Errorf("this needs a %s token in ocluso, which signs in there (%s). Make one at %s, then run: %s", s.label, s.rights, page, add)
	}
	sort.Strings(found)
	return nil, "", fmt.Errorf("several keys can sign in to %s: %s. Say which one: --login %s", s.label, strings.Join(found, ", "), found[0])
}

// openSite signs in to the site of c. The name of the token is noted in c, so
// that a later rotation uses the same one.
func (a *App) openSite(f *store.File, s *site, c *store.Copy, signedIn map[string]*siteAPI) (outside, *siteAPI, error) {
	t, base, err := a.siteLogin(f, s, c.Place, c.Login)
	if err != nil {
		return nil, nil, err
	}
	c.Login = t.Name
	if x := signedIn[s.id+" "+t.Name]; x != nil { // one Touch ID prompt is enough
		return s.open(x), x, nil
	}
	a.askFor = "ocluso send: sign in to " + s.label
	r, err := a.resolveTokens(f, []string{t.Name}, nil, true, s.tool)
	if err != nil {
		return nil, nil, err
	}
	value := ""
	for _, x := range r.secrets {
		if x.Name == t.Name {
			value = x.Value
		}
	}
	if err := copyRefused(t, value); err != nil {
		return nil, nil, err
	}
	if value == "" || validateValue(value) != nil {
		return nil, nil, fmt.Errorf("%s can't be used to sign in to %s", t.Name, s.label)
	}
	tr, err := standin.Transport(nil)
	if err != nil {
		return nil, nil, err
	}
	a.audit(audit.Entry{Event: "access", Via: "send", Tokens: r.names, Command: s.tool}, r.secrets...)
	x := &siteAPI{site: s, login: t.Name, base: base, tr: tr, hide: r.secrets, header: "Authorization", auth: "Bearer " + value}
	switch s.id {
	case "gitlab":
		x.header, x.auth = "PRIVATE-TOKEN", value
	case "fly": // as superfly/fly-go's tokens package writes it
		var mac []string
		v := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(value, "FlyV1 "), "Bearer "))
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			x.hide = append(x.hide, redact.Secret{Name: t.Name, Value: p})
			if strings.HasPrefix(p, "fm1") || strings.HasPrefix(p, "fm2_") {
				mac = append(mac, p)
			}
		}
		if x.auth = "Bearer " + v; len(mac) > 0 {
			x.auth = "FlyV1 " + strings.Join(mac, ",")
		}
	}
	x.print = func(v string) string {
		f, err := a.load()
		if err != nil {
			return ""
		}
		return f.Fingerprint(v)
	}
	signedIn[s.id+" "+t.Name] = x
	return s.open(x), x, nil
}

// --- talking to it ----------------------------------------------------------------

type siteAPI struct {
	site         *site
	login        string // the token's name
	base         string
	header, auth string
	tr           *http.Transport
	hide         []redact.Secret
	mute         bool                  // repeat nothing the vendor says: the key is too short to be found in it
	print        func(v string) string // see store.File.Fingerprint
}

// siteError is an answer other than success.
type siteError struct {
	code int // HTTP status; 0 = no usable answer
	says string
	msg  string
}

func (e siteError) Error() string { return e.msg }

func answered(err error, code int) bool {
	var e siteError
	return errors.As(err, &e) && e.code == code
}

// apiPath joins the parts of an address; each is one part, whatever is in it.
func apiPath(parts ...string) string {
	s := ""
	for _, p := range parts {
		s += "/" + url.PathEscape(p)
	}
	return s
}

func (x *siteAPI) call(method, path string, q url.Values, body, into any) error {
	label := x.site.label
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	addr := x.base + path
	if len(q) > 0 {
		addr += "?" + q.Encode()
	}
	var send io.Reader
	if body != nil {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(body); err != nil {
			return siteError{msg: "the request to " + label + " could not be made"}
		}
		send = &b
	}
	req, err := http.NewRequestWithContext(ctx, method, addr, send)
	if err != nil {
		return siteError{msg: "the request to " + label + " could not be made"}
	}
	req.Header.Set(x.header, x.auth)
	req.Header.Set("User-Agent", "ocluso")
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// The transport itself, not a client: it follows no redirects.
	r, err := x.tr.RoundTrip(req)
	if err != nil {
		why := "no connection"
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() || ctx.Err() != nil {
			why = "no answer in time"
		}
		if strings.Contains(err.Error(), "certificate") {
			why = "its certificate is not trusted on this computer"
		}
		return siteError{msg: label + " can't be reached: " + why}
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	code := r.StatusCode
	if code/100 == 3 {
		return siteError{code: code, msg: fmt.Sprintf("%s answered with a redirect (HTTP %d), which ocluso doesn't follow. Was it renamed or moved there? Then use its new name", label, code)}
	}
	if code/100 != 2 {
		return x.refused(code, vendorText(raw))
	}
	if into != nil && (err != nil || json.Unmarshal(raw, into) != nil) {
		return siteError{msg: label + "'s answer could not be read"}
	}
	return nil
}

// refused turns an answer into an error. says is the vendor's own text.
func (x *siteAPI) refused(code int, says string) error {
	label := x.site.label
	e := siteError{code: code, says: says}
	switch code {
	case 401:
		e.msg = fmt.Sprintf("%s does not accept %s, which signs in there (HTTP 401). Replace it: ocluso rotate %s", label, x.login, x.login)
	case 403:
		e.msg = fmt.Sprintf("%s says that %s may not do this (HTTP 403). It needs: %s", label, x.login, x.site.rights)
	case 429:
		e.msg = label + " asks to wait a little (HTTP 429)"
	default:
		e.msg = fmt.Sprintf("%s refused (HTTP %d)", label, code)
	}
	says = printable(redact.String(says, x.hide))
	if len(says) > 200 {
		says = strings.ToValidUTF8(says[:200], "") + "…"
	}
	if says != "" && !x.mute {
		e.msg += ". " + label + " says: " + says
	}
	return e
}

// vendorText finds the words in an error answer. Every vendor puts them
// somewhere else: {"error":{"message"}}, {"errors":[{"message"}]},
// {"message":{"value":["is invalid"]}}.
func vendorText(raw []byte) string {
	var doc any
	if json.Unmarshal(raw, &doc) != nil {
		return ""
	}
	var out []string
	var walk func(v any, in bool)
	walk = func(v any, in bool) {
		switch v := v.(type) {
		case string:
			if in && v != "" && !contains(out, v) {
				out = append(out, v)
			}
		case []any:
			for _, y := range v {
				walk(y, in)
			}
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				switch k {
				case "message", "msg", "error", "errors", "error_description":
					if _, text := v[k].(string); text || k == "message" {
						walk(v[k], true)
					} else {
						walk(v[k], false)
					}
				case "value", "key", "base": // GitLab: which field is wrong
					if l, ok := v[k].([]any); ok && in {
						out = append(out, k)
						walk(l, true)
					}
				}
			}
		}
	}
	walk(doc, false)
	return strings.Join(out, " ")
}

// settled asks for the state until it is another one than before: a vendor may
// still answer with the old one right after a change.
func settled(o outside, c store.Copy, before string) string {
	for try := 0; try < 4; try++ {
		time.Sleep(time.Duration(try) * 500 * time.Millisecond)
		if now, err := o.look(c); err == nil && now.exists && now.state != before {
			return now.state
		}
	}
	return ""
}

// --- sending ------------------------------------------------------------------------

// sendSite is `ocluso send NAME vercel:shop` and the like.
func (a *App) sendSite(f *store.File, t *store.Token, p *args) error {
	s, place, err := parseSite(p.pos[1])
	if err != nil {
		return usageError{err.Error()}
	}
	c := store.Copy{Place: place, Secret: p.str("as"), Env: strings.TrimSpace(p.str("env")), Login: p.str("login")}
	switch {
	case p.has("app"):
		return usagef("--app is for GitHub")
	case p.has("all-branches") && s.id != "gitlab":
		return usagef("--all-branches is for GitLab")
	case p.has("env") && !s.scoped && s.envs == nil:
		return usagef("%s has no environments to choose from. Name the place itself: %s", s.label, s.form)
	case p.has("env") && (c.Env == "" || !s.envOK(c.Env)):
		if s.scoped {
			return usagef("--env needs the name of an environment")
		}
		return usagef("for %s, --env is %s", s.label, orList(s.envs))
	case looksLikeKey(p.str("as")) || p.has("as") && !siteVarRe.MatchString(c.Secret):
		return usagef("--as is the name of the variable at %s: letters, digits and _", s.label)
	}
	if c.Env == "" {
		c.Env = s.env
	}
	if s.id == "gitlab" && c.Env == "*" {
		c.Env = "" // everywhere
	}
	if c.Secret == "" {
		c.Secret = store.DefaultEnvName(t.Name)
		if len(t.Env) > 0 {
			c.Secret = t.Env[0]
		}
	}
	if s.id == "supabase" && strings.HasPrefix(c.Secret, "SUPABASE_") {
		return usagef("Supabase doesn't allow secrets that start with SUPABASE_. Give it another name there: --as MY_%s", strings.TrimPrefix(c.Secret, "SUPABASE_"))
	}
	if err := sendable(t); err != nil {
		return err
	}
	if !a.stdinTTY() && !p.has("yes") {
		return errors.New("nothing was sent: re-run with --yes, or in a terminal, where it can ask you")
	}
	if s.id == "gitlab" && f.Settings.PrintKey == "" { // what is there is recognised by its fingerprint
		if err := a.update(func(f *store.File) error { f.EnsurePrintKey(); return nil }); err != nil {
			return err
		}
	}
	o, x, err := a.openSite(f, s, &c, map[string]*siteAPI{})
	if err != nil {
		return err
	}
	if g, ok := o.(*gitlabSite); ok {
		g.allBranches = p.has("all-branches")
	}
	was, err := o.look(c)
	if err != nil {
		return err
	}
	c.Place = was.place
	ours := false
	for _, k := range t.Copies {
		ours = ours || k.Same(c) && was.exists && was.state != "" && k.Seen == was.state
	}
	if !ours {
		a.printf("%s goes to %s, %s. %s signs in there.\n%s\n", t.Name, printable(c.String()), printable(was.what), c.Login, printable(was.who))
		if pre := publicStart(c.Secret); pre != "" {
			a.printf("CAREFUL: many website tools put variables that start with %s into the pages everybody can download.\n", pre)
		}
		a.printf("%s\n", printable(was.when))
		if was.exists {
			day := ""
			if was.day != "" {
				day = ", changed on " + printable(was.day)
			}
			a.printf("There already is a value with that name%s. It will be replaced; %s can't bring the old value back.\n", day, s.label)
			if was.also != "" {
				a.printf("%s\n", printable(was.also))
			}
			if p.has("yes") && !p.has("force") {
				return errors.New("nothing was sent: to replace that value without being asked, add --force")
			}
		}
		if !p.has("yes") && !a.confirm("Send it?") {
			return exitError{exitErr, "Nothing was sent."}
		}
	}
	v, read, err := a.valueToSend(t, c.Place)
	if err != nil {
		return err
	}
	sent, err := a.putSite(o, x, t.Name, c, was, v, read)
	if err != nil {
		return fmt.Errorf("sending %s: %w", t.Name, err)
	}
	a.printf("Sent %s to %s. When you replace the key with ocluso, that copy is replaced too.\n", t.Name, printable(c.String()))
	if ours {
		a.printf("%s\n", printable(was.when))
	} else if was.vague || sent.Seen == "" {
		a.printf("Ocluso can't always tell whether somebody else changed it there. When in doubt, it asks you first.\n")
	}
	return nil
}

// publicStart returns the start of a variable name that makes it public.
func publicStart(n string) string {
	for _, p := range []string{"NEXT_PUBLIC_", "NUXT_PUBLIC_", "EXPO_PUBLIC_", "PUBLIC_", "VITE_", "REACT_APP_", "GATSBY_"} {
		if strings.HasPrefix(n, p) {
			return p
		}
	}
	return ""
}

func orList(l []string) string {
	if len(l) < 2 {
		return strings.Join(l, "")
	}
	return strings.Join(l[:len(l)-1], ", ") + " or " + l[len(l)-1]
}

// putSite sends value and notes the copy, one at a time like putCopy.
func (a *App) putSite(o outside, x *siteAPI, name string, c store.Copy, was there, value string, read time.Time) (store.Copy, error) {
	return a.whileCurrent(name, read, func() (store.Copy, error) {
		x.hide = append([]redact.Secret{{Name: "key", Value: value}}, x.hide...)
		x.mute = len(value) < redact.MinSecretLen
		var err error
		c.Seen, err = o.put(c, was, value)
		var e siteError
		if errors.As(err, &e) && (e.code == 0 || e.code >= 500) {
			return c, fmt.Errorf("%w. Ocluso can't tell whether the key arrived", err)
		}
		if err == nil && was.state != "" && c.Seen != "" {
			a.carry(name, c, was.state)
		}
		return c, err
	})
}

// carry notes c's new state for other copies that share it: their own value is
// what it was, but the vendor has one date or version for all of them.
func (a *App) carry(name string, c store.Copy, before string) {
	if err := a.update(func(f *store.File) error {
		for _, t := range f.Tokens {
			for i, k := range t.Copies {
				shares := false
				switch siteOf(c.Place).id {
				case "cloudflare": // the Worker's version
					shares = k.Secret != c.Secret
				case "netlify": // the variable's date
					shares = k.Secret == c.Secret && k.Env != c.Env
				case "vercel": // one variable for several targets: they got this value too
					shares = k.Secret == c.Secret && k.Env != c.Env && t.Name == name
				}
				if shares && !k.ByHand() && k.Place == c.Place && k.Seen == before {
					t.Copies[i].Seen = c.Seen
				}
			}
		}
		return nil
	}); err != nil { // then ocluso asks before it replaces those
		a.eprintf("ocluso: warning: %v\n", err)
	}
}

// refreshSite replaces one old copy of t after a rotation. again is the
// command that would do it if this doesn't.
func (a *App) refreshSite(f *store.File, t *store.Token, c store.Copy, value string, read time.Time, signedIn map[string]*siteAPI) (when, again string, err error) {
	again = "ocluso send " + t.Name
	s, _, err := parseSite(c.Place)
	if err != nil {
		return "", again, err
	}
	// Sending the copy before this one may have changed what is noted for it.
	if now, err := a.load(); err == nil && now.Get(t.Name) != nil {
		for _, k := range now.Get(t.Name).Copies {
			if k.Same(c) {
				c = k
			}
		}
	}
	o, x, err := a.openSite(f, s, &c, signedIn)
	if err != nil {
		return "", again, err
	}
	was, err := o.look(c)
	if err != nil {
		return "", again, err
	}
	asked := sendAgainCmd(t.Name, c) + " --login " + c.Login + "   Or stop tracking it: " + forgetCmd(t.Name, c)
	switch {
	case !was.exists:
		return "", asked, fmt.Errorf("it isn't at %s any more, or %s can't see it", s.label, c.Login)
	case c.Seen == "" || was.state == "" || was.vague && was.state != c.Seen:
		q := fmt.Sprintf("%s can't tell whether somebody else changed %s. Replace it with the new %s?", s.label, printable(c.String()), t.Name)
		if !a.stdinTTY() || !a.confirm(q) {
			return "", asked, fmt.Errorf("ocluso can't tell whether somebody else changed it at %s", s.label)
		}
	case was.state != c.Seen:
		return "", asked, fmt.Errorf("it was changed at %s since ocluso last sent it, by somebody else or by an attempt that was cut off", s.label)
	}
	_, err = a.putSite(o, x, t.Name, c, was, value, read)
	return was.when, again, err
}

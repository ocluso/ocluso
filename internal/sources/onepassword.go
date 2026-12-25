package sources

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Finding a key in 1Password: from the private link of an item, from a vault
// and item name, or by matching variable names to a whole vault.
//
// `op item get --format json` includes the values. They pass through the JSON
// reader, which has no field to put them in, and are never kept or returned.

// Item is a 1Password item without its values.
type Item struct {
	Title, Vault string
	Fields       []Field // those that could be a key
}

// Field is one field of an item.
type Field struct {
	Label, Section string // as shown to people; may be empty
	Concealed      bool
	Ref            string // reference by IDs, which survives renaming

	named   string // op's own reference, by names
	builtin bool   // every item of this kind has it, so its label says little
}

// Name is how to show the field, and what --field accepts.
func (f Field) Name() string {
	if f.Section != "" {
		return f.Section + "/" + f.Label
	}
	return f.Label
}

// filled notes that a value is there, without keeping it.
type filled bool

func (f *filled) UnmarshalJSON(b []byte) error {
	*f = string(b) != `""` && string(b) != "null"
	return nil
}

type opItem struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Vault    struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"vault"`
	Fields []struct {
		ID        string `json:"id"`
		Type      string `json:"type"`
		Purpose   string `json:"purpose"`
		Label     string `json:"label"`
		Reference string `json:"reference"`
		Value     filled `json:"value"`
		Section   struct {
			ID    string `json:"id"`
			Label string `json:"label"`
		} `json:"section"`
	} `json:"fields"`
}

func (x *opItem) item(account string) Item {
	it := Item{Title: label(x.Title), Vault: label(x.Vault.Name)}
	for _, f := range x.Fields {
		if !f.Value || f.Type == "OTP" || f.Purpose == "NOTES" {
			continue
		}
		ref := "op://" + x.Vault.ID + "/" + x.ID + "/"
		if opRe.MatchString(f.Section.ID) {
			ref += f.Section.ID + "/"
		}
		ref += f.ID
		if account != "" {
			ref += "?account=" + account
		}
		if _, err := Parse(ref); err != nil {
			continue
		}
		it.Fields = append(it.Fields, Field{Label: label(f.Label), Section: label(f.Section.Label), Concealed: f.Type == "CONCEALED", Ref: ref,
			named: f.Reference, builtin: f.Purpose != "" || common[normal(f.Label)]})
	}
	return it
}

// common labels say nothing about which key it is.
var common = map[string]bool{"credential": true, "password": true, "username": true, "token": true, "key": true, "secret": true, "apikey": true,
	"hostname": true, "host": true, "server": true, "port": true, "url": true, "website": true, "type": true, "filename": true, "email": true, "database": true}

// label makes a name from 1Password safe to show: a teammate typed it.
func label(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsGraphic(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80]) + "…"
	}
	return strings.TrimSpace(s)
}

// same compares names the way people vary them: STRIPE_KEY, "Stripe key".
func same(a, b string) bool { return normal(a) == normal(b) && normal(a) != "" }

func normal(s string) string {
	return strings.NewReplacer(" ", "", "-", "", "_", "").Replace(strings.ToLower(s))
}

// Pick returns the field that is certainly meant for one of names: the only
// one with such a label, else the only concealed one.
func (it *Item) Pick(names ...string) (Field, bool) {
	var byLabel, hidden []Field
	for _, f := range it.Fields {
		for _, n := range names {
			if same(f.Label, n) {
				byLabel = append(byLabel, f)
				break
			}
		}
		if f.Concealed {
			hidden = append(hidden, f)
		}
	}
	for _, l := range [][]Field{byLabel, hidden} {
		if len(l) > 0 {
			return l[0], len(l) == 1
		}
	}
	return Field{}, false
}

// Choose returns the field the user named, by label or section/label.
func (it *Item) Choose(name string) (Field, error) {
	var hits []Field
	for _, f := range it.Fields {
		if f.Name() == name {
			return f, nil
		}
		if same(f.Label, name) || same(f.Name(), name) {
			hits = append(hits, f)
		}
	}
	if len(hits) == 1 {
		return hits[0], nil
	}
	return Field{}, fmt.Errorf("%s has %d fields called %q; its fields: %s", it.Title, len(hits), label(name), it.names())
}

func (it *Item) names() string {
	var out []string
	for _, f := range it.Fields {
		out = append(out, f.Name())
	}
	return strings.Join(out, ", ")
}

const (
	idPat   = `[a-z0-9]{26}`
	hostPat = `(?:[a-z0-9][a-z0-9-]*\.)+1password\.(?:com|ca|eu)`
)

var (
	idRe   = regexp.MustCompile(`^` + idPat + `$`)
	hostRe = regexp.MustCompile(`^` + hostPat + `$`)
	// An account is a sign-in address or an ID.
	accountRe = regexp.MustCompile(`^(?:` + hostPat + `|[A-Za-z0-9]{26})$`)
)

// IsItem reports whether s names a whole 1Password item, not one field: a
// link, or op://vault/item.
func IsItem(s string) bool {
	if rest, ok := strings.CutPrefix(s, "op://"); ok {
		path, _, _ := strings.Cut(rest, "?")
		return strings.Count(path, "/") == 1
	}
	low := strings.ToLower(s)
	return strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "onepassword://")
}

type place struct{ vault, item, account string }

// parseItem reads a private link ("Copy Private Link") or op://vault/item.
// The link is only taken apart here; nothing is fetched from it.
func parseItem(s string) (place, error) {
	if rest, ok := strings.CutPrefix(s, "op://"); ok && len(s) < 1000 {
		path, account, err := opQuery(rest, false)
		if err != nil {
			return place{}, err
		}
		ps, err := parts(path, opRe, 2, 2)
		if err != nil {
			return place{}, fmt.Errorf("1Password reference: %w (example: op://Engineering/Stripe)", err)
		}
		return place{ps[0], ps[1], account}, nil
	}
	u, err := url.Parse(s)
	if err != nil || len(s) > 1000 || u.Scheme != "https" || u.User != nil || u.Port() != "" || !hostRe.MatchString(u.Host) {
		return place{}, errors.New("that is not a 1Password link. In the 1Password app, open the item and choose ⋮ > Copy Private Link")
	}
	if strings.HasPrefix(u.Host, "share.") {
		return place{}, errors.New("that is a share link, which the 1Password CLI can't read. If the item is in a vault you can see, open it in the 1Password app and choose ⋮ > Copy Private Link. If not, open the link, save the item to a vault of yours and use that one")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || !strings.HasPrefix(u.Host, "start.") || u.Path != "/open/i" {
		return place{}, errors.New("that is not the link of an item. In the 1Password app, open the item and choose ⋮ > Copy Private Link")
	}
	p := place{vault: q.Get("v"), item: q.Get("i"), account: q.Get("h")}
	if !idRe.MatchString(p.vault) || !idRe.MatchString(p.item) {
		return place{}, errors.New("the link is not complete. Put it in quotes: --from 'https://start.1password.com/open/i?…'")
	}
	if p.account == "" {
		p.account = q.Get("a")
	}
	if p.account != "" && !accountRe.MatchString(p.account) {
		return place{}, errors.New("the link does not point to a 1Password account")
	}
	return p, nil
}

// opQuery splits the options off the end of an op:// reference. attribute and
// ssh-format are 1Password's own; account is ocluso's, because 1Password's
// references can't say which account they belong to.
func opQuery(rest string, options bool) (path, account string, err error) {
	path, query, has := strings.Cut(rest, "?")
	if !has {
		return path, "", nil
	}
	seen, own := map[string]bool{}, []string{}
	for _, kv := range strings.Split(query, "&") {
		k, v, _ := strings.Cut(kv, "=")
		ok := false
		switch k {
		case "account":
			account = v
			ok = accountRe.MatchString(v)
		case "attribute", "attr":
			k = "attribute"
			ok = options && attributes[v]
		case "ssh-format":
			ok = options && v == "openssh"
		}
		if !ok || seen[k] {
			return "", "", errors.New("after ? only account=NAME.1password.com, attribute=… and ssh-format=openssh are allowed, once each")
		}
		seen[k] = true
		if k != "account" {
			own = append(own, k+"="+v)
		}
	}
	if len(own) > 0 {
		path += "?" + strings.Join(own, "&")
	}
	return path, account, nil
}

var attributes = map[string]bool{"type": true, "value": true, "id": true, "purpose": true, "otp": true, "content": true, "size": true, "name": true}

// Locate looks up the item behind a private link or op://vault/item. It can
// make 1Password ask for approval.
func Locate(s string, o Options) (*Item, error) {
	p, err := parseItem(s)
	if err != nil {
		return nil, err
	}
	items, err := opItems(o, nil, 0, p.account, "item", "get", p.item, "--vault", p.vault)
	if err != nil {
		return nil, err
	}
	if len(items) != 1 || idRe.MatchString(p.item) && items[0].ID != p.item && !strings.EqualFold(items[0].Title, p.item) {
		return nil, errUnexpected
	}
	it := items[0].item(p.account)
	if len(it.Fields) == 0 {
		return nil, &Error{NoField, it.Title + " has no filled-in field that could be a key"}
	}
	return &it, nil
}

// opItems runs op and reads the items it prints: one, a list, or several one
// after the other.
//
// If op fails on some of them, the others are returned with the error.
func opItems(o Options, stdin []byte, limit time.Duration, account string, args ...string) ([]opItem, error) {
	s := ByID("op")
	names := append([]string{}, args...)
	c := &call{}
	if account != "" {
		args = append(args, "--account", account)
		c.signIn = "op signin --account " + account
	}
	path := searchPath(o)
	bin := s.find(path)
	if bin == "" {
		return nil, s.notInstalled()
	}
	env := s.environ(c, path)
	pr, pw := io.Pipe()
	var items []opItem
	done := make(chan error, 1)
	go func() {
		var err error
		items, err = decodeItems(pr)
		io.Copy(io.Discard, pr) // so op is never stuck writing
		done <- err
	}()
	one.Lock()
	stderr, err := s.exec(bin, append(args, "--format", "json"), env, o, stdin, pw, limit)
	one.Unlock()
	pw.Close()
	derr := <-done
	var known *Error
	switch {
	case errors.As(err, &known):
		return nil, err
	case err != nil:
		err = s.explain(stderr, nil, env, c.signIn, names, err)
		if errors.As(err, &known) && known.Kind == Failed { // the text was written next to values
			err = &Error{Failed, "op could not list the items; try it yourself: op vault list"}
		}
		return items, err
	case derr != nil:
		return nil, errUnexpected
	}
	return items, nil
}

const otherAccount = "If it is in another 1Password account, add ?account=NAME.1password.com to the reference, or set OP_ACCOUNT"

func decodeItems(r io.Reader) ([]opItem, error) {
	br := bufio.NewReader(r)
	for {
		b, err := br.Peek(1)
		if err == io.EOF {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if b[0] != ' ' && b[0] != '\n' && b[0] != '\r' && b[0] != '\t' {
			break
		}
		br.Discard(1)
	}
	first, _ := br.Peek(1)
	dec := json.NewDecoder(br)
	list := first[0] == '['
	if list {
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
	}
	var out []opItem
	for !list || dec.More() {
		var x opItem
		err := dec.Decode(&x)
		if err == io.EOF && !list {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		if x.ID == "" {
			return out, errors.New("no id")
		}
		out = append(out, x)
	}
	_, err := dec.Token() // the closing bracket: a list cut short is no answer
	return out, err
}

// Match is a key found for a variable.
type Match struct {
	Name        string // the variable
	Ref         string // by names where that is unambiguous, so people can read it
	Item, Field string // for showing
}

// Matches is the result of Find. It holds no values.
type Matches struct {
	Found     []Match
	Ambiguous map[string][]Match // variable -> what it could be
	Missing   []string
	Unread    []string // titles of items that could not be read, so Missing may be wrong
}

// personal lists categories that never hold an app's keys. They are not read.
var personal = map[string]bool{"BANK_ACCOUNT": true, "CREDIT_CARD": true, "DOCUMENT": true, "DRIVER_LICENSE": true, "IDENTITY": true, "MEMBERSHIP": true,
	"OUTDOOR_LICENSE": true, "PASSPORT": true, "REWARD_PROGRAM": true, "SOCIAL_SECURITY_NUMBER": true, "MEDICAL_RECORD": true}

// Find matches variable names to the items of a 1Password vault. A field
// matches if its label, its item's title, or both together spell the name
// (STRIPE_KEY: "Stripe" with the field "key"). More than one hit is ambiguous.
//
// It starts op twice however many items there are, so there is at most one
// approval. Call it only when a person is waiting.
func Find(vault string, wanted []string, o Options) (*Matches, error) {
	vault, account := strings.TrimSpace(vault), ""
	if v, q, ok := strings.Cut(vault, "?account="); ok {
		vault, account = v, q
	}
	if vault == "" || len(vault) > 200 || vault[0] == '-' || vault != label(vault) || account != "" && !accountRe.MatchString(account) {
		return nil, errors.New("that is not the name of a 1Password vault; see them with: op vault list")
	}
	list, err := opItems(o, nil, 0, account, "item", "list", "--vault", vault)
	if err != nil {
		return nil, err
	}
	type ref struct {
		ID    string            `json:"id"`
		Vault map[string]string `json:"vault"`
	}
	var ask []ref
	titles := map[string]int{}
	for _, x := range list {
		titles[strings.ToLower(x.Title)]++
		if !personal[x.Category] {
			ask = append(ask, ref{x.ID, map[string]string{"id": x.Vault.ID}})
		}
	}
	m := &Matches{Ambiguous: map[string][]Match{}}
	var items []opItem
	if len(ask) > 0 && len(wanted) > 0 {
		in, _ := json.Marshal(ask)
		limit := min(person+time.Duration(len(ask))*500*time.Millisecond, 10*time.Minute)
		items, err = opItems(o, in, limit, account, "item", "get", "-")
		if err != nil && (len(items) == 0 || Passing(err)) {
			return nil, err
		}
		got := map[string]bool{}
		for _, x := range items {
			got[x.ID] = true
		}
		for _, x := range list {
			if !personal[x.Category] && !got[x.ID] {
				m.Unread = append(m.Unread, label(x.Title))
			}
		}
	}
	its := make([]Item, len(items))
	for i, x := range items {
		its[i] = x.item(account)
	}
	found := matchAll(wanted, its, func(i int, f Field) string {
		return its[i].readable(f, titles[strings.ToLower(items[i].Title)] == 1, account)
	})
	m.Found, m.Ambiguous, m.Missing = found.Found, found.Ambiguous, found.Missing
	return m, nil
}

// matchAll finds, for each wanted variable, the fields of items that could be
// meant. ref gives the reference to write down for a field of items[i].
func matchAll(wanted []string, items []Item, ref func(i int, f Field) string) *Matches {
	m := &Matches{Ambiguous: map[string][]Match{}}
	names := append([]string{}, wanted...)
	sort.Strings(names)
	for i, n := range names {
		if i > 0 && n == names[i-1] {
			continue
		}
		var hits []Match
		certain := true
		for j := range items {
			fs, ok := items[j].forName(n)
			certain = certain && ok
			for _, f := range fs {
				hits = append(hits, Match{n, ref(j, f), items[j].Title, f.Name()})
			}
		}
		switch {
		case len(hits) == 0:
			m.Missing = append(m.Missing, n)
		case len(hits) == 1 && certain:
			m.Found = append(m.Found, hits[0])
		default:
			m.Ambiguous[n] = hits
		}
	}
	return m
}

// forName returns the fields that may be meant for the variable n, and
// whether the choice within this item is clear.
func (it *Item) forName(n string) ([]Field, bool) {
	var fs, hidden []Field
	for _, f := range it.Fields {
		if same(f.Label, n) && !f.builtin || same(it.Title+f.Label, n) || f.Section != "" && same(it.Title+f.Section+f.Label, n) {
			fs = append(fs, f)
		}
		if f.Concealed {
			hidden = append(hidden, f)
		}
	}
	if len(fs) == 0 && same(it.Title, n) {
		if fs = hidden; len(fs) == 0 {
			fs = it.Fields
			return fs, false
		}
	}
	return fs, len(fs) <= 1
}

// readable prefers a reference by names, unless another item or field has the
// same name or 1Password's rules don't allow a character.
func (it *Item) readable(f Field, unique bool, account string) string {
	for _, o := range it.Fields {
		unique = unique && (o.Ref == f.Ref || !strings.EqualFold(o.named, f.named))
	}
	ref := f.named
	if account != "" {
		ref += "?account=" + account
	}
	if s, err := Parse(ref); unique && err == nil && s.ID == "op" {
		return ref
	}
	return f.Ref
}

// State says whether a manager can be used now.
type State struct {
	Status string // NotInstalled, SignedOut, Usable or Unknown
	Fix    string // the one thing to do, unless Usable
	Asks   bool   // ready, but the first read will ask for approval
}

// More values of State.Status.
const (
	Usable  = "ready"
	Unknown = "unknown"
)

const opSetting = "open the 1Password app and turn on Settings > Developer > Integrate with 1Password CLI"

// install returns the one step that installs s's tool.
func (s *Source) install() string {
	if s.ID != "op" {
		return "install the " + s.Name + " command-line tool (" + s.bins[0] + ")"
	}
	if runtime.GOOS == "darwin" {
		return "brew install 1password-cli"
	}
	return "install the 1Password CLI: https://www.1password.dev/cli/get-started/"
}

// Ready reports whether the manager with this ID is usable. In the
// background it runs nothing, so it can't cause a prompt; the status is then
// Unknown at best. Only 1Password's sign-in can be told without reading a key.
func Ready(id string, background bool, o Options) State {
	s := ByID(id)
	if s == nil {
		return State{Status: Unknown, Fix: "see the managers ocluso knows: ocluso sources"}
	}
	path := searchPath(o)
	bin := s.find(path)
	if bin == "" {
		return State{Status: NotInstalled, Fix: s.install()}
	}
	if background || s.ID != "op" {
		return State{Status: Unknown, Fix: s.SignIn}
	}
	if o.Timeout == 0 {
		o.Timeout = 15 * time.Second
	}
	env := s.environ(&call{}, path)
	one.Lock()
	defer one.Unlock()
	// https://www.1password.dev/cli/reference/commands/whoami/ fails if no
	// account is signed in. With the app integration that is normal before
	// the first read in a terminal, as long as there is an account.
	_, _, err := s.run(bin, []string{"whoami", "--format", "json"}, env, o, nil)
	if err == nil {
		return State{Status: Usable}
	}
	if Passing(err) { // no answer, or it can't be started
		return State{Status: Unknown, Fix: "restart the 1Password app and try again"}
	}
	if os.Getenv("OP_SERVICE_ACCOUNT_TOKEN") != "" {
		return State{Status: SignedOut, Fix: "replace the service account token in OP_SERVICE_ACCOUNT_TOKEN, or unset it"}
	}
	out, _, err := s.run(bin, []string{"account", "list", "--format", "json"}, env, o, nil)
	var accounts []struct {
		URL string `json:"url"`
	}
	if err != nil || json.Unmarshal(out, &accounts) != nil || len(accounts) == 0 {
		return State{Status: SignedOut, Fix: opSetting}
	}
	return State{Status: Usable, Asks: true}
}

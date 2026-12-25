package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/ocluso/ocluso/internal/agent"
	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/store"
)

// What the logins of docker and terraform share. A login is cut out of
// the program's own file, and the rest of the file stays byte for byte. How to
// undo that is kept with the key, with a mark where the secret was. If nobody
// touched the file since, restore brings back exactly what was there.

const secretMark = "\x00"

// splice replaces text[at:end] with put.
type splice struct {
	at, end int
	put     string
}

type change func(text string) (splice, error)

func textSum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

var errOdd = errors.New("ocluso can't read its file with certainty")

// cutLogin makes the changes one after the other and notes how to undo them.
// written is the secret as the file has it.
func cutLogin(file, text, written string, changes ...change) (after string, u *store.LoginUndo, err error) {
	if strings.Contains(text, secretMark) || written == "" || !utf8.ValidString(text) { // JSON would not keep the rest
		return "", nil, errOdd
	}
	u = &store.LoginUndo{File: file}
	marks := 0
	for _, fn := range changes {
		p, err := fn(text)
		if err != nil {
			return "", nil, err
		}
		old := strings.ReplaceAll(text[p.at:p.end], written, secretMark)
		marks += strings.Count(old, secretMark)
		u.Cuts = append(u.Cuts, store.LoginCut{At: p.at, Len: len(p.put), Old: old})
		text = text[:p.at] + p.put + text[p.end:]
	}
	if marks != 1 {
		return "", nil, errOdd
	}
	u.Sum = textSum(text)
	return text, u, nil
}

// pasteLogin undoes cutLogin. ok is false if the file was changed since.
func pasteLogin(text, written string, u *store.LoginUndo) (before string, ok bool) {
	if u == nil || u.Sum == "" || textSum(text) != u.Sum {
		return "", false
	}
	for i := len(u.Cuts) - 1; i >= 0; i-- {
		c := u.Cuts[i]
		if c.At < 0 || c.Len < 0 || c.At+c.Len > len(text) {
			return "", false
		}
		text = text[:c.At] + strings.ReplaceAll(c.Old, secretMark, written) + text[c.At+c.Len:]
	}
	return text, true
}

// untouched reports whether pasteLogin would work for l. Of several logins
// from one file, that is the one that was taken out last.
func untouched(f *store.File, l *login) bool {
	t := f.Get(l.Token)
	return t != nil && t.LoginUndo != nil && textSum(string(readPlain(t.LoginUndo.File, 1<<20))) == t.LoginUndo.Sum
}

// moveFileLogin stores a login and then takes it out of its file. ready, if
// any, sets up what answers the program from then on.
func (a *App) moveFileLogin(t *store.Token, value, before, after string, ready func() error) error {
	if err := a.keepLogin(t, value); err != nil {
		return err
	}
	var err error
	if ready != nil {
		err = ready()
	}
	if err == nil {
		err = rewriteText(t.LoginUndo.File, func(now string) (string, error) {
			if now != before {
				return "", errors.New(tilde(t.LoginUndo.File) + " was changed by another program just now; try again")
			}
			return after, nil
		})
	}
	if err != nil {
		return errors.Join(err, a.forgetLogin(t.Name))
	}
	return nil
}

// returnFileLogin puts a login back into its file, or with drop only takes
// ocluso out of it. written gives the secret as the file has it. edit is for a
// file that was changed since; with drop, its secret is "".
func (a *App) returnFileLogin(l *login, drop bool, file, empty string, written func(t *store.Token, v string) string, edit func(text string, t *store.Token, secret string) (string, error)) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(l.Token)
	if t == nil {
		return fmt.Errorf("%s is gone", l.Token)
	}
	if t.LoginUndo != nil && t.LoginUndo.File != "" {
		file = t.LoginUndo.File
	}
	secret := ""
	if !drop {
		v, err := a.loginValue(t.Name)
		if err != nil {
			return err
		}
		secret = written(t, v)
	}
	if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
		if drop {
			return a.forgetReturned(l.one(), t.Name)
		}
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o700), os.WriteFile(file, []byte(empty), 0o600)); err != nil {
			return err
		}
	}
	err = rewriteText(file, func(now string) (string, error) {
		if !drop {
			if before, ok := pasteLogin(now, secret, t.LoginUndo); ok {
				return before, nil
			}
		}
		return edit(now, t, secret)
	})
	if err != nil {
		return err
	}
	return a.forgetReturned(l.one(), t.Name)
}

// againFileLogin keeps a login that came from signing in again, after ocluso
// took over the one before.
func (a *App) againFileLogin(t *store.Token, user, value, via string) error {
	if err := validateValue(value); err != nil {
		return errors.New("ocluso can't keep this login: " + err.Error())
	}
	if isTouch(t) {
		return errors.New(t.Name + " asks for Touch ID. To replace it: ocluso rotate " + t.Name)
	}
	old, err := a.loginValue(t.Name)
	if err != nil {
		return err
	}
	if old != value {
		if _, err := a.rotateValue(t.Name, value, nil, via); err != nil {
			return err
		}
	}
	if t.LoginUser == user {
		return nil
	}
	return a.update(func(f *store.File) error {
		if x := f.Get(t.Name); x != nil {
			x.LoginUser = user
		}
		return nil
	})
}

// handLogin gives the login t to the program that asked for it as a
// credential helper. asks says why that program must not have it, or nil.
// Every answer goes to the log.
func (a *App) handLogin(t *store.Token, via, to string, asks error) (string, error) {
	deny := func(why string) (string, error) {
		a.audit(audit.Entry{Event: "denied", Via: via, Tokens: []string{t.Name}, Command: to, Result: why})
		return "", errors.New(t.Name + " not given: " + why)
	}
	if why := a.barred(t); why != "" {
		return deny(why + ". Ask the user to run this command")
	}
	if err := errors.Join(policyBroken(), a.sameConfig()); err != nil {
		return deny(err.Error())
	}
	if asks == nil && a.Agent {
		asks = ownCerts(os.Getenv)
	}
	if asks != nil {
		return deny(asks.Error())
	}
	a.askFor = to
	a.use.program, a.use.via = parentExe(os.Getppid()), via
	v, err := a.loginValue(t.Name)
	if no := approvalErr(err); no != nil { // it is in the log already
		return "", no
	}
	if err != nil {
		return deny(err.Error())
	}
	if err := copyRefused(t, v); err != nil {
		return deny(err.Error())
	}
	a.audit(audit.Entry{Event: "access", Via: via, Tokens: []string{t.Name}, Command: to})
	return v, nil
}

// mayChange is for `docker login`, `terraform login` and the like while ocluso
// keeps the login. t is nil for one it doesn't have yet.
func (a *App) mayChange(t *store.Token, via, to string, asks error) error {
	why := ""
	if err := errors.Join(policyBroken(), asks); err != nil {
		why = err.Error()
	}
	if a.Agent {
		why = "AI agents can't change a login that ocluso keeps. Ask the user to run this command"
	}
	if why == "" {
		return nil
	}
	e := audit.Entry{Event: "denied", Via: via, Command: to, Result: why}
	if t != nil {
		e.Tokens = []string{t.Name}
	}
	a.audit(e)
	return errors.New("the login was not changed: " + why)
}

// askingClient returns the name of the program that started us, if it is one
// of known, and the words it was started with.
func askingClient(known string) (string, []string, error) {
	exe := parentExe(os.Getppid())
	real, err := filepath.EvalSymlinks(exe)
	if !filepath.IsAbs(exe) || err != nil {
		return "", nil, errors.New("the program asking could not be recognised")
	}
	base := versionRe.ReplaceAllString(filepath.Base(real), "")
	if interpreter(real) || !strings.Contains(known, " "+base+" ") {
		return "", nil, errors.New(printable(filepath.Base(real)) + " is not a program that gets this login")
	}
	if why := badPlace(real); why != "" {
		return "", nil, fmt.Errorf("%s is %s, so ocluso does not trust it", printable(real), why)
	}
	_, argv, ok := agent.Above(os.Getppid())
	if !ok {
		return "", nil, errors.New("the program asking could not be recognised")
	}
	return base, argv, nil
}

// sameEnv refuses an agent that set one of these for this command. What the
// agent itself was started with is the user's choice.
func (a *App) sameEnv(names ...string) error {
	for _, k := range names {
		v := os.Getenv(k)
		if v == "" || a.parent == nil {
			continue
		}
		if own, ok := a.parent.Getenv(k); ok && own != v {
			return fmt.Errorf("$%s was set for this command. Ask the user to run it", k)
		}
	}
	return nil
}

// ownCerts refuses certificates that an agent could have brought along to read
// what a program sends.
func ownCerts(getenv func(string) string) error {
	for _, k := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if p := getenv(k); p != "" && !systemFile(p) {
			return fmt.Errorf("$%s names certificates that any program could have put there. Ask the user to run this command", k)
		}
	}
	return nil
}

func (a *App) readAsk() string {
	b, _ := io.ReadAll(io.LimitReader(a.Stdin, 1<<20))
	return string(b)
}

// helperMark must not be the mark of a shim: those come and go with commands.
const helperMark = "# made by `ocluso logins`"

// ownHelper writes a small file of ocluso's own, never over somebody else's.
func ownHelper(path, text string, mode os.FileMode) error {
	old, err := os.ReadFile(path)
	if err == nil && string(old) == text {
		return os.Chmod(path, mode)
	}
	if _, lerr := os.Lstat(path); lerr == nil && (err != nil || !bytes.Contains(old, []byte(helperMark))) {
		return fmt.Errorf("%s is there already, and not from ocluso", tilde(path))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// In one step: half a settings file would stop terraform altogether.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ocluso-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(text)
	if err = errors.Join(err, tmp.Chmod(mode), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func dropHelper(paths ...string) {
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte(helperMark)) {
			_ = os.Remove(p)
		}
	}
}

// --- JSON, without changing the rest of the text ---------------------------------

type member struct {
	key             string
	from, start, to int // where its name and its value begin, and where it ends
}

// members lists what is in the JSON object at text[at:].
func members(text string, at int) ([]member, error) {
	d := json.NewDecoder(strings.NewReader(text[at:]))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errOdd
	}
	var out []member
	seen := map[string]bool{}
	for d.More() {
		m := member{from: at + int(d.InputOffset())}
		k, err := d.Token()
		name, ok := k.(string)
		if err != nil || !ok || seen[strings.ToLower(name)] { // Go programs don't tell Auths from auths
			return nil, errOdd
		}
		m.from += strings.IndexByte(text[m.from:], '"')
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return nil, errOdd
		}
		seen[strings.ToLower(name)] = true
		m.key, m.to = name, at+int(d.InputOffset())
		m.start = m.to - len(raw)
		out = append(out, m)
	}
	return out, nil
}

// object finds a JSON object by its path. ok is false if there is none.
func object(text string, path ...string) (at int, ok bool, err error) {
	at = strings.IndexByte(text, '{')
	if at < 0 || !json.Valid([]byte(text)) || strings.TrimSpace(text[:at]) != "" {
		return 0, false, errOdd
	}
	for _, k := range path {
		ms, err := members(text, at)
		if err != nil {
			return 0, false, err
		}
		found := false
		for _, m := range ms {
			switch {
			case !strings.EqualFold(m.key, k):
			case m.key != k || text[m.start] != '{':
				return 0, false, errOdd
			default:
				at, found = m.start, true
			}
		}
		if !found {
			return 0, false, nil
		}
	}
	return at, true, nil
}

// cutMember takes key out of the object at path.
func cutMember(key string, path ...string) change {
	return func(text string) (splice, error) {
		at, ok, err := object(text, path...)
		if err != nil || !ok {
			return splice{}, errOdd
		}
		ms, err := members(text, at)
		if err != nil {
			return splice{}, err
		}
		for i, m := range ms {
			switch {
			case m.key != key:
			case len(ms) == 1: // {}, as the program itself would write it
				return splice{at: at + 1, end: m.to + strings.IndexByte(text[m.to:], '}')}, nil
			case i+1 < len(ms):
				return splice{at: m.from, end: ms[i+1].from}, nil
			default:
				return splice{at: ms[i-1].to, end: m.to}, nil
			}
		}
		return splice{}, errOdd
	}
}

// addMember puts key first into the object at path, and makes the object if it
// isn't there. raw is JSON.
func addMember(key, raw string, path ...string) change {
	return func(text string) (splice, error) {
		at, ok, err := object(text, path...)
		if err != nil {
			return splice{}, err
		}
		entry := jsonText(key) + ": " + raw
		if !ok {
			up, in := path[:len(path)-1], "{"+entry+"}"
			if top, _, _ := object(text); len(up) == 0 { // laid out like the rest
				if ms, err := members(text, top); err == nil && len(ms) > 0 {
					if gap := text[top+1 : ms[0].from]; strings.HasPrefix(gap, "\n") {
						in = "{" + gap + strings.TrimPrefix(gap, "\n") + entry + gap + "}"
					}
				}
			}
			return addMember(path[len(path)-1], in, up...)(text)
		}
		ms, err := members(text, at)
		if err != nil {
			return splice{}, err
		}
		for _, m := range ms {
			if strings.EqualFold(m.key, key) {
				return splice{}, errOdd
			}
		}
		if len(ms) == 0 {
			return splice{at: at + 1, end: at + 1, put: entry}, nil
		}
		return splice{at: ms[0].from, end: ms[0].from, put: entry + "," + firstNonEmpty(text[at+1:ms[0].from], " ")}, nil
	}
}

func makeChanges(text string, changes ...change) (string, error) {
	for _, fn := range changes {
		p, err := fn(text)
		if err != nil {
			return "", err
		}
		text = text[:p.at] + p.put + text[p.end:]
	}
	return text, nil
}

func jsonText(s string) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s)
	return strings.TrimSpace(b.String())
}

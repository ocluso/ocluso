package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/checks"
	"github.com/ocluso/ocluso/internal/commitcheck"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/shiplog"
	"github.com/ocluso/ocluso/internal/store"
	"github.com/ocluso/ocluso/internal/touchid"
)

// The trail makes sure that every key this process read, or was refused,
// leaves an entry in the log, and that the entry says which key it was. The
// commands log what they do themselves; this catches what they don't.

type trail struct {
	mu   sync.Mutex
	keys map[string]audit.Key // how to tell each key from others
	sums map[[32]byte]string  // hashes of the values, to notice one in the wrong place
	put  map[string][32]byte  // values this process stored itself
	open map[string]error     // read for use, and in no entry yet; why, if it failed
}

var noted = trail{keys: map[string]audit.Key{}, sums: map[[32]byte]string{}, put: map[string][32]byte{}, open: map[string]error{}}

var awsIDRe = regexp.MustCompile(`^A[KS]IA[A-Z2-7]{16}$`)

// keyPrint is the hash that GitHub's audit log shows as hashed_token:
// https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/identifying-audit-log-events-performed-by-an-access-token
func keyPrint(v string) string {
	h := sha256.Sum256([]byte(v))
	return "sha256:" + base64.StdEncoding.EncodeToString(h[:])
}

// identifyKey tells a key from others without giving it away. Only a long random
// key gets a print: from that of a password, the password could be guessed.
func identifyKey(name, v string) audit.Key {
	k := audit.Key{Name: name}
	switch {
	case awsIDRe.MatchString(v):
		k.Provider, k.ID = "aws", v
	case commitcheck.Random(v):
		k.Provider, k.Print = checks.Detect(v), keyPrint(v)
	}
	return k
}

// noteRead is told by the router of every value it reads for use or stores.
func (a *App) noteRead(name, value string, use bool, err error) {
	var nobody keyring.ErrNotRead
	if err != nil && a.kr != nil && a.kr.StoreName(name) == touchid.StoreName && !errors.As(err, &nobody) {
		return // the user said no, which is in the log already
	}
	noted.mu.Lock()
	defer noted.mu.Unlock()
	sum := sha256.Sum256([]byte(value))
	if use && (err != nil || noted.put[name] != sum) { // reading back what it has just stored is no use of the key
		noted.open[name] = err
	}
	if err != nil {
		return
	}
	if !use {
		noted.put[name] = sum
	}
	noted.keys[name] = identifyKey(name, value)
	if len(noted.sums) < 1000 && len(value) >= 8 {
		noted.sums[sum] = name
	}
}

// wasRead reports whether name was read, or could not be, and is in no entry.
func (a *App) wasRead(name string) bool {
	noted.mu.Lock()
	defer noted.mu.Unlock()
	_, ok := noted.open[name]
	return ok
}

// handed notes that commands get a temporary AWS key in place of name.
func (a *App) handed(name, id string) {
	noted.mu.Lock()
	defer noted.mu.Unlock()
	noted.keys[name] = identifyKey(name, id)
}

// addKeys adds to e which keys it is about, and ticks them off.
func (a *App) addKeys(e *audit.Entry) {
	switch e.Event {
	case "access", "denied", "failed":
		a.wanted = nil
	}
	noted.mu.Lock()
	for _, n := range e.Tokens {
		delete(noted.open, n)
	}
	more := len(noted.open) > 0
	noted.mu.Unlock()
	if f, err := a.load(); more && err == nil { // an AWS key is two tokens
		for _, n := range e.Tokens {
			if o := awsOther(f, f.Get(n)); o != nil {
				noted.mu.Lock()
				delete(noted.open, o.Name)
				noted.mu.Unlock()
			}
		}
	}
	switch e.Event {
	case "access", "copy", "send", "add", "rotate", "cancel", "check":
	default:
		return
	}
	for _, n := range e.Tokens {
		if slices.ContainsFunc(e.Keys, func(k audit.Key) bool { return k.Name == n }) {
			continue
		}
		noted.mu.Lock()
		k, ok := noted.keys[n]
		noted.mu.Unlock()
		if ok && k.ID == "" && k.Print == "" {
			k.Provider, k.ID = "aws", a.otherHalf(n)
		}
		if k.ID != "" || k.Print != "" {
			e.Keys = append(e.Keys, k)
		}
	}
}

// otherHalf is the access key id that belongs to the AWS secret key name, if
// this process has read it.
func (a *App) otherHalf(name string) string {
	f, err := a.load()
	if err != nil {
		return ""
	}
	if o := awsOther(f, f.Get(name)); o != nil {
		noted.mu.Lock()
		defer noted.mu.Unlock()
		return noted.keys[o.Name].ID
	}
	return ""
}

// want notes which keys a command is about to ask for. If it ends in an error
// before any of them was used, that is logged.
func (a *App) want(names ...string) { a.wanted = append([]string{}, names...) }

// settle logs the keys that were wanted or read and are in no entry yet. err
// is how the command ended.
func (a *App) settle(err error) {
	if err != nil {
		a.failed(err)
	}
	a.settleFailed()
	noted.mu.Lock()
	var rest []string
	for n := range noted.open {
		rest = append(rest, n)
	}
	noted.mu.Unlock()
	if len(rest) > 0 {
		slices.Sort(rest)
		e := audit.Entry{Event: "read", Via: "cli", Tokens: rest, Command: a.askedBy(), Extra: true}
		if err != nil {
			e.Event, e.Result = "failed", why(err)
		}
		a.audit(e)
	}
}

// failed logs that the wanted keys were not given.
func (a *App) failed(err error) {
	if len(a.wanted) == 0 {
		return
	}
	f, _ := a.load()
	e := audit.Entry{Event: "failed", Via: "cli", Command: a.askedBy(), Cwd: a.askDir, Result: why(err), Extra: true}
	for _, n := range a.wanted {
		if !storedIn(f)(n) && (f == nil || f.ByEnv(n) == nil) {
			e.Result = "not stored" // and not the message, which repeats what was typed
			if !plainName.MatchString(n) || looksLikeKey(n) {
				n = "(not a name)"
			}
		}
		if !contains(e.Tokens, n) {
			e.Tokens = append(e.Tokens, n)
		}
	}
	a.audit(e)
}

// plainName is what a key is usually called. Anything else that was typed in
// place of a name could be a password.
var plainName = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$`)

// settleFailed logs the keys that could not be read. The MCP server, where
// other calls are at work at the same time, leaves it at that.
func (a *App) settleFailed() {
	noted.mu.Lock()
	bad := map[string]error{}
	for n, err := range noted.open {
		if err != nil {
			bad[n] = err
		}
	}
	noted.mu.Unlock()
	for _, n := range slices.Sorted(maps.Keys(bad)) {
		a.audit(audit.Entry{Event: "failed", Via: "cli", Tokens: []string{n}, Command: a.askedBy(), Cwd: a.askDir, Result: "cannot read it: " + why(bad[n]), Extra: true})
	}
}

// askedBy is the program a key was wanted for, without what follows it: if the
// key was typed there, nothing here knows it well enough to hide it.
func (a *App) askedBy() string {
	f := strings.Fields(a.asked())
	n := 1
	if len(f) > 1 && f[0] == "ocluso" && findCommand(f[1]) != nil {
		n = 2
	}
	return strings.Join(f[:min(n, len(f))], " ")
}

func why(err error) string {
	s := strings.TrimPrefix(err.Error(), "not run: ")
	if s = audit.MaskCommand(printable(s), nil); len(s) > 200 {
		s = s[:200]
	}
	return strings.ToValidUTF8(s, "")
}

// --- level trace --------------------------------------------------------------

// logRecord is e as it is sent at a level.
func logRecord(e audit.Entry, level string, f *store.File) shiplog.Record {
	if level != "trace" {
		return shiplog.From(e, level, storedIn(f))
	}
	// A folder or program can be called anything, so here a name only has to
	// look a little like a key to be left out.
	odd := func(s string) bool { return looksLikeKey(s) || uuidLike.MatchString(s) || holdsKey(f, s) }
	dirs := strings.Split(e.Cwd, "/")
	for i, d := range dirs {
		if odd(d) {
			dirs[i] = "(hidden)"
		}
	}
	e.Cwd = strings.Join(dirs, "/")
	r := shiplog.Trace(e, shiplog.Machine{User: logUser(), Host: computer(), Stored: storedIn(f), IsKey: func(s string) bool { return holdsKey(f, s) }})
	if odd(r.Program) {
		r.Program = ""
	}
	return r
}

var uuidLike = regexp.MustCompile(`(?i)[0-9a-f]{8}-?(?:[0-9a-f]{4}-?){3}[0-9a-f]{12}`)

var wordsRe = regexp.MustCompile(`[^\s/:=@,;"'\\\[\]()]+`)

// holdsKey reports whether s is or holds a key: one this process has read, one
// that ocluso remembers, or anything in a provider's format.
func holdsKey(f *store.File, s string) bool {
	if s == "" {
		return false
	}
	if audit.MaskCommand(s, nil) != s && len(s) < 400 || len(commitcheck.NewFinder(nil).Keys([]byte(s))) > 0 {
		return true
	}
	found := false
	if f != nil {
		f.Printed([]byte(s), func(int, int, string) { found = true })
	}
	noted.mu.Lock()
	defer noted.mu.Unlock()
	for _, w := range append(wordsRe.FindAllString(s, -1), s) {
		_, hit := noted.sums[sha256.Sum256([]byte(w))]
		if f != nil && !hit {
			t, _ := f.Retired(w)
			hit = t != nil
		}
		found = found || hit
	}
	return found
}

// actingFor is the user whose keys these are. A broker can run as another.
var actingFor = os.Getuid()

// logUser is the name of the account, from the system and not from $USER.
var logUser = sync.OnceValue(func() string {
	id := strconv.Itoa(actingFor)
	if u, err := user.LookupId(id); err == nil {
		return u.Username
	}
	// A company's directory, which Go only asks with cgo.
	out, _ := quietOutput("/usr/bin/id", "-un", id)
	return out
})

// computer is the computer's name. macOS lets the network choose the host
// name, so there it is the one from the settings.
var computer = sync.OnceValue(func() string {
	if runtime.GOOS == "darwin" {
		if out, err := quietOutput("/usr/sbin/scutil", "--get", "LocalHostName"); err == nil && out != "" {
			return out
		}
		return ""
	}
	h, _ := os.Hostname()
	return h
})

func quietOutput(path string, args ...string) (string, error) {
	c := exec.Command(path, args...)
	c.Env = []string{"PATH=/usr/bin:/bin"}
	b, err := c.Output()
	return strings.TrimSpace(string(b)), err
}

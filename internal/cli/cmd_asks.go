package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dialog"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// An agent that needs a key asks for it through MCP. While the Ocluso app is
// open, the question appears there, among the things that need the user,
// instead of in a system dialog. The agent's side writes a small file that
// says what it asks for; the app shows it, and answers by running `ocluso
// _ask`, which stores the key the user typed. No file ever holds a value.

type ask struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"` // add | rotate
	Name     string    `json:"name"`
	Env      []string  `json:"env,omitempty"`
	Commands []string  `json:"commands,omitempty"`
	Provider string    `json:"provider,omitempty"`
	Reason   string    `json:"reason,omitempty"` // the agent's own words
	For      string    `json:"for,omitempty"`    // the command it wants to run, masked
	Agent    string    `json:"agent"`
	Session  string    `json:"session,omitempty"` // the agent's own id for its conversation
	At       time.Time `json:"at"`
	PID      int       `json:"pid"`              // the MCP server that waits
	Answer   string    `json:"answer,omitempty"` // stored | declined

	// Worked out when listed, never read from the file.
	Page  string `json:"page,omitempty"`  // where such a key is made
	Where string `json:"where,omitempty"` // where it will be kept
}

// askTimeout is how long an agent waits for an answer, like the dialog.
const askTimeout = 5 * time.Minute

var (
	askIDRe      = regexp.MustCompile(`^[0-9a-f]{16}$`)
	askSessionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z_-]{7,63}$`)
)

func asksDir() string          { return filepath.Join(config.Dir(), "asks") }
func askPath(id string) string { return filepath.Join(asksDir(), id+".json") }
func askLockPath() string      { return filepath.Join(asksDir(), "app.lock") }
func pidAlive(pid int) bool {
	return pid > 0 && (syscall.Kill(pid, 0) == nil || errors.Is(syscall.Kill(pid, 0), syscall.EPERM))
}
func (q *ask) stale(now time.Time) bool {
	return !pidAlive(q.PID) || now.Sub(q.At) > askTimeout+time.Minute || q.At.After(now.Add(time.Minute))
}

// appListening reports whether an Ocluso app is showing requests right now:
// it holds a lock for as long as it runs.
func appListening() bool {
	f, err := os.OpenFile(askLockPath(), os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return true
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}

// check refuses a request that `ocluso add` would refuse too, and tidies the
// text an agent wrote. Anyone running as the user can write such a file.
func (q *ask) check() error {
	if !askIDRe.MatchString(q.ID) || q.Kind != "add" && q.Kind != "rotate" {
		return errors.New("not a request")
	}
	if err := validName(q.Name); err != nil || looksLikeKey(q.Name) {
		return errors.New("its name can't be right")
	}
	for _, e := range q.Env {
		if !store.ValidEnvName(e) || looksLikeKey(e) {
			return errors.New("its variable can't be right")
		}
	}
	for _, c := range q.Commands {
		if !store.ValidCommandName(c) {
			return errors.New("its command can't be right")
		}
	}
	if q.Provider != "" && !contains(checks.Providers, q.Provider) {
		return errors.New("its provider can't be right")
	}
	if len(q.Env) > 8 || len(q.Commands) > 16 || q.Answer != "" && q.Answer != "stored" && q.Answer != "declined" {
		return errors.New("not a request")
	}
	q.Reason, q.For, q.Agent = dialog.Clean(q.Reason, 240), dialog.Clean(q.For, 160), clientLabel(q.Agent)
	if !askSessionRe.MatchString(q.Session) {
		q.Session = ""
	}
	return nil
}

func writeAsk(q *ask) error {
	if err := config.EnsureDir(); err != nil {
		return err
	}
	if err := os.MkdirAll(asksDir(), 0o700); err != nil {
		return err
	}
	c := *q
	c.Page, c.Where = "", ""
	b, err := json.Marshal(&c)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(asksDir(), ".ask-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err = errors.Join(err, tmp.Chmod(0o600), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), askPath(q.ID))
}

func readAsk(id string) (*ask, error) {
	if !askIDRe.MatchString(id) {
		return nil, errors.New("not a request")
	}
	fi, err := os.Lstat(askPath(id))
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 1<<16 {
		return nil, errors.New("not a request")
	}
	b, err := os.ReadFile(askPath(id))
	if err != nil {
		return nil, err
	}
	q := &ask{}
	if err := json.Unmarshal(b, q); err != nil || q.ID != id {
		return nil, errors.New("not a request")
	}
	return q, q.check()
}

// openAsks returns the requests that still wait for an answer, oldest first,
// and clears away what agents left behind.
func (a *App) openAsks() []*ask {
	names, _ := filepath.Glob(filepath.Join(asksDir(), "*.json"))
	now := a.Now()
	out := []*ask{}
	f, _ := a.load()
	for _, p := range names {
		id := strings.TrimSuffix(filepath.Base(p), ".json")
		q, err := readAsk(id)
		if err != nil || q.stale(now) {
			if fi, e := os.Lstat(p); e == nil && now.Sub(fi.ModTime()) > time.Minute { // not one being written
				os.Remove(p)
			}
			continue
		}
		if q.Answer != "" {
			continue
		}
		q.Page = keyPage(q.Provider, q.envNames()...)
		where, manager := keyring.PlatformDefault(), ""
		if f != nil {
			where = firstNonEmpty(f.Settings.Backend, where)
			if t := f.Get(q.Name); t != nil {
				where = firstNonEmpty(t.Store, where)
				if q.Kind == "rotate" && t.APIURL == "" {
					q.Page = keyPage(t.Provider, t.Env...)
				}
			} else if src, err := sources.At(f.Settings.KeepAt); err == nil { // a new key goes where added keys go
				manager = src.Name
			}
		}
		q.Where = firstNonEmpty(manager, storeLabel(where))
		out = append(out, q)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

func (q *ask) envNames() []string {
	if len(q.Env) > 0 {
		return q.Env
	}
	return []string{store.DefaultEnvName(q.Name)}
}

// token is the entry an "add" request asks for.
func (q *ask) token(now time.Time) *store.Token {
	t := &store.Token{Name: q.Name, Env: q.envNames(), Commands: append([]string{}, q.Commands...), Provider: q.Provider, CreatedAt: now}
	sort.Strings(t.Commands)
	return t
}

// cmdAsks is `ocluso _asks [--listen]`, for the app: the open requests as
// JSON. With --listen it stays, says that an app is there to answer, and
// prints a line whenever the list changes, until its input closes.
func (a *App) cmdAsks(in []string) error {
	if err := a.refuseAgent("answering requests for keys"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"listen", "", kBool}, {"json", "", kBool}}, false)
	if err != nil || len(p.pos) > 0 {
		return usagef("usage: ocluso _asks [--listen]")
	}
	enc := json.NewEncoder(a.Stdout)
	if !p.has("listen") {
		return enc.Encode(map[string]any{"asks": a.openAsks()})
	}
	if err := config.EnsureDir(); err != nil {
		return err
	}
	if err := os.MkdirAll(asksDir(), 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(askLockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) // a second app listens too, without it
	gone := make(chan struct{})
	go func() { io.Copy(io.Discard, a.Stdin); close(gone) }()
	last := ""
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	for {
		b, _ := json.Marshal(map[string]any{"asks": a.openAsks()})
		if s := string(b); s != last {
			last = s
			if _, err := fmt.Fprintln(a.Stdout, s); err != nil {
				return nil
			}
		}
		select {
		case <-gone:
			return nil
		case <-t.C:
		}
	}
}

// cmdAsk is `ocluso _ask store ID` (the key on standard input) and `ocluso
// _ask decline ID`: the user's answer, given in the app.
func (a *App) cmdAsk(in []string) error {
	if err := a.refuseOrLoosen(len(in) > 0 && in[0] == "store", "answering a request for a key"); err != nil {
		return err
	}
	if len(in) != 2 || in[0] != "store" && in[0] != "decline" {
		return usagef("usage: ocluso _ask store|decline ID")
	}
	q, err := readAsk(in[1])
	if err != nil || q.Answer != "" || q.stale(a.Now()) {
		return errors.New("that request is gone: the agent stopped waiting. It will ask again if it still needs the key")
	}
	if in[0] == "decline" {
		q.Answer = "declined"
		return writeAsk(q)
	}
	if a.stdinTTY() {
		return errors.New("the key comes on standard input")
	}
	b, err := io.ReadAll(io.LimitReader(a.Stdin, 1<<20))
	if err != nil {
		return err
	}
	v := strings.TrimSpace(string(b))
	if err := validateValue(v); err != nil {
		return err
	}
	if err := a.refuseRetired(v); err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	switch t := f.Get(q.Name); {
	case q.Kind == "add" && t != nil:
		return fmt.Errorf("%s is already stored", q.Name)
	case q.Kind == "add":
		nt := q.token(a.Now().UTC())
		if err := f.Conflict(nt); err != nil {
			return err
		}
		if _, _, err := a.storeKey(nt, v, q.Provider == "", "app"); err != nil {
			return err
		}
	case t == nil:
		return noToken(f, q.Name)
	case t.AWSProfile != "" || t.Kube != nil || t.KeyFile != nil || t.From != "":
		return fmt.Errorf("%s can't be replaced here", q.Name)
	default:
		if err := a.lockGone(t); err != nil {
			return err
		}
		if _, err := a.rotateValue(q.Name, v, nil, "app"); err != nil {
			return err
		}
	}
	q.Answer = "stored"
	if err := writeAsk(q); err != nil {
		return fmt.Errorf("the key is stored, but the agent could not be told: %w", err)
	}
	return nil
}

// askApp puts a question in the Ocluso app and waits for the answer. "" means
// the app stored the key; otherwise the status is one of askUser's.
func (s *mcpServer) askApp(ctx context.Context, a *App, key string, q ask, progress func(float64, string)) string {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	if t, ok := s.declined[key]; ok && time.Since(t) < declineCooldown {
		return "declined_recently"
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return "error"
	}
	q.ID, q.At, q.PID, q.Agent, q.Answer = hex.EncodeToString(id), a.Now().UTC(), os.Getpid(), a.agentLabel(), ""
	q.Session = audit.SessionID()
	if q.check() != nil || writeAsk(&q) != nil {
		return "error"
	}
	defer os.Remove(askPath(q.ID))
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for n := 0; ; n++ {
		if n%40 == 0 { // clients give up on a silent tool
			progress(float64(n/40), "waiting for the user to answer in the Ocluso app")
		}
		select {
		case <-ctx.Done():
			return "timeout"
		case <-t.C:
		}
		cur, err := readAsk(q.ID)
		switch {
		case errors.Is(err, os.ErrNotExist), err == nil && cur.Answer == "declined":
			s.declined[key] = time.Now()
			return "cancelled"
		case err == nil && cur.Answer == "stored":
			return ""
		case !appListening(): // closed before the user answered
			return "unavailable"
		}
	}
}

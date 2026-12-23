// Package unlock keeps Touch ID approvals for a while: "this terminal may use
// the keys of ~/shop for an hour". A small process holds them in memory, with
// the values of the Touch ID keys that were opened, and forgets everything
// when the time is up, when the screen locks, when the Mac sleeps, or when
// asked to.
//
// An approval belongs to whoever asked for it: one terminal, or one AI agent's
// conversation. The holder works out who that is from the process at the other
// end of the socket; nobody tells it.
//
// This is a convenience with a price, and the docs say so: while a window is
// open, a program running as the user can get those keys from the holder as
// that terminal or agent, much like keys in the plain keychain.
package unlock

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/audit"
)

const (
	// Default is how long an approval lasts unless the user chose otherwise.
	Default = time.Hour
	// Max is the longest one can last.
	Max = 12 * time.Hour
	// Min is the shortest, so that "1s" is not a typo nobody notices.
	Min = time.Minute
)

// ParseEvery reads a duration such as 15m, 1h or 8h within Min and Max.
func ParseEvery(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a time such as 15m, 1h or 8h", s)
	}
	if d < Min || d > Max {
		return 0, fmt.Errorf("%s is outside 1m to 12h", s)
	}
	return d, nil
}

// Spoken says a duration as people do: "1 hour", "15 minutes".
func Spoken(d time.Duration) string {
	d = d.Round(time.Minute)
	h, m := int(d.Hours()), int(d.Minutes())%60
	unit := func(n int, s string) string {
		if n == 1 {
			return "1 " + s
		}
		return fmt.Sprintf("%d %ss", n, s)
	}
	switch {
	case h > 0 && m > 0:
		return unit(h, "hour") + " " + unit(m, "minute")
	case h > 0:
		return unit(h, "hour")
	case m > 0:
		return unit(m, "minute")
	}
	return "less than a minute"
}

// Key is a value the holder keeps for a window: a Touch ID key opened by the
// approval, and the Sum of the sealed copy it came from.
type Key struct {
	Value string `json:"value"`
	Sum   string `json:"sum"`
}

// Window is one approval.
type Window struct {
	Scope string    `json:"scope"` // "dir:/path" or "key:NAME"
	Who   string    `json:"who"`   // as the holder knows them
	Label string    `json:"label"` // who, for people
	Until time.Time `json:"until"`
	Keys  []string  `json:"keys,omitempty"` // names it holds a value of (never the values)
	// Session is the id of the AI agent conversation it belongs to, when the
	// agent gives one.
	Session string `json:"session,omitempty"`
	keys    map[string]Key
	proc    int   // the AI agent's process, when known: the window ends with it
	start   int64 // when proc started
}

// owner is whom w belongs to: who asked the holder, or whom that ocluso
// process acts for (the part of the scope after \x1f, see the CLI's
// holderScope).
func (w *Window) owner() string {
	if _, id, ok := strings.Cut(w.Scope, "\x1f"); ok && id != "" {
		return id
	}
	return w.Who
}

// SessionOf is the conversation in an id that Agent made, or "".
func SessionOf(id string) string {
	p := strings.Split(id, ":")
	if len(p) == 3 && p[0] == "agent" && p[2] != "" {
		return p[2]
	}
	return ""
}

// processOf is the agent process in an id that Agent made when its
// conversation has no id, with its start time; 0 for any other id.
func processOf(id string) (pid int, start int64) {
	p := strings.Split(id, ":")
	if len(p) != 5 || p[0] != "agent" || p[2] != "pid" {
		return 0, 0
	}
	pid, _ = strconv.Atoi(p[3])
	start, _ = strconv.ParseInt(p[4], 10, 64)
	return pid, start
}

type request struct {
	Op      string         `json:"op"` // get, put, add, lock, list
	Scope   string         `json:"scope,omitempty"`
	Until   int64          `json:"until,omitempty"`
	Keys    map[string]Key `json:"keys,omitempty"`
	Session string         `json:"session,omitempty"` // lock: only this conversation's windows
}

type response struct {
	Error   string         `json:"error,omitempty"`
	Until   int64          `json:"until,omitempty"`
	Keys    map[string]Key `json:"keys,omitempty"`
	Windows []Window       `json:"windows,omitempty"`
	Closed  int            `json:"closed,omitempty"`
	Names   []string       `json:"names,omitempty"` // lock: the keys of the windows it closed
}

// Server holds the windows.
type Server struct {
	Now   func() time.Time
	WhoOf func(pid int) (id, label string)
	// Alive says whether process pid, started at start, still runs.
	Alive func(pid int, start int64) bool
	// AgentOf is the AI agent's own process at or above pid, and when it
	// started; 0 if there is none.
	AgentOf func(pid int) (int, int64)
	mu      sync.Mutex
	w       map[string]*Window
	quiet   time.Time // since when nothing is held
}

// NewServer returns a holder that tells people apart with Who.
func NewServer() *Server {
	return &Server{Now: time.Now, WhoOf: Who, Alive: alive, AgentOf: agentOf, w: map[string]*Window{}, quiet: time.Now()}
}

func alive(pid int, start int64) bool { return started(pid) == start }

func agentOf(pid int) (int, int64) {
	if p := agent.Process(pid); p > 0 {
		return p, started(p)
	}
	return 0, 0
}

// Ended is a window closed because the conversation it belonged to ended.
type Ended struct {
	Label string   // who, for people
	Keys  []string // names it held
}

// Reap closes the windows of AI agent conversations that have ended, as far
// as the holder can tell: the agent's process has quit. A conversation that
// ends while its agent goes on ends when the agent says so (Lock with its
// session).
func (s *Server) Reap() []Ended {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Ended
	for k, w := range s.w {
		pid, start := w.proc, w.start
		if pid == 0 {
			pid, start = processOf(w.owner())
		}
		if pid > 0 && !s.Alive(pid, start) {
			out = append(out, Ended{Label: w.Label, Keys: keyNames(w)})
			delete(s.w, k)
		}
	}
	s.sweep(s.Now())
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

func keyNames(w *Window) []string {
	var out []string
	for n := range w.keys {
		if !strings.HasPrefix(n, "\x00") { // ocluso's own notes, such as keys made for the hour
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Server) sweep(now time.Time) {
	for k, w := range s.w {
		if !now.Before(w.Until) {
			delete(s.w, k)
		}
	}
	if len(s.w) == 0 && s.quiet.IsZero() {
		s.quiet = now
	}
}

// Forget closes every window and says how many there were.
func (s *Server) Forget() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.w)
	s.w = map[string]*Window{}
	if s.quiet.IsZero() {
		s.quiet = s.Now()
	}
	return n
}

// Idle reports how long nothing has been held, or 0.
func (s *Server) Idle() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	s.sweep(now)
	if len(s.w) > 0 || s.quiet.IsZero() {
		return 0
	}
	return now.Sub(s.quiet)
}

// Handle answers one request from the process pid.
func (s *Server) Handle(pid int, r request) response {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	s.sweep(now)
	who, label := s.WhoOf(pid)
	id := r.Scope + "\x00" + who
	switch r.Op {
	case "get":
		w := s.w[id]
		if w == nil || r.Scope == "" {
			return response{Error: "none"}
		}
		return response{Until: w.Until.Unix(), Keys: w.keys}
	case "put", "add":
		if r.Scope == "" {
			return response{Error: "no scope"}
		}
		w := s.w[id]
		if r.Op == "add" {
			if w == nil {
				return response{Error: "none"}
			}
		} else {
			until := time.Unix(r.Until, 0)
			if !until.After(now) {
				return response{Error: "that time has passed"}
			}
			if until.After(now.Add(Max)) {
				until = now.Add(Max)
			}
			w = &Window{Scope: r.Scope, Who: who, Label: label, Until: until, keys: map[string]Key{}}
			w.Session = SessionOf(w.owner())
			if w.Session != "" && w.owner() == who {
				// The asker is the agent's conversation itself, not an ocluso
				// process acting for one: the window ends with that agent.
				w.proc, w.start = s.AgentOf(pid)
			}
			s.w[id] = w
			s.quiet = time.Time{}
		}
		for n, k := range r.Keys {
			w.keys[n] = k
		}
		return response{Until: w.Until.Unix()}
	case "lock":
		if r.Session == "" {
			n := len(s.w)
			s.w = map[string]*Window{}
			s.quiet = now
			return response{Closed: n}
		}
		var out response
		seen := map[string]bool{}
		for k, w := range s.w {
			if w.Session != r.Session {
				continue
			}
			out.Closed++
			for _, n := range keyNames(w) {
				if !seen[n] {
					seen[n] = true
					out.Names = append(out.Names, n)
				}
			}
			delete(s.w, k)
		}
		sort.Strings(out.Names)
		s.sweep(now)
		return out
	case "list":
		var out []Window
		for _, w := range s.w {
			c := *w
			c.keys = nil
			c.Keys = keyNames(w)
			out = append(out, c)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Until.Before(out[j].Until) })
		return response{Windows: out}
	}
	return response{Error: "unknown request"}
}

// Serve answers on l until it is closed. Only processes of this user get an
// answer.
func (s *Server) Serve(l *net.UnixListener) error {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			pid, uid, err := agent.Peer(c)
			if err != nil || uid != os.Getuid() || pid <= 0 {
				return
			}
			var r request
			if json.NewDecoder(bufio.NewReader(c)).Decode(&r) != nil {
				return
			}
			_ = json.NewEncoder(c).Encode(s.Handle(pid, r))
		}()
	}
}

// ErrNone means that no window is open for this scope and whoever asks.
var ErrNone = errors.New("no window is open")

func call(sock string, r request) (response, error) {
	c, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return response{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if err := json.NewEncoder(c).Encode(r); err != nil {
		return response{}, err
	}
	var out response
	if err := json.NewDecoder(c).Decode(&out); err != nil {
		return response{}, err
	}
	return out, nil
}

// Get returns the open window for scope and this process: until when, and the
// keys it holds. ErrNone if there is none, or no holder.
func Get(sock, scope string) (time.Time, map[string]Key, error) {
	r, err := call(sock, request{Op: "get", Scope: scope})
	if err != nil || r.Error != "" {
		return time.Time{}, nil, ErrNone
	}
	return time.Unix(r.Until, 0), r.Keys, nil
}

// Put opens a window for scope and this process until the given time.
func Put(sock, scope string, until time.Time, keys map[string]Key) error {
	r, err := call(sock, request{Op: "put", Scope: scope, Until: until.Unix(), Keys: keys})
	if err == nil && r.Error != "" {
		err = errors.New(r.Error)
	}
	return err
}

// Add gives the open window more keys; it doesn't make it last longer.
func Add(sock, scope string, keys map[string]Key) error {
	r, err := call(sock, request{Op: "add", Scope: scope, Keys: keys})
	if err == nil && r.Error != "" {
		err = errors.New(r.Error)
	}
	return err
}

// Lock closes every window and says how many there were. No holder: 0.
func Lock(sock string) (int, error) {
	r, err := call(sock, request{Op: "lock"})
	if err != nil {
		if _, e := os.Stat(sock); os.IsNotExist(e) {
			return 0, nil
		}
		return 0, err
	}
	return r.Closed, nil
}

// LockSession closes the windows of one AI agent conversation: how many, and
// the names of the keys they held. No holder: 0.
func LockSession(sock, session string) (int, []string, error) {
	if session == "" {
		return 0, nil, errors.New("no conversation")
	}
	r, err := call(sock, request{Op: "lock", Session: session})
	if err != nil {
		if _, e := os.Stat(sock); os.IsNotExist(e) {
			return 0, nil, nil
		}
		return 0, nil, err
	}
	if r.Error != "" {
		return 0, nil, errors.New(r.Error)
	}
	return r.Closed, r.Names, nil
}

// List returns the open windows, without values.
func List(sock string) ([]Window, error) {
	r, err := call(sock, request{Op: "list"})
	if err != nil {
		if _, e := os.Stat(sock); os.IsNotExist(e) {
			return nil, nil
		}
		return nil, err
	}
	return r.Windows, nil
}

// Agent is Who for a process known to belong to an AI agent. session is its
// conversation's id, if known.
func Agent(name, session string, pid int) (id, label string) {
	if session != "" {
		return "agent:" + name + ":" + session, name
	}
	if p := agent.Process(pid); p > 0 {
		return fmt.Sprintf("agent:%s:pid:%d:%d", name, p, started(p)), name
	}
	return "agent:" + name, name
}

// Who says who process pid is, for approvals: an AI agent's conversation, or
// a terminal. id is for the holder, label for people.
func Who(pid int) (id, label string) {
	_, name := agent.DetectEnv(func(k string) string { return agent.EnvOf(pid, k) })
	if n, _ := agent.Of(pid); n != "" {
		name = n
	}
	if name != "" {
		return Agent(name, audit.SessionFrom(func(k string) string { return agent.EnvOf(pid, k) }), pid)
	}
	if dev, sid := terminal(pid); dev != 0 {
		return fmt.Sprintf("tty:%d:%d:%d", dev, sid, started(sid)), "a terminal"
	}
	if p := parent(pid); p > 1 {
		return fmt.Sprintf("proc:%d:%d", p, started(p)), "another program"
	}
	return fmt.Sprintf("proc:%d:%d", pid, started(pid)), "another program"
}

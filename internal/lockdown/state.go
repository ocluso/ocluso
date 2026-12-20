package lockdown

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"
)

// Finding is one reason an agent is no longer locked.
type Finding struct {
	File string `json:"file"`
	Why  string `json:"why"`
}

// Check reads the agent's settings, and those of the project in cwd ("" =
// none), and says what no longer locks it down.
func Check(e Env, agent, cwd string) []Finding {
	switch agent {
	case ClaudeCode:
		return claudeCheck(e, cwd)
	case Codex:
		return codexCheck(e, cwd)
	}
	return nil
}

// The states an agent can be in, as `ocluso lockdown --json` gives them.
const (
	StateLocked      = "locked"      // settings hold and the probe passed
	StateNotTested   = "not_tested"  // settings hold; the probe hasn't passed since
	StateNotLocked   = "not_locked"  // settings loosened, or the probe found a way out
	StateOff         = "off"         // never locked down
	StateUnsupported = "unsupported" // ocluso hasn't checked its sandbox
)

// Agent is what ocluso remembers about one locked agent.
type Agent struct {
	LockedAt time.Time  `json:"locked_at"`
	Undo     *Undo      `json:"undo"`
	TestedAt *time.Time `json:"tested_at,omitempty"`
	Passed   bool       `json:"passed,omitempty"` // the last probe passed, and nothing loosened since
	Checks   []Result   `json:"checks,omitempty"` // of the last probe
	// NotLocked is why the settings no longer lock it, since NotLockedAt.
	NotLocked   string     `json:"not_locked,omitempty"`
	NotLockedAt *time.Time `json:"not_locked_at,omitempty"`
	Probe       *Pending   `json:"probe,omitempty"` // a test waiting for its probe
}

// Pending is a test's one-time code. A probe's report is taken once, with
// the code, and only while the test waits for it.
type Pending struct {
	Nonce string    `json:"nonce"`
	At    time.Time `json:"at"`
}

// State is lockdown.json in ocluso's folder.
type State struct {
	Version int               `json:"version"`
	Agents  map[string]*Agent `json:"agents,omitempty"`
}

// StatePath is the file.
func (e Env) StatePath() string { return filepath.Join(e.ConfigDir, "lockdown.json") }

// Load reads the state; a missing file is an empty one.
func Load(e Env) (*State, error) {
	b, err := os.ReadFile(e.StatePath())
	if errors.Is(err, fs.ErrNotExist) {
		return &State{Version: 1}, nil
	}
	if err != nil {
		return nil, err
	}
	s := &State{}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, err
	}
	return s, nil
}

// Update changes the state under a lock and saves it if fn says it changed.
func Update(e Env, fn func(*State) bool) error {
	if err := os.MkdirAll(e.ConfigDir, 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(e.StatePath()+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN) //nolint:errcheck
	s, err := Load(e)
	if err != nil {
		return err
	}
	if s.Agents == nil {
		s.Agents = map[string]*Agent{}
	}
	if !fn(s) {
		return nil
	}
	s.Version = 1
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(e.ConfigDir, ".lockdown-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), e.StatePath())
}

// Status is one agent as the app and `ocluso lockdown` show it.
type Status struct {
	Agent    string     `json:"agent"`
	Label    string     `json:"label"`
	State    string     `json:"state"`
	Why      string     `json:"why,omitempty"`
	Since    *time.Time `json:"since,omitempty"` // locked, or not locked, since
	TestedAt *time.Time `json:"tested_at,omitempty"`
	Checks   []Result   `json:"checks,omitempty"`
	File     string     `json:"file,omitempty"`
	Offered  bool       `json:"offered"` // lock down can be applied
}

// Fell is an agent that this look found no longer locked: the caller alerts.
type Fell struct {
	Agent string
	Why   string
	File  string
}

// Look works out an agent's status from s and its settings now. When the
// settings no longer lock a locked agent, it notes that in s (the probe must
// pass again) and returns it in fell, once.
func (s *State) Look(e Env, agent, cwd string, now time.Time) (st Status, fell *Fell) {
	_, ok := Normalize(agent)
	st = Status{Agent: agent, Label: Label(agent), Offered: ok, File: e.SettingsFile(agent)}
	if !ok {
		st.State, st.Why = StateUnsupported, "Ocluso hasn't checked "+Label(agent)+"'s sandbox yet, so it doesn't offer lock down"
		return st, nil
	}
	a := s.Agents[agent]
	if a == nil || a.Undo == nil {
		st.State, st.Why = StateOff, "Its commands may reach your keychain if they try"
		return st, nil
	}
	st.TestedAt, st.Checks = a.TestedAt, a.Checks
	if found := Check(e, agent, cwd); len(found) > 0 {
		st.State, st.Why = StateNotLocked, found[0].Why
		if a.NotLocked == "" {
			t := now.UTC()
			a.NotLocked, a.NotLockedAt, a.Passed = found[0].Why, &t, false
			fell = &Fell{Agent: agent, Why: found[0].Why, File: found[0].File}
		}
		st.Since = a.NotLockedAt
		return st, fell
	}
	if a.NotLocked != "" {
		a.NotLocked, a.NotLockedAt = "", nil // the settings lock it again; the probe must pass again
	}
	switch {
	case a.Passed:
		st.State, st.Since = StateLocked, a.TestedAt
		st.Why = "Sandbox on, only ocluso's sockets open; tested inside it"
	case a.TestedAt != nil && failed(a.Checks) != "":
		st.State, st.Why = StateNotLocked, failed(a.Checks)
	default:
		st.State, st.Why = StateNotTested, "Its settings are locked; ocluso hasn't tested them from inside its sandbox since"
	}
	return st, nil
}

// failed is what the probe found open, "" if nothing.
func failed(rs []Result) string {
	for _, r := range rs {
		if !r.OK {
			return "The test found: " + r.Found
		}
	}
	return ""
}

// Shown lists the agents to show: those lock down is offered for, the others
// named, and any that were ever locked.
func (s *State) Shown(others ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range append(append([]string{}, Supported...), others...) {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	var more []string
	for a := range s.Agents {
		if !seen[a] {
			more = append(more, a)
		}
	}
	sort.Strings(more)
	return append(out, more...)
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

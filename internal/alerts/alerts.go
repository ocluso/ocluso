// Package alerts remembers who uses which key, and what the user should hear
// about: a key used by something that never used it before, and requests that
// were refused. It holds names only, never a value.
//
// It sees what goes through ocluso. It is a clue, not a lock: a program running
// as the user can edit the file, or pass for one that is known.
package alerts

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"
)

// Learning is how long ocluso only watches before something new is news.
const Learning = 3 * 24 * time.Hour

const (
	keepItems = 100
	keepKnown = 5000
)

// Use is one use of a key.
type Use struct {
	Token  string
	Who    string // an agent's name; "" = not an agent
	From   string // where it came from: "terragrunt", "node in ~/shop", "Terminal"
	Window bool   // From is only the app a person typed in
	Why    string // why it is worth a look even while learning, or ""
}

func (u Use) key() string {
	switch {
	case u.Why != "":
		return u.Token + "|" + u.Who + "|" + u.From + "|" + u.Why
	case u.Who != "":
		return u.Token + "|" + u.Who
	case u.Window: // another terminal app is one piece of news, not one for each key
		return "*||" + u.From
	}
	return u.Token + "||" + u.From
}

// Item is something to tell the user.
type Item struct {
	ID string `json:"id"`
	// new | refused | host (a command that had the key connected to a new host) |
	// touch-id (a program that isn't ocluso asked the Touch ID helper) |
	// rule (a rule said to tell the user) | proposal (an AI agent proposed or added a rule) |
	// protection (a guard hook, a shim or the shell lines went or changed) |
	// decoy (something used one of ocluso's decoys; Decoy says how) |
	// remote (a key was used, or refused, in an SSH session; Remote says how)
	// keychain (a program read a secret with security, op or secret-tool
	// outside ocluso, as the keychain watch saw it; docs/KEYCHAIN_WATCH.md)
	Kind    string    `json:"kind"`
	Host    string    `json:"host,omitempty"` // with kind host
	Cluster *Cluster  `json:"cluster,omitempty"`
	At      time.Time `json:"at"`
	Tokens  []string  `json:"tokens,omitempty"`
	Who     string    `json:"who,omitempty"` // as in Use
	Client  string    `json:"client,omitempty"`
	From    string    `json:"from,omitempty"`
	Why     string    `json:"why,omitempty"`
	Chain   []string  `json:"chain,omitempty"`
	Command string    `json:"command,omitempty"`
	Folder  string    `json:"folder,omitempty"`  // the project
	Path    string    `json:"path,omitempty"`    // where in it
	Session string    `json:"session,omitempty"` // the agent's conversation
	Use     string    `json:"use,omitempty"`     // its id in the log
	// Proposal: with kind proposal, the id of a rule an AI agent proposed or
	// added (ocluso rules proposals, undo ID).
	Proposal string    `json:"proposal,omitempty"`
	Count    int       `json:"count"` // how often a refusal was repeated
	Last     time.Time `json:"last"`
	Open     bool      `json:"open"` // the user has not answered
	// File: with kind protection, the file it was in.
	File string `json:"file,omitempty"`
	// Happened: when it happened, if that is known and earlier than At, when
	// ocluso noticed: the time in the system log, or the file's.
	Happened time.Time `json:"happened,omitzero"`
	// Decoy: with kind decoy, which decoy and how it was touched.
	Decoy *Decoy `json:"decoy,omitempty"`
	// Remote, with kind remote: how it came in ("ssh", "tmux attached over
	// ssh"), and Addr the address SSH_CONNECTION gave, if any. Refused says
	// whether the key was refused.
	Remote  string `json:"remote,omitempty"`
	Addr    string `json:"addr,omitempty"`
	Refused bool   `json:"refused,omitempty"`
	// User, with kind keychain: the account the program ran as ("root", a
	// name, "uid N").
	User string `json:"user,omitempty"`
}

// Decoy is what the alert for a decoy says about it.
type Decoy struct {
	Signal int      `json:"signal"`          // 1 opened its file (then searched for keys), 2 command, 3 AI request, 4 commit, 5 output; 0 a test
	What   string   `json:"what"`            // in words
	Place  string   `json:"place"`           // projects | history | aws | files
	File   string   `json:"file"`            // where it lies, with ~
	Names  []string `json:"names,omitempty"` // the variables it was given as
	Paused bool     `json:"paused,omitempty"`
	Test   bool     `json:"test,omitempty"` // ocluso decoy test
}

// Cluster is where a Kubernetes login went. There is one only after ocluso
// compared it with the clusters the login was saved for.
type Cluster struct {
	Contexts []string `json:"contexts"` // its names in kubeconfig, when the login was saved
	Server   string   `json:"server"`
	// Unchecked: the address is right, but the client was told not to look at
	// the cluster's certificate, so anything could have answered there.
	Unchecked bool `json:"unchecked,omitempty"`
}

// State is the file.
type State struct {
	Agents time.Time            `json:"agents_since"`   // agents have been watched since
	Others time.Time            `json:"programs_since"` // and other programs
	Known  map[string]time.Time `json:"known"`          // Use.key -> last seen, about
	Used   map[string]bool      `json:"used"`           // keys that were ever used
	Items  []Item               `json:"items,omitempty"`
	// Allowed are the user's answers for a whole company: a program with a key
	// may reach that company's own services without an alert.
	Allowed []Allow `json:"allowed,omitempty"`
}

// Allow says that Program, with Token, may reach the services of Owner (a
// name from checks.HostOwner). Names a customer picks there are never covered.
type Allow struct {
	ID      string    `json:"id"`
	Token   string    `json:"token"`
	Program string    `json:"program"`
	Owner   string    `json:"owner"`
	Label   string    `json:"label"` // "AWS"
	At      time.Time `json:"at"`
}

// Allows reports whether the user said that program with token may reach owner.
func (s *State) Allows(token, program, owner string) bool {
	for _, a := range s.Allowed {
		if a.Token == token && a.Program == program && a.Owner == owner {
			return true
		}
	}
	return false
}

// Allow adds a, unless the same is there already. It reports whether it was added.
func (s *State) Allow(a Allow) bool {
	if s.Allows(a.Token, a.Program, a.Owner) {
		return false
	}
	s.Allowed = append(s.Allowed, a)
	return true
}

// Load reads the state, nil if there is none yet.
func Load(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s := &State{}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, err
	}
	if s.Known == nil {
		s.Known = map[string]time.Time{}
	}
	if s.Used == nil {
		s.Used = map[string]bool{}
	}
	return s, nil
}

// ErrBusy: another process held the lock for too long. The change was not made.
var ErrBusy = errors.New("busy")

// Update changes the state under a lock. fn says whether anything changed.
// first makes the state when there is none, or an unreadable one.
func Update(path string, first func() *State, fn func(*State) bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	// A command must never hang on this.
	for try := 0; syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; try++ {
		if try == 40 {
			return ErrBusy
		}
		time.Sleep(5 * time.Millisecond)
	}
	s, err := Load(path)
	fresh := s == nil || err != nil
	if fresh {
		s = first()
	}
	if !fn(s) && !fresh {
		return nil
	}
	s.trim()
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".alerts-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	if err = errors.Join(err, tmp.Chmod(0o600), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (s *State) trim() {
	// Many refusals must not push out something new that the user hasn't answered.
	if n := len(s.Items) - keepItems; n > 0 {
		var left []Item
		for _, it := range s.Items {
			if n > 0 && !(it.Open && it.Kind != "refused") {
				n--
				continue
			}
			left = append(left, it)
		}
		s.Items = left[max(0, len(left)-keepItems):]
	}
	if len(s.Known) > keepKnown {
		ks := make([]string, 0, len(s.Known))
		for k := range s.Known {
			ks = append(ks, k)
		}
		sort.Slice(ks, func(i, j int) bool { return s.Known[ks[i]].Before(s.Known[ks[j]]) })
		for _, k := range ks[:len(ks)-keepKnown] {
			delete(s.Known, k)
		}
	}
}

// Knows reports whether u is nothing new at all, so nothing has to be saved.
func (s *State) Knows(u Use, now time.Time) bool {
	at, ok := s.Known[u.key()]
	return ok && s.Used[u.Token] && now.Sub(at) < 24*time.Hour
}

// Learn notes u and reports whether the user should hear about it.
func (s *State) Learn(u Use, now time.Time) (news bool) {
	_, known := s.Known[u.key()]
	first := !s.Used[u.Token] // a key that was just added is used for the first time by somebody
	s.Known[u.key()], s.Used[u.Token] = now, true
	if known {
		return false
	}
	if u.Why != "" {
		return true
	}
	since := s.Others
	if u.Who != "" {
		since = s.Agents
	}
	return !first && now.Sub(since) >= Learning
}

// Tell adds it. Within a day the same refusal only counts up, and is no news.
// So does the same program refused by the Touch ID helper, and the same read
// the keychain watch saw.
func (s *State) Tell(it Item) (news bool) {
	it.Count, it.Last, it.Open = 1, it.At, true
	// One a day for each key and address, so that your own ssh doesn't
	// flood. An answer to it holds for the rest of that day.
	if it.Kind == "remote" {
		for i := len(s.Items) - 1; i >= 0; i-- {
			o := &s.Items[i]
			if o.Kind == "remote" && o.Addr == it.Addr && o.Refused == it.Refused && same(o.Tokens, it.Tokens) && it.At.Sub(o.At) < 24*time.Hour {
				o.Count++
				o.Last = it.At
				return false
			}
		}
	}
	if it.Kind == "refused" || it.Kind == "touch-id" || it.Kind == "decoy" || it.Kind == "keychain" {
		for i := len(s.Items) - 1; i >= 0; i-- {
			o := &s.Items[i]
			if o.Kind == it.Kind && o.Who == it.Who && o.From == it.From && o.Why == it.Why && o.Folder == it.Folder && same(o.Tokens, it.Tokens) && it.At.Sub(o.At) < 24*time.Hour {
				o.Count++
				o.Last = it.At
				return false
			}
		}
	}
	s.Items = append(s.Items, it)
	return true
}

func same(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// KnowsHost reports whether a command with token was seen reaching host
// before, also in the first days, when LearnHost reports nothing as news.
func (s *State) KnowsHost(token, host string) bool {
	_, known := s.Known["host|"+token+"|"+host]
	return known
}

// LearnHost notes that token went to host, and reports whether the user should
// hear about it: not while recording for that key is young (the first
// Learning period after its first host), nor for a host it went to before.
func (s *State) LearnHost(token, host string, now time.Time) (news bool) {
	k, first := "host|"+token+"|"+host, "hosts-since|"+token
	_, known := s.Known[k]
	since, recording := s.Known[first]
	s.Known[k] = now
	if !recording {
		s.Known[first] = now
		return false
	}
	return !known && now.Sub(since) >= Learning
}

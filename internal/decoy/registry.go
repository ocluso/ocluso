package decoy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/config"
)

// The registry records every placement: the file, the line or section, and a
// hash of each value, never the value. If something could read which values
// are decoys it would skip them, so the values themselves are kept nowhere.
//
// Honest limit: the file sits in ocluso's folder, which the guard keeps agents
// out of. Malware running as the user that knows ocluso can still read it and
// hash what it finds. Decoys catch everything that doesn't know ocluso.

// Print recognises one value without holding it.
type Print struct {
	Name string `json:"name"` // the variable it was given as
	Kind string `json:"kind"`
	Sum  string `json:"sum"`  // hex SHA-256 of the value
	Head string `json:"head"` // its first few characters, to find it fast
	Len  int    `json:"len"`
}

// Placement is one decoy that was put somewhere.
type Placement struct {
	ID    string    `json:"id"`
	Place string    `json:"place"` // one of Places
	File  string    `json:"file"`
	Item  string    `json:"item,omitempty"` // the keychain item's name; then File only says so
	At    time.Time `json:"at"`
	// Created: ocluso made the file. FileSum is its content then; removing
	// deletes it only while it is still exactly that.
	Created bool   `json:"created,omitempty"`
	FileSum string `json:"file_sum,omitempty"`
	// LineSum: the exact line ocluso appended (shell history). Newline: it
	// also added a line break before it, because the file did not end in one.
	LineSum string  `json:"line_sum,omitempty"`
	Newline bool    `json:"newline,omitempty"`
	Prints  []Print `json:"prints"`
	// What touched it, for the app's "none touched".
	Touched     int        `json:"touched,omitempty"`
	LastTouched *time.Time `json:"last_touched,omitempty"`
}

// Registry is ocluso's decoys.json.
type Registry struct {
	Version int `json:"version"`
	// Offered: plain `ocluso` asked once whether to plant decoys.
	Offered    *time.Time  `json:"offered,omitempty"`
	Placements []Placement `json:"placements"`
	// Reads: conversations whose agent opened a decoy file, and when. A
	// search for keys soon after turns a quiet note into an alert.
	Reads map[string]time.Time `json:"reads,omitempty"`
}

// Path is the registry's file.
func Path() string { return filepath.Join(config.Dir(), "decoys.json") }

// Load reads the registry; a missing file is an empty one.
func Load() (*Registry, error) {
	r := &Registry{Version: 1}
	b, err := os.ReadFile(Path())
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, errors.New("ocluso's list of decoys is damaged: " + err.Error())
	}
	return r, nil
}

// Update changes the registry under a lock.
func Update(fn func(r *Registry) error) error {
	if err := config.EnsureDir(); err != nil {
		return err
	}
	lf, err := os.OpenFile(Path()+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	for try := 0; syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; try++ {
		if try == 200 {
			return errors.New("ocluso's list of decoys is busy")
		}
		time.Sleep(5 * time.Millisecond)
	}
	r, err := Load()
	if err != nil {
		return err
	}
	if err := fn(r); err != nil {
		return err
	}
	for s, at := range r.Reads {
		if time.Since(at) > 24*time.Hour {
			delete(r.Reads, s)
		}
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	tmp := Path() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, Path())
}

// Sum is the hash a Print keeps.
func Sum(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
}

// PrintOf makes the Print of a value.
func PrintOf(v Value) Print {
	head := map[string]int{"github": 8, "aws": 8, "stripe": 14, "anthropic": 17, "openai": 12}[v.Kind]
	if v.Name == "AWS_SECRET_ACCESS_KEY" || head == 0 {
		head = 6
	}
	return Print{Name: v.Name, Kind: v.Kind, Sum: Sum(v.Value), Head: v.Value[:min(head, len(v.Value))], Len: len(v.Value)}
}

// Hit is a decoy found in some text.
type Hit struct {
	Start, End int
	Placement  string // its id
	Name, Kind string
}

// Matcher finds decoys by their prints.
type Matcher struct {
	prints []Print
	ids    []string
	lens   map[int]bool
}

// Matcher recognises the registry's decoys.
func (r *Registry) Matcher() *Matcher {
	m := &Matcher{lens: map[int]bool{}}
	for _, p := range r.Placements {
		for _, x := range p.Prints {
			if x.Head == "" || x.Len < len(x.Head) {
				continue
			}
			m.prints, m.ids = append(m.prints, x), append(m.ids, p.ID)
			m.lens[x.Len] = true
		}
	}
	return m
}

// Empty reports whether there is nothing to look for.
func (m *Matcher) Empty() bool { return m == nil || len(m.prints) == 0 }

// Find returns every decoy in b, in order.
func (m *Matcher) Find(b []byte) []Hit {
	if m.Empty() {
		return nil
	}
	var out []Hit
	for i, p := range m.prints {
		head := []byte(p.Head)
		for at := 0; at+p.Len <= len(b); {
			j := bytes.Index(b[at:], head)
			if j < 0 || at+j+p.Len > len(b) {
				break
			}
			s := at + j
			if Sum(string(b[s:s+p.Len])) == p.Sum {
				out = append(out, Hit{Start: s, End: s + p.Len, Placement: m.ids[i], Name: p.Name, Kind: p.Kind})
			}
			at = s + 1
		}
	}
	for i := 1; i < len(out); i++ { // few hits: insertion sort
		for j := i; j > 0 && out[j].Start < out[j-1].Start; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// FindString is Find for a string.
func (m *Matcher) FindString(s string) []Hit { return m.Find([]byte(s)) }

// Is reports whether v, without quotes and spaces around it, is a decoy.
func (m *Matcher) Is(v string) bool {
	if m.Empty() {
		return false
	}
	v = string(bytes.Trim([]byte(v), " \t\r\n\"'`"))
	if !m.lens[len(v)] {
		return false
	}
	sum := Sum(v)
	for _, p := range m.prints {
		if p.Sum == sum {
			return true
		}
	}
	return false
}

// Contains reports whether b holds a decoy anywhere.
func (m *Matcher) Contains(b []byte) bool { return len(m.Find(b)) > 0 }

// Longest is the length of the longest decoy, for scanning a stream.
func (m *Matcher) Longest() int {
	n := 0
	for l := range m.lens {
		n = max(n, l)
	}
	return n
}

// Mask puts the name of its variable in place of each decoy in s, the way
// ocluso masks a stored key: it looks like any other key.
func (m *Matcher) Mask(s string) string {
	hits := m.FindString(s)
	if len(hits) == 0 {
		return s
	}
	var b bytes.Buffer
	at := 0
	for _, h := range hits {
		if h.Start < at {
			continue
		}
		b.WriteString(s[at:h.Start])
		b.WriteString("[REDACTED:" + h.Name + "]")
		at = h.End
	}
	b.WriteString(s[at:])
	return b.String()
}

var known struct {
	sync.Mutex
	path  string
	mod   time.Time
	size  int64
	match *Matcher
}

// Known is the matcher for the decoys planted on this machine. It reads the
// registry again only when the file changed. Never nil.
func Known() *Matcher {
	p := Path()
	fi, err := os.Stat(p)
	known.Lock()
	defer known.Unlock()
	if err != nil {
		known.path, known.match = p, &Matcher{}
		return known.match
	}
	if known.match != nil && known.path == p && fi.ModTime().Equal(known.mod) && fi.Size() == known.size {
		return known.match
	}
	r, err := Load()
	if err != nil {
		r = &Registry{}
	}
	known.path, known.mod, known.size, known.match = p, fi.ModTime(), fi.Size(), r.Matcher()
	return known.match
}

// Watcher looks for decoys in a stream, such as a command's output, and calls
// On for each one found. It changes nothing that passes through.
type Watcher struct {
	mu    sync.Mutex
	M     *Matcher
	On    func(Hit)
	carry []byte
	seen  map[string]bool
}

func (w *Watcher) Write(p []byte) (int, error) {
	if w.M.Empty() || w.On == nil {
		return len(p), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	buf := append(w.carry, p...)
	for _, h := range w.M.Find(buf) {
		if w.seen == nil {
			w.seen = map[string]bool{}
		}
		if k := h.Placement + "|" + h.Name; !w.seen[k] {
			w.seen[k] = true
			w.On(h)
		}
	}
	keep := w.M.Longest() - 1
	if len(buf) > keep {
		buf = buf[len(buf)-keep:]
	}
	w.carry = append([]byte{}, buf...)
	return len(p), nil
}

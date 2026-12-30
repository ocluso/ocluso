// Package record keeps ocluso's own record of the settings that protect keys:
// what agents may have, each key's level, what the app tells you, which
// programs and repositories were approved. Those settings are files in the
// user's home folder, and anything running as the user can change them. So
// what a file says counts only as far as the record agrees, or the file is
// stricter: a change that makes ocluso less careful and wasn't made by ocluso
// doesn't count, and the user is told once.
//
// The record is a file too. What keeps a program from rewriting it along with
// the settings is its check value:
//
//   - With the signed Touch ID helper, a MAC made with the helper's own secret,
//     which macOS gives only to the helper, and the helper makes MACs only for
//     ocluso signed by the same developer. Making one asks nothing.
//   - Without it (Linux, a build from source, an older helper), a plain SHA-256.
//     That catches a change to the settings alone, not one that also rewrites
//     the record. ocluso says so.
//
// A seatbelt, not a wall: a program running as the user can delete the record
// and the mark that one was made, or put back an older record with the files
// it was made for. See THREAT_MODEL.md.
package record

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// How a record vouches for itself.
const (
	ByHelper   = "helper"   // a MAC from the signed Touch ID helper
	ByChecksum = "checksum" // a SHA-256 anyone could make
)

// File is the record on disk.
type File struct {
	Version int             `json:"version"`
	At      time.Time       `json:"at"`
	By      string          `json:"by"`
	Content json.RawMessage `json:"content"` // a Snapshot
	Sum     string          `json:"sum"`     // SHA-256 of Content, hex
	MAC     []byte          `json:"mac,omitempty"`
}

// Snapshot is what is recorded: only what protects, never a value.
type Snapshot struct {
	Keys     map[string]Key    `json:"keys"`
	Settings Settings          `json:"settings"`
	Agents   map[string]string `json:"agents"`   // agents.json: program -> agent
	Programs []string          `json:"programs"` // programs.json: what each name stood for
	Trusted  []string          `json:"trusted"`  // trusted-projects.json: what was approved
}

// Key is what protects one key.
type Key struct {
	Created    time.Time `json:"created"` // tells this entry from another of the same name
	NoAgents   bool      `json:"no_agents,omitempty"`
	Agents     []string  `json:"agents,omitempty"` // with NoAgents: the ones that may
	Level      int       `json:"level,omitempty"`  // store.LevelRank
	StandIn    bool      `json:"stand_in,omitempty"`
	ShortLived bool      `json:"short_lived,omitempty"`
	LockedOnly bool      `json:"locked_only,omitempty"`
	Only       []string  `json:"only,omitempty"`
	AsksOut    bool      `json:"asks_elsewhere,omitempty"` // outside Only it asks, instead of refusing
	Commands   []string  `json:"commands,omitempty"`
	AskToPush  bool      `json:"ask_to_push,omitempty"`  // a GitHub key under ocluso's own rules
	AskHosts   bool      `json:"ask_hosts,omitempty"`    // its commands reach a new host only after a yes
	Hosts      []string  `json:"hosts,omitempty"`        // with AskHosts: where they may connect without a question
	ReadOnly   bool      `json:"read_only,omitempty"`    // the user said it can't push
	Remote     string    `json:"remote,omitempty"`       // over SSH: "allow", "" or "refuse"
	ShortRight string    `json:"short_rights,omitempty"` // a Cloudflare parent: the rights of the keys it makes, as JSON
	ShortAt    string    `json:"short_at,omitempty"`     // a parent that is sent to make keys (Vault, Cloudflare, Tailscale): its --api-url, "-" for none
}

// Settings is what protects all keys.
type Settings struct {
	Floor     int      `json:"floor,omitempty"`
	AlertsOff bool     `json:"alerts_off,omitempty"`
	PlainOff  bool     `json:"plain_off,omitempty"`
	ProjOff   bool     `json:"projects_off,omitempty"`
	Downloads bool     `json:"downloads,omitempty"`
	LogTo     string   `json:"log_to,omitempty"` // as JSON
	Paused    []string `json:"paused,omitempty"` // "agents", "session:ID"
	Kube      []string `json:"kube_protected,omitempty"`
	MCP       []string `json:"mcp,omitempty"`          // approved launches, as JSON
	Repos     []string `json:"repos,omitempty"`        // "FOLDER\x00NAME\x00KEY"
	Remote    string   `json:"remote,omitempty"`       // keys over SSH without a mark: "" alerts, "refuse"
	SignIn    []string `json:"sign_in_apps,omitempty"` // apps that sign-ins go through: "WEB\x00KIND\x00CLIENT ID\x00NAME"
	PlainKeys bool     `json:"plain_keys,omitempty"`   // Standard keys kept unencrypted (migrate --to keychain --plain)
	KeepAt    string   `json:"keep_at,omitempty"`      // the place in another secret manager where added keys are sent
	Optional  []string `json:"key_optional,omitempty"` // commands that start without a key that can't be had
}

// Sum is the hex SHA-256 of b.
func Sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// contentSum is the sum of a record's content without the spaces that
// writing it indented adds.
func contentSum(content []byte) string {
	var b bytes.Buffer
	if json.Compact(&b, content) != nil {
		return Sum(content)
	}
	return Sum(b.Bytes())
}

// macInput is what the helper's MAC is of.
func macInput(content []byte) []byte {
	return fmt.Appendf(nil, "ocluso-record-1\n%s\n", contentSum(content))
}

// MACer makes a MAC with the helper. ErrNoHelper: this copy has no helper
// that can.
type MACer func(data []byte) ([]byte, error)

// ErrNoHelper says that no signed helper can make a MAC here.
var ErrNoHelper = errors.New("no signed Touch ID helper here")

// Read reads the record; nil if there is none.
func Read(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r File
	if err := json.Unmarshal(b, &r); err != nil || r.Version != 1 {
		return &File{}, fmt.Errorf("%s can't be read", path)
	}
	return &r, nil
}

// Snapshot is what r holds. Whether to believe it is Check's question.
func (r *File) Snapshot() (*Snapshot, error) {
	if r == nil || len(r.Content) == 0 {
		return nil, errors.New("empty")
	}
	var s Snapshot
	if err := json.Unmarshal(r.Content, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// What Check finds.
const (
	Fine       = "fine"       // it is what ocluso made, as far as can be told here
	Unprovable = "unprovable" // made by the helper, which can't be asked here: only its sum was checked
	Broken     = "broken"     // ocluso didn't make it
)

// Check says whether r is a record ocluso made. A record the helper made is
// checked with the helper; one made with a checksum only by its sum.
func (r *File) Check(mac MACer) (string, error) {
	if r == nil || r.Version != 1 || contentSum(r.Content) != r.Sum {
		return Broken, errors.New("its contents don't match its sum")
	}
	switch r.By {
	case ByChecksum:
		return Fine, nil
	case ByHelper:
		m, err := mac(macInput(r.Content))
		if errors.Is(err, ErrNoHelper) {
			return Unprovable, nil
		}
		if err != nil {
			return Unprovable, err
		}
		if !hmac.Equal(m, r.MAC) {
			return Broken, errors.New("its check value isn't the Touch ID helper's")
		}
		return Fine, nil
	}
	return Broken, fmt.Errorf("it is vouched for by %q", r.By)
}

// Write records s, with a MAC where the helper can make one.
func Write(path string, s *Snapshot, mac MACer, now time.Time) (*File, error) {
	s.normalize()
	content, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	r := &File{Version: 1, At: now.UTC(), By: ByChecksum, Content: content, Sum: contentSum(content)}
	if m, err := mac(macInput(content)); err == nil {
		r.By, r.MAC = ByHelper, m
	} else if !errors.Is(err, ErrNoHelper) {
		return nil, err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".record-*.json")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	if err = errors.Join(err, tmp.Chmod(0o600), tmp.Close()); err != nil {
		return nil, err
	}
	return r, os.Rename(tmp.Name(), path)
}

// Same reports whether two snapshots record the same.
func Same(a, b *Snapshot) bool {
	if a == nil || b == nil {
		return a == b
	}
	a.normalize()
	b.normalize()
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// Locked runs fn while no other ocluso changes the record.
func Locked(path string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

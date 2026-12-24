package project

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/jsonkeep"
)

// An .ocluso.toml is written by whoever wrote the repository, so it is a
// REQUEST for tokens, not permission. Nothing it declares is injected until
// the user approves it on this machine (`ocluso trust`). The approval is
// kept outside the repository, keyed by the file's location and by a digest
// of what it asks for, so a file that later asks for more must be approved
// again.

// Trust states.
const (
	TrustNone     = "untrusted" // never approved here
	TrustChanged  = "changed"   // approved before, but it now asks for something different
	TrustReplaced = "replaced"  // approved before, but a different directory is at this path now
	TrustOK       = "trusted"
)

// Grant is one approval.
type Grant struct {
	Digest    string    `json:"digest"`
	TrustedAt time.Time `json:"trusted_at"`
	Tokens    []string  `json:"tokens"`             // what was approved, for `trust --list`
	Commands  []string  `json:"commands,omitempty"` // empty = every command
	// DirID identifies the directory that held the file when it was approved.
	// A repository deleted and replaced by another at the same path gets a new
	// one, so the old approval does not carry over. Editing the file does not
	// change it.
	DirID string `json:"dir_id,omitempty"`
	// Refs are the variable -> token pairs approved for an env file. A token
	// can also be given by its address in a secret manager.
	Refs map[string]string `json:"refs,omitempty"`
	From map[string]string `json:"from,omitempty"` // [from] as approved
	// Uses says which of the user's tokens stands for a requested one (by
	// variable in an env file, by name in .ocluso.toml). An address is only
	// ever used through this.
	Uses map[string]string `json:"uses,omitempty"`
}

// Trust is the set of approved declaration files on this machine.
type Trust struct {
	path     string
	Projects map[string]Grant `json:"projects"` // key: resolved absolute path of the file
	// EnvFiles are approved .env files (see envfile.go), with the same kind of
	// key. An older ocluso drops them when it saves; they are then asked for again.
	EnvFiles map[string]Grant `json:"env_files,omitempty"`
	// Files are approved config files of any other kind (see configfile.go).
	Files map[string]FileGrant `json:"config_files,omitempty"`

	rest jsonkeep.Rest // fields of a newer ocluso
}

// Digest identifies what the declaration asks for: tokens, commands and env
// aliases. Comments, order and formatting do not change it.
func (p *Project) Digest() string {
	tokens := append([]string{}, p.Tokens...)
	sort.Strings(tokens)
	commands := append([]string{}, p.Commands...)
	sort.Strings(commands)
	// Each alias is its own [name, target] pair: joining them into one string
	// would let two different tables produce the same digest.
	env := make([][2]string, 0, len(p.Env))
	for k, v := range p.Env {
		env = append(env, [2]string{k, v})
	}
	sort.Slice(env, func(i, j int) bool { return env[i][0] < env[j][0] })
	b, _ := json.Marshal(struct {
		Tokens, Commands []string
		Env              [][2]string
	}{dedupe(tokens), dedupe(commands), env})
	if len(p.From) > 0 { // files without it keep the digest they always had
		from, _ := json.Marshal(struct{ From map[string]string }{p.From}) // keys are sorted
		b = append(b, from...)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func dedupe(sorted []string) []string {
	out := sorted[:0:0]
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// Key is the trust-store key for the file: the physical path of its
// directory plus the file name. Symlinks in the directory are resolved, so a
// repository reached through a symlink has one approval. The file itself is
// never resolved: a symlinked declaration must not take on its target's key.
func (p *Project) Key() string { return trustKey(p.Path) }

func trustKey(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	return filepath.Join(resolveDir(filepath.Dir(abs)), filepath.Base(abs))
}

// resolveDir resolves symlinks in dir. If dir no longer exists (a deleted
// repository), it resolves the deepest ancestor that does, so the key still
// matches the one recorded while it existed.
func resolveDir(dir string) string {
	dir = filepath.Clean(dir)
	rest := ""
	for d := dir; ; {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(d)
		if parent == d {
			return dir
		}
		rest = filepath.Join(filepath.Base(d), rest)
		d = parent
	}
}

// dirID returns "device:inode" of the directory holding path, or "".
func dirID(path string) string {
	fi, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return strconv.FormatUint(uint64(st.Dev), 10) + ":" + strconv.FormatUint(uint64(st.Ino), 10)
}

// Watch lets the CLI hold the trust store to ocluso's record of its settings
// (internal/cli/record.go). Loaded may leave out what the record doesn't have.
var Watch struct {
	Loaded func(path string, t *Trust)
	Saved  func(path string, t *Trust)
}

// LoadTrust reads the trust store at path. A missing file is an empty store.
// An unreadable or corrupt store is an error: callers must then treat every
// project as untrusted.
func LoadTrust(path string) (*Trust, error) {
	t, err := LoadTrustAsIs(path)
	if err == nil && Watch.Loaded != nil {
		Watch.Loaded(path, t)
	}
	return t, err
}

// LoadTrustAsIs is LoadTrust without the record: what the file says.
func LoadTrustAsIs(path string) (*Trust, error) {
	t := &Trust{path: path, Projects: map[string]Grant{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(b, t); err != nil {
		t.Projects, t.EnvFiles, t.Files = map[string]Grant{}, nil, nil
		return t, errors.New(path + ": " + err.Error())
	}
	if t.Projects == nil {
		t.Projects = map[string]Grant{}
	}
	t.rest = jsonkeep.Unknown(b, t)
	return t, nil
}

// State reports whether p is approved as it stands now.
func (t *Trust) State(p *Project) string {
	g, ok := t.Projects[p.Key()]
	switch {
	case !ok:
		return TrustNone
	case g.DirID != "" && g.DirID != dirID(p.Path):
		return TrustReplaced
	case g.Digest != p.Digest():
		return TrustChanged
	}
	return TrustOK
}

// Allow records an approval of p as it stands now.
func (t *Trust) Allow(p *Project, now time.Time) { t.AllowUses(p, nil, now) }

// AllowUses is Allow with the user's own tokens for what p asks for.
func (t *Trust) AllowUses(p *Project, uses map[string]string, now time.Time) {
	t.Projects[p.Key()] = Grant{Digest: p.Digest(), TrustedAt: now.UTC(), DirID: dirID(p.Path),
		Tokens: p.TokenNames(), Commands: append([]string{}, p.Commands...), From: clone(p.From), Uses: clone(uses)}
}

func clone(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// Revoke removes the approval for the declaration file at path (which may no
// longer exist). It reports whether there was one.
func (t *Trust) Revoke(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	for _, k := range []string{trustKey(path), filepath.Clean(abs)} {
		if _, ok := t.Projects[k]; ok {
			delete(t.Projects, k)
			return true
		}
	}
	return false
}

// UpdateTrust loads the store at path, applies fn and saves, holding a lock
// so two approvals at once cannot lose one another.
func UpdateTrust(path string, fn func(*Trust) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	t, err := LoadTrust(path)
	if err != nil {
		return err
	}
	if err := fn(t); err != nil {
		return err
	}
	return t.Save()
}

// Save writes the store atomically with private permissions.
func (t *Trust) Save() error {
	if err := os.MkdirAll(filepath.Dir(t.path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(t)
	if err == nil {
		b, err = json.MarshalIndent(json.RawMessage(t.rest.Add(b)), "", "  ")
	}
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(t.path), ".trust-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), t.path); err != nil {
		return err
	}
	if Watch.Saved != nil {
		Watch.Saved(t.path, t)
	}
	return nil
}

// Scope describes which commands the declaration applies to.
func (p *Project) Scope() string {
	if len(p.Commands) == 0 {
		return "every command"
	}
	return strings.Join(p.Commands, ", ")
}

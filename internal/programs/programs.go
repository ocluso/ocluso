// Package programs remembers which program each command name stood for when it
// got a key. A key is linked to a name such as gh, and PATH decides what that
// name is today: a program put in front of the real one would get the key.
//
// It notices another program under the same name. It is no lock: a program
// running as the same user can start ocluso with any program and key
// (`ocluso run -t KEY -- ./mine`), and can write this file.
package programs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Program is a file that may get the keys of Command.
type Program struct {
	Command string    `json:"command"`
	Path    string    `json:"path"`             // as PATH found it
	Real    string    `json:"real"`             // the file itself, behind any links
	Sum     string    `json:"sum"`              // SHA-256 of it
	Signer  string    `json:"signer,omitempty"` // TEAM/identifier of its Developer ID signature, checked
	Script  bool      `json:"script,omitempty"` // it starts with #!
	Stamp   string    `json:"stamp"`            // tells without reading it whether the file was written to since
	At      time.Time `json:"at"`
	ByYou   bool      `json:"by_you,omitempty"` // a person approved it; otherwise it was there first, or is an update
}

// File is what is remembered.
type File struct {
	Programs []Program `json:"programs"`
}

const perCommand = 12 // versions side by side, as version managers keep them

// Look says which file path is, without reading it.
func Look(command, path string) (Program, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return Program{}, err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return Program{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok {
		return Program{}, fmt.Errorf("%s is not a program", real)
	}
	// The change time can't be set back by whoever writes to the file.
	return Program{Command: command, Path: path, Real: real,
		Stamp: fmt.Sprintf("%d:%d:%d:%d:%d", st.Dev, st.Ino, fi.Size(), fi.ModTime().UnixNano(), changed(st))}, nil
}

// Read fills in what takes reading the file: its sum and who signed it.
func (p *Program) Read() error {
	f, err := os.Open(p.Real)
	if err != nil {
		return err
	}
	defer f.Close()
	h, start := sha256.New(), make([]byte, 2)
	n, err := io.ReadFull(f, start)
	if err != nil && n == 0 {
		return fmt.Errorf("%s is empty", p.Real)
	}
	h.Write(start[:n])
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	p.Script = string(start) == "#!"
	p.Sum, p.Signer = hex.EncodeToString(h.Sum(nil)), signer(p.Real)
	return nil
}

// Same reports whether p is the very file that was remembered, not written to
// since. It needs no reading.
func (f *File) Same(p Program) bool { return f.Known(p) != nil }

// Known is the remembered program that p is the very file of, not written to
// since, or nil.
func (f *File) Known(p Program) *Program {
	for i := range f.Programs {
		if k := &f.Programs[i]; k.Command == p.Command && k.Real == p.Real && k.Stamp == p.Stamp {
			return k
		}
	}
	return nil
}

// Fits reports whether p, once read, needs no question: the same bytes in the
// same place, a script that was edited there, another version in the same
// install, or a remembered program from the same developer, by its signature.
// The same bytes elsewhere are not enough: a script finds its other files next
// to itself.
func (f *File) Fits(p Program) bool { k, _ := f.Match(p); return k != nil }

// Match is the remembered program that p fits, as Fits tells, and how:
// "checksum", "script", "signature" or "version". The closest match wins.
func (f *File) Match(p Program) (*Program, string) {
	in, versioned := install(p.Real)
	var best *Program
	how, rank := "", 0
	for i := range f.Programs {
		k := &f.Programs[i]
		if k.Command != p.Command {
			continue
		}
		h, r := "", 0
		switch was, _ := install(k.Real); {
		case k.Real == p.Real && k.Sum == p.Sum:
			h, r = "checksum", 4
		case k.Real == p.Real && k.Script && p.Script:
			h, r = "script", 3
		case k.Signer != "" && k.Signer == p.Signer:
			h, r = "signature", 2
		case versioned && was == in:
			h, r = "version", 1
		}
		if r > rank || r == rank && r > 0 && k.At.After(best.At) {
			best, how, rank = k, h, r
		}
	}
	return best, how
}

var versionDir = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+)+(?:[-_+.][A-Za-z0-9._+-]*)?$`)

// install is the path of a program without its version, and whether it has
// one: Homebrew has gh in Cellar/gh/2.83.0/bin, and mise, asdf, tenv and nvm
// do the same. An update there is no news. Whoever can write there can also
// read the keychain, so asking at every update would stop nobody.
func install(real string) (string, bool) {
	parts := strings.Split(filepath.Dir(real), "/")
	found := false
	for i, x := range parts {
		if versionDir.MatchString(x) {
			parts[i], found = "*", true
		}
	}
	return strings.Join(parts, "/") + "/" + filepath.Base(real), found
}

// Last is what command was before: the same path if it is known, else the
// program remembered last. Nil if there is none.
func (f *File) Last(p Program) (last *Program) {
	for i := range f.Programs {
		k := &f.Programs[i]
		if k.Command != p.Command {
			continue
		}
		if k.Path == p.Path || k.Real == p.Real {
			return k
		}
		if last == nil || k.At.After(last.At) {
			last = k
		}
	}
	return last
}

// Remember adds p, in the place of what its file was before.
func (f *File) Remember(p Program) {
	var out []Program
	n := 0
	for i := len(f.Programs) - 1; i >= 0; i-- { // the newest first
		k := f.Programs[i]
		if k.Command == p.Command {
			if k.Real == p.Real {
				p.ByYou = p.ByYou || k.ByYou && k.Sum == p.Sum
				continue
			}
			if _, err := os.Stat(k.Real); err != nil || n >= perCommand-1 { // an old version, removed
				continue
			}
			n++
		}
		out = append([]Program{k}, out...)
	}
	f.Programs = append(out, p)
}

// Forget drops everything known about command.
func (f *File) Forget(command string) (n int) {
	var out []Program
	for _, k := range f.Programs {
		if k.Command == command {
			n++
		} else {
			out = append(out, k)
		}
	}
	f.Programs = out
	return n
}

// Watch lets the CLI hold this file to ocluso's record of its settings
// (internal/cli/record.go). Loaded may leave out what the record doesn't have.
var Watch struct {
	Loaded func(path string, f *File)
	Saved  func(path string, f *File)
}

// Load reads the file at path. A file that is missing is empty; one that can't
// be read is an error, or damaging it would be a way around the question.
func Load(path string) (*File, error) {
	f, err := load(path)
	if err == nil && Watch.Loaded != nil {
		Watch.Loaded(path, f)
	}
	return f, err
}

// LoadAsIs is Load without the record: what the file says.
func LoadAsIs(path string) (*File, error) { return load(path) }

func load(path string) (*File, error) {
	f := &File{}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err == nil {
		err = json.Unmarshal(b, f)
	}
	if err != nil {
		return nil, fmt.Errorf("can't read %s: %w", path, err)
	}
	return f, nil
}

// Update changes the file at path, one process at a time.
func Update(path string, fn func(*File)) error {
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
	f, err := Load(path)
	if err != nil {
		return err
	}
	fn(f)
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".programs-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if Watch.Saved != nil {
		Watch.Saved(path, f)
	}
	return nil
}

// AdminOnly reports whether only an administrator can change what path
// starts: root owns the file and every folder and link on the way, and nobody
// else may write there. /usr/bin is so; Homebrew's folder is not.
func AdminOnly(path string) bool {
	if os.Getuid() == 0 || !filepath.IsAbs(path) {
		return false
	}
	for range 20 {
		in := filepath.Dir(path)
		dir, err := filepath.EvalSymlinks(in)
		if err != nil || !rootsFolders(in) || !rootsFolders(dir) {
			return false
		}
		at := filepath.Join(dir, filepath.Base(path))
		fi, err := os.Lstat(at)
		if err != nil || !roots(fi) {
			return false
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			return fi.Mode().IsRegular()
		}
		to, err := os.Readlink(at)
		if err != nil {
			return false
		}
		if !filepath.IsAbs(to) {
			to = filepath.Join(dir, to)
		}
		path = to
	}
	return false
}

func rootsFolders(dir string) bool {
	for {
		if fi, err := os.Lstat(dir); err != nil || !roots(fi) {
			return false
		}
		up := filepath.Dir(dir)
		if up == dir {
			return true
		}
		dir = up
	}
}

func roots(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && (fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0o022 == 0)
}

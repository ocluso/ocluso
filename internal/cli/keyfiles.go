package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyfile"
	"github.com/DeeAjayi/ocluso/internal/redact"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// A key file's contents are in a box (see package keyfile); the token's value
// is the key to it. A box is written once and never changed: a replacement
// gets a box of its own, and the one before is kept.

func boxPath(box string) string { return filepath.Join(config.Dir(), "keyfiles", filepath.Base(box)) }

func newBox(name string) string { return name + "-" + audit.NewID() + ".box" }

// fileBox is what a box holds: the file as it was, byte for byte, and for an SSH
// key also the form ocluso signs with, which needs no passphrase.
type fileBox struct {
	File []byte `json:"file"`
	Sign []byte `json:"sign,omitempty"`
}

func (a *App) openBox(t *store.Token, box string) (k fileBox, err error) {
	kr, err := a.keyring()
	if err != nil {
		return k, err
	}
	key, err := kr.Fetch(t.Name)
	if err != nil {
		return k, err
	}
	return readKept(key, t.Name, box)
}

func readKept(key, name, box string) (k fileBox, err error) {
	b, err := keyfile.ReadBox(boxPath(box), key, name)
	if err == nil {
		err = json.Unmarshal(b, &k)
	}
	return k, err
}

// keepLock lets one `keep` at a time choose a name, store and delete.
func keepLock() (unlock func(), err error) {
	if err := config.EnsureDir(); err != nil {
		return nil, err
	}
	l, err := os.OpenFile(filepath.Join(config.Dir(), "keep.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(l.Fd()), syscall.LOCK_EX); err != nil {
		l.Close()
		return nil, err
	}
	return func() { l.Close() }, nil
}

// storeKeyFile puts k into ocluso as t and proves that it comes out again.
// The caller holds keepLock.
func (a *App) storeKeyFile(t *store.Token, k fileBox) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	key := keyfile.NewKey()
	if f.Get(t.Name) != nil || orphan(kr, t.Name, key) {
		return fmt.Errorf("%s was taken just now, or your keychain has an old entry of that name. Choose another with --name", t.Name)
	}
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	t.KeyFile.Box = newBox(t.Name)
	if err := keyfile.WriteBox(boxPath(t.KeyFile.Box), key, t.Name, b); err != nil {
		return err
	}
	if _, _, err := a.storeNewToken(t, key, "", false, "cli"); err != nil {
		os.Remove(boxPath(t.KeyFile.Box))
		return err
	}
	return a.proveKept(t.Name, k)
}

// proveKept opens the file again the way a later command will: from the saved
// settings and the keychain.
func (a *App) proveKept(name string, want fileBox) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(name)
	if t == nil || t.KeyFile == nil {
		return fmt.Errorf("%s was changed by another command just now, so the file was left alone", name)
	}
	got, err := a.openBox(t, t.KeyFile.Box)
	if err != nil || !bytes.Equal(got.File, want.File) || !bytes.Equal(got.Sign, want.Sign) {
		return fmt.Errorf("%s was stored, but reading it back failed, so the file was left alone (%v)", name, err)
	}
	return keyfile.SyncDir(config.Dir())
}

// notPlain refuses what can't be passed on as a value.
func notPlain(t *store.Token) error {
	switch {
	case t.SSH():
		return fmt.Errorf("%s is an SSH key. ssh and git use it by themselves, and nothing else gets it", t.Name)
	case t.KeyFile != nil:
		return fmt.Errorf("%s is a key file. Commands get its path: ocluso run -t %s -- COMMAND {}", t.Name, t.Name)
	}
	return notKube(t)
}

// keyDir holds key files while one command runs. Programs that take a key as
// a file open it by path, some of them more than once, so a pipe won't do.
type keyDir struct {
	dir   string
	lock  *os.File
	after []io.Closer // gateways and their folders, closed with the rest
}

// closeAfter has c closed when the keys are.
func (k *keyDir) closeAfter(c io.Closer) { k.after = append(k.after, c) }

const keyDirPrefix = "ocluso-key-"

var (
	lentMu   sync.Mutex
	lentDirs = map[string]bool{}
	lentOnce sync.Once
	// passedOn: a command is running, and the runner passes signals on to it
	// and returns, so the folder is removed in the usual way.
	passedOn bool
)

// guardLent removes what is lent if a signal ends this process.
func guardLent() {
	c := make(chan os.Signal, 4)
	signal.Notify(c, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	for s := range c {
		lentMu.Lock()
		if passedOn {
			lentMu.Unlock()
			continue
		}
		for d := range lentDirs {
			os.RemoveAll(d)
		}
		os.Exit(128 + int(s.(syscall.Signal)))
	}
}

var oddName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// lend writes t's file where only the user can read it, until close.
func (k *keyDir) lend(t *store.Token, b []byte) (string, error) {
	if k.dir == "" {
		sweepKeyDirs()
		lentOnce.Do(func() { go guardLent() })
		d, err := os.MkdirTemp("", keyDirPrefix) // 0700
		if err != nil {
			return "", err
		}
		lentMu.Lock()
		lentDirs[d] = true
		lentMu.Unlock()
		k.dir = d
		if k.lock, err = os.OpenFile(filepath.Join(d, ".lock"), os.O_CREATE|os.O_RDWR, 0o600); err != nil {
			return "", err
		}
		// Held as long as this process lives: a folder nobody holds is a leftover.
		if err := syscall.Flock(int(k.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			return "", err
		}
	}
	sub := filepath.Join(k.dir, t.Name)
	if err := os.Mkdir(sub, 0o700); err != nil && !os.IsExist(err) {
		return "", err
	}
	// Some programs go by the name. It came with a download, and may end up in
	// a shell, so only its harmless characters are kept.
	name := strings.TrimLeft(oddName.ReplaceAllString(filepath.Base(t.KeyFile.File), "_"), "-.")
	p := filepath.Join(sub, firstNonEmpty(name, "key"))
	return p, os.WriteFile(p, b, 0o400) // what a command writes to it would be lost
}

func (k *keyDir) close() {
	for i := len(k.after) - 1; i >= 0; i-- {
		k.after[i].Close()
	}
	k.after = nil
	if k.dir != "" {
		os.RemoveAll(k.dir)
		lentMu.Lock()
		delete(lentDirs, k.dir)
		lentMu.Unlock()
		k.dir = ""
	}
	if k.lock != nil {
		k.lock.Close()
		k.lock = nil
	}
}

// running tells guardLent that the runner deals with signals from here on.
func (k *keyDir) running() {
	if k.dir != "" {
		lentMu.Lock()
		passedOn = true
		lentMu.Unlock()
	}
}

// sweepKeyDirs removes what a killed ocluso left behind.
func sweepKeyDirs() {
	old, _ := filepath.Glob(filepath.Join(os.TempDir(), keyDirPrefix+"*"))
	for _, d := range old {
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() || time.Since(fi.ModTime()) < 10*time.Second { // may be in the making
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
			continue
		}
		l, err := os.OpenFile(filepath.Join(d, ".lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			continue
		}
		if syscall.Flock(int(l.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
			os.RemoveAll(d)
		}
		l.Close()
	}
}

// fileSecrets are the parts of a key file to hide in a command's output.
func fileSecrets(t *store.Token, b []byte) (out []redact.Secret) {
	for _, l := range keyfile.Parts(b, t.KeyFile.Binary) {
		out = append(out, redact.Secret{Name: t.Name, Value: l})
	}
	return out
}

// pathArg: {} alone, or after something like --key= or @.
var pathArg = regexp.MustCompile(`^[-@A-Za-z0-9_.:=/]*\{\}$`)

// fillPath puts the path of the only key file where the command says {}.
func fillPath(argv []string, r *resolved) ([]string, error) {
	out := append([]string{}, argv...)
	for i, x := range out {
		if i == 0 || len(r.files) == 0 || !pathArg.MatchString(x) {
			continue
		}
		if len(r.files) > 1 {
			return nil, errors.New("{} can stand for one key file, and this command gets several. Use their variables instead, inside sh -c '...'")
		}
		out[i] = strings.TrimSuffix(x, "{}") + r.files[0]
	}
	return out, nil
}

// notPlainHere is for commands that would put another value in a key file's place.
func notPlainHere(t *store.Token) error {
	return fmt.Errorf("%s is a key file, which this would make useless. Choose another name, or see: ocluso help keep", t.Name)
}

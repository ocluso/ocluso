// Package keyring stores token values in the operating system's secure
// storage. It is the ONLY place in ocluso that persists a value.
//
//   - macOS: the login Keychain, via /usr/bin/security. Values are passed on
//     stdin (hex-encoded, using `security -i`), never on argv, so they are not
//     visible in `ps`.
//   - Linux: the Secret Service (GNOME Keyring, KWallet, KeePassXC) via
//     `secret-tool`, which also reads the value from stdin.
package keyring

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// BeforeRead, when set, is called before ocluso starts a tool that the
// keychain watch counts as a read (security -w and -i, op, secret-tool). The keychain watch sees those starts
// from the root side; the CLI uses this to write one line to its log first,
// so that the watch can tell ocluso's own reads by the process's pid
// (docs/KEYCHAIN_WATCH.md). It gets no name and no value.
var BeforeRead func()

func beforeRead() {
	if f := BeforeRead; f != nil {
		f()
	}
}

// ErrNotFound is returned when no value is stored under a name.
var ErrNotFound = errors.New("not found in keychain")

// Backend is a secure value store.
type Backend interface {
	Set(name, value string) error
	Get(name string) (string, error)
	Delete(name string) error
	Description() string
}

var validName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}$`)

// ValidateName rejects names that could be confused with options or need quoting.
func ValidateName(name string) error {
	if !validName.MatchString(name) {
		return fmt.Errorf("invalid token name %q: use letters, digits, '_', '.', '-' (max 128)", name)
	}
	return nil
}

var (
	extraMu       sync.Mutex
	extraBackends = map[string]func(service string) (Backend, error){}
)

// register lets build-tagged files (tests) add backends.
func register(name string, f func(service string) (Backend, error)) {
	extraMu.Lock()
	defer extraMu.Unlock()
	extraBackends[name] = f
}

// Available lists backend names usable via $OCLUSO_KEYRING.
func Available() []string {
	names := []string{"macos-keychain", "secret-service", OnePasswordName}
	extraMu.Lock()
	for n := range extraBackends {
		names = append(names, n)
	}
	extraMu.Unlock()
	sort.Strings(names)
	return names
}

// OnePasswordName is the backend name for 1Password.
const OnePasswordName = "1password"

// PlatformDefault is the OS store name ($OCLUSO_KEYRING overrides).
func PlatformDefault() string {
	if n := os.Getenv("OCLUSO_KEYRING"); n != "" {
		return n
	}
	switch runtime.GOOS {
	case "darwin":
		return "macos-keychain"
	case "linux", "freebsd", "openbsd", "netbsd":
		return "secret-service"
	}
	return ""
}

// Open returns the platform's default backend.
func Open(service string) (Backend, error) { return OpenNamed(PlatformDefault(), service, "") }

// OpenDaemonKeychain opens a dedicated macOS keychain file, unlocking it with
// pw before each use. It is for the broker daemon (internal/broker), which
// runs as its own user with no GUI login and therefore cannot use the login
// keychain. macOS only.
func OpenDaemonKeychain(service, keychainPath, pw string) (Backend, error) {
	if runtime.GOOS != "darwin" {
		return nil, fmt.Errorf("a dedicated broker keychain is only supported on macOS, not %s", runtime.GOOS)
	}
	// Both end up on a line `security -i` reads: nothing that could end it or
	// start another command.
	bad := func(s string) bool { return strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) }
	if !filepath.IsAbs(keychainPath) || bad(keychainPath) {
		return nil, fmt.Errorf("the broker keychain must be a full path, not %q", keychainPath)
	}
	if pw == "" || bad(pw) {
		return nil, errors.New("the broker keychain's password file is empty or not one line of text")
	}
	return newMacOSKeychain(service, keychainPath, pw), nil
}

// OpenNamed returns the backend called name. opVault applies to 1Password.
func OpenNamed(name, service, opVault string) (Backend, error) {
	switch name {
	case "":
		return nil, fmt.Errorf("no secure storage backend for %s", runtime.GOOS)
	case "macos-keychain":
		return newMacOS(service), nil
	case "secret-service":
		return newSecretService(service), nil
	case OnePasswordName:
		return NewOnePassword(opVault), nil
	}
	extraMu.Lock()
	f, ok := extraBackends[name]
	extraMu.Unlock()
	if ok {
		return f(service)
	}
	return nil, fmt.Errorf("unknown keyring backend %q (available: %v)", name, Available())
}

// LegacyService is the keychain service used before the rename to ocluso.
const LegacyService = "tokenward"

// OpenLegacy opens the items stored under the old name.
func OpenLegacy(name, opVault string) (Backend, error) {
	if name == OnePasswordName {
		return &onePassword{vault: opVault, prefix: LegacyService + "."}, nil
	}
	return OpenNamed(name, LegacyService, opVault)
}

// Memory is an in-process backend for unit tests.
type Memory struct {
	mu sync.Mutex
	m  map[string]string
}

func NewMemory() *Memory { return &Memory{m: map[string]string{}} }

func (b *Memory) Set(name, value string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m[name] = value
	return nil
}

func (b *Memory) Get(name string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.m[name]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (b *Memory) Delete(name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.m[name]; !ok {
		return ErrNotFound
	}
	delete(b.m, name)
	return nil
}

func (b *Memory) Description() string { return "in-memory (tests)" }

//go:build testkeyring

package keyring

// This file is compiled ONLY with `-tags testkeyring` (used by the end-to-end
// tests, which must run many separate ocluso processes without touching
// the real keychain). Release builds cannot store values on disk.

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

func init() {
	register("testfile", func(service string) (Backend, error) {
		dir := os.Getenv("OCLUSO_TEST_KEYRING_DIR")
		if dir == "" {
			return nil, errors.New("OCLUSO_TEST_KEYRING_DIR not set")
		}
		return &testFile{dir: filepath.Join(dir, service)}, nil
	})
}

type testFile struct{ dir string }

func (t *testFile) path(name string) string {
	return filepath.Join(t.dir, hex.EncodeToString([]byte(name)))
}

func (t *testFile) Set(name, value string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if err := os.MkdirAll(t.dir, 0o700); err != nil {
		return err
	}
	// Stored XOR-obfuscated so a plain grep for the value in the test sandbox
	// only finds it if something ELSE leaked it.
	b := []byte(value)
	for i := range b {
		b[i] ^= 0x5a
	}
	return os.WriteFile(t.path(name), b, 0o600)
}

func (t *testFile) Get(name string) (string, error) {
	beforeRead()
	b, err := os.ReadFile(t.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	for i := range b {
		b[i] ^= 0x5a
	}
	return string(b), nil
}

func (t *testFile) Delete(name string) error {
	err := os.Remove(t.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

func (t *testFile) Description() string { return "test keyring (testkeyring build tag)" }

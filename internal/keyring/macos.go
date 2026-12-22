package keyring

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// macOS backend: generic passwords in the default (login) keychain,
// service=<service>, account=<token name>.
//
// A dedicated keychain file (keychain != "") is used by the broker daemon,
// which runs as its own user with no GUI login and so has no login keychain.
// It is unlocked with unlockPW before each operation.
type macOS struct {
	service  string
	bin      string
	keychain string // "" = default (login) search list
	unlockPW string // for a dedicated keychain
}

func newMacOS(service string) *macOS { return &macOS{service: service, bin: "/usr/bin/security"} }

// newMacOSKeychain targets a specific keychain file, unlocking it with pw
// before each use. See the broker daemon (internal/broker).
func newMacOSKeychain(service, keychainPath, pw string) *macOS {
	return &macOS{service: service, bin: "/usr/bin/security", keychain: keychainPath, unlockPW: pw}
}

func (k *macOS) Description() string {
	if k.keychain != "" {
		return "macOS Keychain " + k.keychain + " (service " + k.service + ")"
	}
	return "macOS Keychain (service " + k.service + ")"
}

// kc appends the dedicated keychain, if any, as the trailing argument that
// security's *-generic-password verbs accept.
func (k *macOS) kc(args []string) []string {
	if k.keychain != "" {
		return append(args, k.keychain)
	}
	return args
}

// unlock opens the dedicated keychain. The password goes on stdin (security
// -i), never on argv. A login keychain (keychain == "") needs no unlock.
func (k *macOS) unlock() error {
	if k.keychain == "" || k.unlockPW == "" {
		return nil
	}
	cmd := exec.Command(k.bin, "-i")
	cmd.Stdin = strings.NewReader("unlock-keychain -p " + quote(k.unlockPW) + " " + quote(k.keychain) + "\n")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("could not unlock keychain: %s", sanitize(out.String(), k.unlockPW))
	}
	return nil
}

// maxInteractiveLine is the line limit of `security -i`.
const maxInteractiveLine = 4000

func (k *macOS) Set(name, value string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	beforeRead() // security -i: the watch can't see what it is told, so it counts as a read
	if err := k.unlock(); err != nil {
		return err
	}
	// `security -i` reads commands from stdin, so the value never appears in
	// argv. -X takes the password as hex, which avoids any quoting issues.
	line := fmt.Sprintf("add-generic-password -U -s %s -a %s -l %s -X %s",
		k.service, name, quote("ocluso: "+name), hex.EncodeToString([]byte(value)))
	if k.keychain != "" {
		line += " " + quote(k.keychain)
	}
	line += "\n"
	if len(line) > maxInteractiveLine {
		return fmt.Errorf("value too long for the macOS keychain CLI (%d bytes max)", (maxInteractiveLine-200)/2)
	}
	cmd := exec.Command(k.bin, "-i")
	cmd.Stdin = strings.NewReader(line)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("keychain write failed: %s", sanitize(out.String(), value))
	}
	// `security -i` can exit 0 even when the command failed; verify.
	got, err := k.Get(name)
	if err != nil {
		return fmt.Errorf("keychain write could not be verified: %v (%s)", err, sanitize(out.String(), value))
	}
	if got != value {
		return errors.New("keychain write could not be verified: stored value differs")
	}
	return nil
}

func (k *macOS) Get(name string) (string, error) {
	if err := ValidateName(name); err != nil {
		return "", err
	}
	beforeRead()
	if err := k.unlock(); err != nil {
		return "", err
	}
	cmd := exec.Command(k.bin, k.kc([]string{"find-generic-password", "-s", k.service, "-a", name, "-w"})...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 44 {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("keychain read failed: %s", strings.TrimSpace(errb.String()))
	}
	return strings.TrimSuffix(out.String(), "\n"), nil
}

func (k *macOS) Delete(name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if err := k.unlock(); err != nil {
		return err
	}
	cmd := exec.Command(k.bin, k.kc([]string{"delete-generic-password", "-s", k.service, "-a", name})...)
	var errb bytes.Buffer
	cmd.Stdout = &bytes.Buffer{}
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 44 {
			return ErrNotFound
		}
		return fmt.Errorf("keychain delete failed: %s", strings.TrimSpace(errb.String()))
	}
	return nil
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

// sanitize makes sure an error message can never carry the value (or its hex).
func sanitize(msg, value string) string {
	msg = strings.TrimSpace(msg)
	if value != "" {
		msg = strings.ReplaceAll(msg, value, "[REDACTED]")
		msg = strings.ReplaceAll(msg, hex.EncodeToString([]byte(value)), "[REDACTED]")
	}
	return msg
}

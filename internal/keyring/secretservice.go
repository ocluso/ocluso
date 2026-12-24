package keyring

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// secretService stores values via the freedesktop Secret Service using
// `secret-tool` (package libsecret-tools). Attributes: service, account.
type secretService struct {
	service string
}

func newSecretService(service string) *secretService { return &secretService{service: service} }

func (s *secretService) Description() string {
	return "Secret Service via secret-tool (service " + s.service + ")"
}

func (s *secretService) bin() (string, error) {
	p, err := exec.LookPath("secret-tool")
	if err != nil {
		return "", errors.New("secret-tool not found: install libsecret-tools (Debian/Ubuntu) or libsecret (Fedora/Arch)")
	}
	return p, nil
}

func (s *secretService) Set(name, value string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	bin, err := s.bin()
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, "store", "--label=ocluso: "+name, "service", s.service, "account", name)
	cmd.Stdin = strings.NewReader(value) // value via stdin, never argv
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("secret service write failed: %s", sanitize(errb.String(), value))
	}
	return nil
}

func (s *secretService) Get(name string) (string, error) {
	if err := ValidateName(name); err != nil {
		return "", err
	}
	bin, err := s.bin()
	if err != nil {
		return "", err
	}
	beforeRead()
	cmd := exec.Command(bin, "lookup", "service", s.service, "account", name)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		if out.Len() == 0 && errb.Len() == 0 {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("secret service read failed: %s", strings.TrimSpace(errb.String()))
	}
	if out.Len() == 0 {
		return "", ErrNotFound
	}
	return strings.TrimSuffix(out.String(), "\n"), nil
}

func (s *secretService) Delete(name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if _, err := s.Get(name); err != nil {
		return err
	}
	bin, _ := s.bin()
	cmd := exec.Command(bin, "clear", "service", s.service, "account", name)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("secret service delete failed: %s", strings.TrimSpace(errb.String()))
	}
	return nil
}

package keyring

// 1Password backend, via the 1Password CLI (`op`, >= 2.23).
//
// Each token is an "API Credential" item titled "ocluso.<NAME>" (tag
// "ocluso") whose concealed "credential" field holds the value.
//
//   - Values never appear in argv: create/edit send the item as JSON on
//     stdin (`op item create -`, `op item edit <id>` with stdin JSON).
//   - Reads use `op item get … --format json`, so no secret-reference
//     escaping issues and no trailing-newline ambiguity.
//   - With the 1Password desktop app's CLI integration enabled, reads are
//     gated by Touch ID / your account password - including reads triggered
//     by an AI agent running `tofu plan`, which then needs you to approve.
//   - Works with service accounts (OP_SERVICE_ACCOUNT_TOKEN) for CI.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// OnePasswordTitlePrefix is prepended to token names to form item titles.
const OnePasswordTitlePrefix = "ocluso."

type onePassword struct {
	vault  string // empty: op's default vault for create, all vaults for reads
	prefix string // item title prefix
	bin    string
}

// NewOnePassword returns the 1Password backend for vault ("" = default).
func NewOnePassword(vault string) Backend {
	return &onePassword{vault: vault, prefix: OnePasswordTitlePrefix}
}

// OnePasswordBinary locates `op` ($OCLUSO_OP, PATH, common install paths).
func OnePasswordBinary() (string, error) {
	if p := os.Getenv("OCLUSO_OP"); p != "" {
		return p, nil
	}
	if p, err := exec.LookPath("op"); err == nil {
		return p, nil
	}
	for _, p := range []string{"/opt/homebrew/bin/op", "/usr/local/bin/op"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("1Password CLI (op) not found: install it (brew install 1password-cli) and enable " +
		"'Integrate with 1Password CLI' in the 1Password app (Settings > Developer)")
}

func (o *onePassword) Description() string {
	if o.vault != "" {
		return "1Password (vault " + o.vault + ")"
	}
	return "1Password (default vault)"
}

func (o *onePassword) title(name string) string { return o.prefix + name }

func (o *onePassword) run(stdin []byte, args ...string) ([]byte, string, error) {
	if o.bin == "" {
		b, err := OnePasswordBinary()
		if err != nil {
			return nil, "", err
		}
		o.bin = b
	}
	if o.vault != "" {
		args = append(args, "--vault", o.vault)
	}
	beforeRead()
	cmd := exec.Command(o.bin, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	return out.Bytes(), strings.TrimSpace(errb.String()), err
}

func isNotFound(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "isn't an item") || strings.Contains(s, "not found") ||
		strings.Contains(s, "no item found") || strings.Contains(s, "could not find")
}

type opField struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type,omitempty"`
	Purpose string `json:"purpose,omitempty"`
	Label   string `json:"label,omitempty"`
	Value   string `json:"value,omitempty"`
}

// item fetches the full item JSON (values included only with --reveal).
func (o *onePassword) item(name string, reveal bool) (map[string]any, error) {
	args := []string{"item", "get", o.title(name), "--format", "json"}
	if reveal {
		args = append(args, "--reveal")
	}
	out, stderr, err := o.run(nil, args...)
	if err != nil {
		if isNotFound(stderr) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("1Password: %s", firstLine(stderr, err))
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		return nil, errors.New("1Password: unexpected output from op item get")
	}
	return m, nil
}

func firstLine(stderr string, err error) string {
	if stderr == "" {
		return err.Error()
	}
	return strings.SplitN(stderr, "\n", 2)[0]
}

func (o *onePassword) Get(name string) (string, error) {
	if err := ValidateName(name); err != nil {
		return "", err
	}
	m, err := o.item(name, true)
	if err != nil {
		return "", err
	}
	fields, _ := m["fields"].([]any)
	for _, f := range fields {
		fm, _ := f.(map[string]any)
		if fm["id"] == "credential" || fm["label"] == "credential" {
			if v, ok := fm["value"].(string); ok && v != "" {
				return v, nil
			}
		}
	}
	return "", fmt.Errorf("1Password item %q has no credential field", o.title(name))
}

func (o *onePassword) Set(name, value string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	existing, err := o.item(name, false)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if existing == nil {
		tmpl := map[string]any{
			"title":    o.title(name),
			"category": "API_CREDENTIAL",
			"tags":     []string{"ocluso"},
			"fields": []opField{
				{ID: "credential", Type: "CONCEALED", Label: "credential", Value: value},
				{ID: "notesPlain", Type: "STRING", Purpose: "NOTES", Label: "notesPlain",
					Value: "Managed by ocluso. Use it with: ocluso run -t " + name + " -- <command>"},
			},
		}
		b, _ := json.Marshal(tmpl)
		if _, stderr, err := o.run(b, "item", "create", "-"); err != nil {
			return fmt.Errorf("1Password create failed: %s", sanitize(firstLine(stderr, err), value))
		}
	} else {
		// Replace only the credential field and send the item back on stdin.
		fields, _ := existing["fields"].([]any)
		found := false
		for _, f := range fields {
			if fm, ok := f.(map[string]any); ok && (fm["id"] == "credential" || fm["label"] == "credential") {
				fm["value"] = value
				found = true
			}
		}
		if !found {
			existing["fields"] = append(fields, map[string]any{"id": "credential", "type": "CONCEALED", "label": "credential", "value": value})
		}
		id, _ := existing["id"].(string)
		if id == "" {
			id = o.title(name)
		}
		b, _ := json.Marshal(existing)
		if _, stderr, err := o.run(b, "item", "edit", id); err != nil {
			return fmt.Errorf("1Password update failed (needs op >= 2.23): %s", sanitize(firstLine(stderr, err), value))
		}
	}
	got, err := o.Get(name)
	if err != nil {
		return fmt.Errorf("1Password write could not be verified: %v", err)
	}
	if got != value {
		return errors.New("1Password write could not be verified: stored value differs")
	}
	return nil
}

// Delete archives the item (recoverable from 1Password's Archive).
func (o *onePassword) Delete(name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	_, stderr, err := o.run(nil, "item", "delete", o.title(name), "--archive")
	if err != nil {
		if isNotFound(stderr) {
			return ErrNotFound
		}
		return fmt.Errorf("1Password delete failed: %s", firstLine(stderr, err))
	}
	return nil
}

package lockdown

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/DeeAjayi/ocluso/internal/setup"
)

// Plan is what locking or unlocking an agent changes in its settings file.
type Plan struct {
	Agent   string   `json:"agent"`
	File    string   `json:"file"`
	Lines   []string `json:"changes"` // in plain words
	Costs   []string `json:"costs,omitempty"`
	Diff    string   `json:"diff"`
	Same    bool     `json:"unchanged"` // the file already says it
	Before  string   `json:"-"`
	After   string   `json:"-"`
	Existed bool     `json:"-"`
	Undo    *Undo    `json:"-"`
}

// Undo is what unlocking needs to put the settings file back.
type Undo struct {
	File     string           `json:"file"`
	Created  bool             `json:"created,omitempty"` // lock down made the file
	Before   string           `json:"before"`            // the file as it was
	AfterSum string           `json:"after_sha"`         // the file as lock down left it
	JSON     []setup.JSONUndo `json:"json,omitempty"`    // Claude Code: setting by setting
	Objects  []string         `json:"objects,omitempty"` // Claude Code: objects lock down made
	// Codex: top-level lines lock down took out, and the network_proxy line it
	// took out of the user's own [features] table ("" none).
	TOMLTop     []string `json:"toml_top,omitempty"`
	TOMLFeature string   `json:"toml_feature,omitempty"`
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// read returns the file, whether it exists, and refuses one that is a link:
// lock down writes the agent's file itself, never through a link elsewhere.
func read(path string) (string, bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return "", false, fmt.Errorf("%s is a link; ocluso doesn't edit settings through a link", path)
	}
	if !fi.Mode().IsRegular() {
		return "", false, fmt.Errorf("%s is not a file", path)
	}
	b, err := os.ReadFile(path)
	return string(b), true, err
}

// PlanLock computes what locking agent changes.
func PlanLock(e Env, agent string) (*Plan, error) {
	path := e.SettingsFile(agent)
	if path == "" {
		return nil, fmt.Errorf("ocluso doesn't offer lock down for %s: it hasn't checked that agent's sandbox", Label(agent))
	}
	before, existed, err := read(path)
	if err != nil {
		return nil, err
	}
	p := &Plan{Agent: agent, File: path, Before: before, Existed: existed, Costs: Costs(agent)}
	u := &Undo{File: path, Created: !existed, Before: before}
	switch agent {
	case ClaudeCode:
		p.After, u.JSON, u.Objects, err = claudeLock(e, before)
	case Codex:
		p.After, u.TOMLTop, u.TOMLFeature, err = codexLock(e, before)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", e.Tilde(path), err)
	}
	u.AfterSum = sum(p.After)
	p.Undo, p.Lines, p.Same = u, lockLines(e, agent), p.After == before
	p.Diff = setup.Diff(e.Tilde(path), before, p.After, existed)
	return p, nil
}

// PlanUnlock computes what unlocking agent changes, from what locking it
// remembered. A file nobody touched since goes back exactly as it was; one
// that changed loses only lock down's settings, where they are still lock
// down's.
func PlanUnlock(e Env, agent string, u *Undo) (*Plan, error) {
	if u == nil {
		return nil, fmt.Errorf("%s is not locked down", Label(agent))
	}
	cur, existed, err := read(u.File)
	if err != nil {
		return nil, err
	}
	p := &Plan{Agent: agent, File: u.File, Before: cur, Existed: existed}
	switch {
	case !existed && u.Created:
		p.After = ""
	case !existed:
		p.After = u.Before // the user deleted it: give back what was there
	case sum(cur) == u.AfterSum:
		p.After = u.Before
	default:
		switch agent {
		case ClaudeCode:
			p.After, err = setup.UndoJSON(cur, u.JSON, u.Objects)
		case Codex:
			p.After, err = codexUnlock(cur, u)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Tilde(u.File), err)
		}
	}
	p.Lines = []string{"Its sandbox settings go back to what they were before lock down"}
	p.Same = p.After == cur && existed
	p.Diff = setup.Diff(e.Tilde(u.File), cur, p.After, existed)
	return p, nil
}

// Write saves the plan's file: in a new file next to it, then renamed, with
// the old file's mode. An unlock that leaves a file lock down made empty
// removes it.
func (p *Plan) Write(removeIfEmpty bool) error {
	if p.Same {
		return nil
	}
	if removeIfEmpty && p.After == "" {
		err := os.Remove(p.File)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	mode := fs.FileMode(0o644)
	if fi, err := os.Stat(p.File); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(p.File), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p.File), "."+filepath.Base(p.File)+".ocluso-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(p.After); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p.File)
}

// lockLines say in plain words what lock down changes.
func lockLines(e Env, agent string) []string {
	own := "Claude Code's"
	if agent == Codex {
		own = "Codex's"
	}
	return []string{
		"Its commands run in " + own + " own sandbox, and can't ask to run outside it",
		"If the sandbox can't start, commands don't run",
		"Your keychain and ocluso's folder can't be read from inside (only the shims and the list of key names can)",
		"Its own settings can't be changed from inside",
		"The only local sockets it can open are ocluso's",
		"Keys still arrive as before: through ocluso, by your rules",
		"Ocluso tests this now and checks it at every session start",
	}
}

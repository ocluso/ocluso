package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/policy"
	"github.com/DeeAjayi/ocluso/internal/rules"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// Signed rules. rules.toml is a file in the user's home folder, and anything
// running as the user can change it. So the file alone decides nothing:
//
//   - `ocluso rules apply` shows what changed and asks for Touch ID, which signs
//     a copy of the file with a key in the Secure Enclave (rules.applied.json).
//     Checking the signature needs no prompt.
//   - A file that differs from the applied copy counts only where it is
//     stricter: both count, and the strictest decision wins.
//   - A copy whose signature doesn't check out means every action asks.
//   - `ocluso rules lock` pins the signing key in a root-owned file, once, with
//     the admin password. Then deleting the copy, or re-signing it with a key
//     of one's own, also means every action asks.
//
// Without the lock, a program running as the user can still delete both files
// and so go back to "no rules", which is no worse than before rules existed.

const appliedName = "rules.applied.json"

func appliedPath() string { return filepath.Join(config.Dir(), appliedName) }

// rulesRecord is what `ocluso rules apply` signed.
type rulesRecord struct {
	Version   int       `json:"version"`
	At        time.Time `json:"at"`
	Content   string    `json:"content"`
	Blob      []byte    `json:"blob"` // the Secure Enclave's own form of the signing key
	Pub       []byte    `json:"pub"`
	Signature []byte    `json:"signature"`
}

// signedBytes is exactly what is signed.
func (r *rulesRecord) signedBytes() []byte {
	sum := sha256.Sum256([]byte(r.Content))
	return fmt.Appendf(nil, "ocluso-rules-1\n%x\n%s\n", sum, r.At.UTC().Format(time.RFC3339Nano))
}

func (r *rulesRecord) valid(pinned []byte) bool {
	if r.Version != 1 || len(r.Pub) != 65 || pinned != nil && !bytes.Equal(pinned, r.Pub) {
		return false
	}
	return touchid.Verify(r.Pub, r.signedBytes(), r.Signature)
}

func readRecord() (*rulesRecord, error) {
	b, err := os.ReadFile(appliedPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r rulesRecord
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return nil, fmt.Errorf("%s can't be read", appliedPath())
	}
	return &r, nil
}

// failClosed is what counts when the rules can't be checked: every action of
// every key asks, every time.
func failClosed(why string) *rules.Set {
	s, err := rules.Parse("watch = false\n[key.\"*\"]\nread = \"touch-id each\"\nwrite = \"touch-id each\"\nadmin = \"touch-id each\"\nunknown = \"touch-id each\"\n", "ocluso ("+why+")", "")
	if err != nil {
		panic(err)
	}
	return s
}

// How the rules in rules.toml stand, for `ocluso rules --json`.
const (
	rulesNone      = "none"      // no file, and none was ever applied
	rulesUnsigned  = "unsigned"  // never applied: the file counts as written
	rulesSigned    = "signed"    // the file is what was applied
	rulesChanged   = "changed"   // it differs: the changes count only where stricter
	rulesMissing   = "missing"   // it is gone: the applied copy counts
	rulesBroken    = "broken"    // it can't be read
	rulesUnchecked = "unchecked" // the applied copy can't be checked: every action asks
)

// loadRules works out which rules count, and how the file stands. note says
// something the user should know.
func loadRules() (sets []*rules.Set, state, note string, err error) {
	home := config.Home()
	var pinned []byte
	lock, _, lockWhy, lockErr := policy.ReadRulesLock(os.Getuid())
	switch {
	case lockErr != nil:
		return []*rules.Set{failClosed("the rules lock can't be read")}, rulesUnchecked, lockErr.Error() + ": every action asks", nil
	case lockWhy != "":
		note = "the rules lock doesn't count (" + lockWhy + ")"
	case lock != nil:
		pinned = lock.Pub
	}
	cur, curErr := os.ReadFile(rulesPath())
	if curErr != nil && !errors.Is(curErr, os.ErrNotExist) {
		return nil, rulesBroken, note, curErr
	}
	rec, recErr := readRecord()
	if rec == nil && recErr == nil { // never applied
		if pinned != nil {
			return []*rules.Set{failClosed("the applied rules are missing")}, rulesUnchecked, appliedPath() + " is missing, but the rules are locked: every action asks until ocluso rules apply", nil
		}
		if curErr != nil {
			return nil, rulesNone, note, nil
		}
		s, err := rules.Parse(string(cur), rules.FileName, home)
		if err != nil {
			return []*rules.Set{s}, rulesBroken, note, err
		}
		return []*rules.Set{s}, rulesUnsigned, join(note, "not applied yet (ocluso rules apply), so anything running as you could change it"), nil
	}
	if recErr != nil || !rec.valid(pinned) {
		return []*rules.Set{failClosed("the applied rules can't be checked")}, rulesUnchecked, appliedPath() + " doesn't match its signature: every action asks until ocluso rules apply", nil
	}
	applied, err := rules.Parse(rec.Content, rules.FileName+" as applied "+rec.At.Local().Format("2 Jan 15:04"), home)
	if err != nil {
		return []*rules.Set{failClosed("the applied rules can't be read")}, rulesUnchecked, err.Error(), nil
	}
	switch {
	case errors.Is(curErr, os.ErrNotExist):
		return []*rules.Set{applied}, rulesMissing, join(note, rules.FileName+" is gone; the applied rules still count"), nil
	case string(cur) == rec.Content:
		return []*rules.Set{applied}, rulesSigned, note, nil
	}
	s, err := rules.Parse(string(cur), rules.FileName, home)
	if err != nil {
		return []*rules.Set{applied}, rulesBroken, join(note, err.Error()+"; the applied rules count"), nil
	}
	return []*rules.Set{applied, s}, rulesChanged, join(note, rules.FileName+" changed since it was applied: the changes count only where they are stricter, until ocluso rules apply"), nil
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// rulesApply signs the rules as they are now, after showing what changed.
func (a *App) rulesApply() error {
	return a.rulesApplyWith("apply new rules for what your keys may do")
}

// rulesApplyWith is rulesApply with what the Touch ID prompt says.
func (a *App) rulesApplyWith(reason string) error {
	if a.Agent {
		return a.refuseAgent("ocluso rules apply")
	}
	cur, err := os.ReadFile(rulesPath())
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("there is no %s; start with: ocluso rules init", rulesPath())
	}
	if err != nil {
		return err
	}
	now, err := rules.Parse(string(cur), rules.FileName, config.Home())
	if err != nil {
		return fmt.Errorf("not applied: %w", err)
	}
	var pinned []byte
	if lock, _, _, err := policy.ReadRulesLock(os.Getuid()); err == nil && lock != nil {
		pinned = lock.Pub
	}
	old, _ := readRecord()
	if old != nil && old.valid(pinned) && old.Content == string(cur) {
		a.printf("Nothing changed since %s.\n", old.At.Local().Format("2 Jan 2006 15:04"))
		return nil
	}
	before := ""
	if old != nil && old.valid(pinned) {
		before = old.Content
	}
	a.printf("Changes to apply:\n%s\n", lineDiff(before, string(cur)))
	// "+ enabled = false" alone doesn't say what it turns off.
	if was, err := rules.Parse(before, rules.FileName, config.Home()); err == nil {
		if off := rules.TurnedOff(was, now); len(off) > 0 {
			a.printf("Turned off, so no longer in force:\n  %s\n", strings.Join(off, "\n  "))
		}
	}
	blob, pub := []byte(nil), []byte(nil)
	switch {
	case old != nil && old.valid(pinned):
		blob, pub = old.Blob, old.Pub
	case pinned != nil:
		return errors.New("the rules are locked to a signing key whose record is gone. Remove the lock (ocluso rules lock --off, with your admin password), then apply and lock again")
	default:
		if blob, pub, err = touchid.NewSigner(a.otherCopies()); err != nil {
			return fmt.Errorf("applying rules needs Touch ID or your login password: %w", err)
		}
	}
	rec := &rulesRecord{Version: 1, At: a.Now().UTC(), Content: string(cur), Blob: blob, Pub: pub}
	if rec.Signature, err = touchid.Sign(blob, rec.signedBytes(), reason); err != nil {
		return fmt.Errorf("not applied: %w", err)
	}
	if !rec.valid(pinned) {
		return errors.New("not applied: the signature doesn't check out")
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	tmp := appliedPath() + ".new"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, appliedPath()); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "rules: applied", Extra: true})
	a.printf("Applied. From now on a change to %s counts only where it is stricter, until you apply it.\n", rules.FileName)
	if pinned == nil {
		a.printf("To make sure no program can undo this by deleting files: ocluso rules lock (asks for your admin password once).\n")
	}
	return nil
}

// lineDiff shows lines taken out (-) and put in (+), in the new file's order.
func lineDiff(old, cur string) string {
	ol, nl := strings.Split(strings.TrimRight(old, "\n"), "\n"), strings.Split(strings.TrimRight(cur, "\n"), "\n")
	count := map[string]int{}
	for _, l := range nl {
		count[l]++
	}
	var out []string
	for _, l := range ol {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if count[l] > 0 {
			count[l]--
			continue
		}
		out = append(out, "  - "+l)
	}
	have := map[string]int{}
	for _, l := range ol {
		have[l]++
	}
	for _, l := range nl {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if have[l] > 0 {
			have[l]--
			continue
		}
		out = append(out, "  + "+l)
	}
	if len(out) == 0 {
		return "  (only blank lines)"
	}
	return strings.Join(out, "\n")
}

// installAsRoot puts a file where only root can change it. Test builds
// replace it, since the tests can't use sudo.
var installAsRoot = func(src, dst string, remove bool) error {
	var steps [][]string
	if remove {
		steps = [][]string{{"/bin/rm", "-f", dst}}
	} else {
		steps = [][]string{{"/usr/bin/install", "-d", "-o", "0", "-g", "0", "-m", "0755", filepath.Dir(dst)},
			{"/usr/bin/install", "-o", "0", "-g", "0", "-m", "0644", src, dst}}
	}
	for _, s := range steps {
		c := exec.Command("/usr/bin/sudo", s...)
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := c.Run(); err != nil {
			return fmt.Errorf("sudo %s: %w", strings.Join(s, " "), err)
		}
	}
	return nil
}

// rulesLock pins the signing key in a root-owned file.
func (a *App) rulesLock(off bool) error {
	if a.Agent {
		return a.refuseAgent("ocluso rules lock")
	}
	dst := policy.RulesLockPath(os.Getuid())
	if off {
		a.printf("Removing %s. sudo asks for your admin password.\n", dst)
		if err := installAsRoot("", dst, true); err != nil {
			return err
		}
		a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "rules: lock removed", Extra: true})
		a.printf("The rules are no longer locked.\n")
		return nil
	}
	rec, err := readRecord()
	if err != nil {
		return err
	}
	if rec == nil || !rec.valid(nil) {
		return errors.New("apply the rules first: ocluso rules apply")
	}
	b, _ := json.Marshal(policy.RulesLock{Version: 1, Pub: rec.Pub})
	tmp, err := os.CreateTemp("", "ocluso-rules-lock-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	tmp.Write(append(b, '\n'))
	tmp.Close()
	a.printf("Writing %s, owned by root. sudo asks for your admin password.\n", dst)
	if err := installAsRoot(tmp.Name(), dst, false); err != nil {
		return err
	}
	if l, _, why, err := policy.ReadRulesLock(os.Getuid()); err != nil || why != "" || l == nil || !bytes.Equal(l.Pub, rec.Pub) {
		return fmt.Errorf("the lock was written but doesn't count: %v %s", err, why)
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "rules: locked", Extra: true})
	a.printf("Locked. Deleting or re-signing the rules now makes every action ask.\n")
	return nil
}

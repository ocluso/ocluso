package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/shims"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
	"github.com/DeeAjayi/ocluso/internal/unlock"
	"golang.org/x/term"
)

// Keys that ask for Touch ID (or the login password) every time they are
// used. See package touchid for how the value is kept.

var touchSpecs = []spec{{"touch-id", "", kBool}, {"no-touch-id", "", kBool}, {"keep-in", "", kString}, {"every", "", kString}}

// agentPause is how long agents are refused after you declined a prompt, so
// that they can't ask until you give in.
const agentPause = 2 * time.Minute

func (a *App) declinedFile() string { return filepath.Join(config.Dir(), "touch-id-declined") }

// otherCopies are the other copies of ocluso that may open the same keys.
func (a *App) otherCopies() []string {
	var shim []string
	if f, err := a.load(); err == nil {
		for _, c := range f.Commands() {
			if bin := shims.Target(config.ShimDir(), c); bin != "" && !contains(shim, bin) {
				shim = append(shim, bin)
			}
		}
	}
	return touchid.Copies(config.Home(), shim...)
}

func (a *App) touchBackend() (keyring.Backend, error) {
	if err := config.EnsureDir(); err != nil {
		return nil, err
	}
	inner, err := keyring.OpenNamed(keyring.PlatformDefault(), config.KeychainService()+"-touch-id", "")
	if err != nil {
		return nil, err
	}
	return &touchid.Backend{Inner: inner, Locks: filepath.Join(config.Dir(), "touch-id.lock"), Reason: a.touchReason, Ask: a.touchAsk, Kept: a.keepOpenKey, Others: a.otherCopies,
		Before: func(name string) error {
			if a.declinedNow() {
				return keyring.ErrNotRead{Store: "Touch ID", Why: "needs Touch ID, and the user declined a moment ago. Don't retry; ask them first"}
			}
			return nil
		},
		Asking: func(name string) {
			if f, ok := a.Stderr.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
				a.eprintf("ocluso: waiting for Touch ID or your password (%s)…\n", name)
			}
		},
		After: func(name string, err error) {
			// Anything but a key counts as "no", also an error code we don't know.
			var nobody keyring.ErrNotRead
			if err != nil && !errors.As(err, &nobody) {
				a.audit(audit.Entry{Event: "denied", Via: "touch-id", Tokens: []string{name}, Command: a.asked(), Result: err.Error()})
				a.noteDeclined()
			}
		}}, nil
}

// declinedNow says that this is an agent, and the person declined one a moment
// ago.
func (a *App) declinedNow() bool {
	fi, err := os.Stat(a.declinedFile())
	return a.Agent && err == nil && a.Now().Sub(fi.ModTime()) < agentPause
}

// noteDeclined remembers that the person said no to an agent.
func (a *App) noteDeclined() {
	if a.Agent {
		_ = os.WriteFile(a.declinedFile(), nil, 0o600)
		now := a.Now()
		_ = os.Chtimes(a.declinedFile(), now, now)
	}
}

// asked is the command a key is wanted for.
func (a *App) asked() string {
	if a.askFor != "" {
		return a.askFor
	}
	return "ocluso " + strings.Join(os.Args[1:], " ")
}

// touchReason completes the system's sentence "ocluso-touch-id is trying to …".
// The command and the folder can be an agent's text, so what matters comes
// first and they are cut, quoted and free of control characters.
func (a *App) touchReason(name, what string) string {
	if what != "" {
		return what + name + ". Nothing is handed out"
	}
	who := "another program"
	if a.Agent {
		who = "the AI agent " + printable(a.AgentName)
	} else if a.stdinTTY() {
		who = "a terminal"
	}
	cmd, d, _ := a.promptParts(100)
	// Someone asked too often wants to know how to stop it, and this is where they look.
	return fmt.Sprintf("use %s for %s, to run “%s” in “%s”.\n\nTo ask once an hour: ocluso edit %s --every 1h. To stop asking: Each use, on the key's page in Ocluso, or: ocluso edit %s --no-touch-id", name, who, cmd, d, name, name)
}

// touchAsk is the same for ocluso's own window, which also offers to let the
// approval last when the key is for a command.
func (a *App) touchAsk(name, what string) *touchid.Ask {
	if what != "" {
		return &touchid.Ask{Who: a.askerName(), Title: "Check that you can open " + name + ".\nNothing is handed out."}
	}
	q := a.windowAsk([]string{name})
	if title := a.scopeTitle[name]; title != "" { // kept to other folders: this once
		q.Title = title
		return q
	}
	if a.askFor != "" && a.timed != nil && !a.noWindows {
		offer(q, 8*time.Hour, unlock.Default)
	}
	return q
}

func (a *App) windowAsk(keys []string) *touchid.Ask {
	a.askedAbout(keys) // whatever comes of it: this use is no longer one that nobody was asked about
	return a.askParts(keys)
}

// askParts is the question without that note: for one that comes while the
// command already runs (a new host).
func (a *App) askParts(keys []string) *touchid.Ask {
	cmd, dir, cut := a.promptParts(340) // the window has the room for most
	return &touchid.Ask{Who: a.askerName(), Keys: keys, Program: startedBy(a.asked()), Command: cmd, Folder: dir, Cut: cut}
}

// offer fills the window's menu: the usual time, and others up to most. A
// command the window can't show in full is allowed this once or not at all.
func offer(q *touchid.Ask, most, usual time.Duration) {
	if q.Cut {
		return
	}
	times := []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour, 8 * time.Hour, usual}
	slices.Sort(times)
	for _, d := range slices.Compact(times) {
		if d <= most {
			q.Offers = append(q.Offers, d.Seconds())
		}
	}
	q.Usual = usual.Seconds()
}

// startedBy names the program a command starts, or "" if that isn't plain to
// see: "git to github.com" starts git, "a broker session" nothing.
func startedBy(cmd string) string {
	if strings.HasPrefix(cmd, "a ") || strings.HasPrefix(cmd, "an ") {
		return ""
	}
	p := programOf(cmd)
	if len(p) > 30 || audit.MaskCommand(p, nil) != p {
		return ""
	}
	return p
}

var agentNames = agent.Labels

// askerName is who wants the key, at the start of a sentence. A name that a
// program gave itself is shown as such.
func (a *App) askerName() string {
	switch {
	case a.Agent && agentNames[a.AgentName] != "":
		return agentNames[a.AgentName]
	case a.Agent:
		n := []rune(clientLabel(strings.TrimPrefix(a.AgentName, "mcp:")))
		if len(n) > 34 {
			n = append(n[:34], '…')
		}
		return "An AI agent calling itself “" + string(n) + "”"
	case a.stdinTTY():
		return "A terminal"
	}
	return "A program"
}

// promptParts are the command and its folder as a prompt shows them. They can
// be an agent's text, so they are cut, quoted and free of control characters.
func (a *App) promptParts(most int) (cmd, dir string, cut bool) {
	clean := func(s string) string {
		return strings.NewReplacer("“", `"`, "”", `"`).Replace(printable(strings.Join(strings.Fields(s), " ")))
	}
	// macOS keeps the text of every prompt in its system log.
	masked := audit.MaskCommand(a.asked(), nil)
	cut = strings.HasSuffix(masked, "…") // it cuts too, by bytes
	c := []rune(clean(masked))
	if len(c) > most {
		c, cut = append(c[:most], '…'), true
	}
	d := []rune(clean(strings.TrimSuffix(tilde(a.workDir()), "/.")))
	if len(d) > 60 {
		d = append([]rune{'…'}, d[len(d)-60:]...)
	}
	return string(c), string(d), cut
}

// lockGone stops a new value from going into the open when ocluso's settings
// no longer say that a key asks for Touch ID, but its locked copy says so.
func (a *App) lockGone(t *store.Token) error {
	if isTouch(t) || t.From != "" || t.AWSProfile != "" {
		return nil
	}
	b, err := a.touch()
	if err != nil {
		return err
	}
	if has, err := keyring.Has(b.Inner, t.Name, 5*time.Second); err != nil || !has {
		return nil
	}
	return fmt.Errorf("%s has a Touch ID copy, but ocluso's settings don't say so. Nothing was stored.\n"+
		"  Lock it again: ocluso edit %s --touch-id   or, if you turned it off yourself: ocluso edit %s --no-touch-id", t.Name, t.Name, t.Name)
}

func isTouch(t *store.Token) bool { return t != nil && t.Store == touchid.StoreName }

const touchLoss = "It can only be opened on this Mac. If the Mac is lost, erased or repaired with a new board, or its password is reset\n" +
	"  without the old one, make a new key at the provider.%s\n"

func (a *App) printTouchLoss(t *store.Token) {
	if t.KeyFile != nil {
		a.printf("  It can only be opened on this Mac from now on. Keep a copy of the file somewhere safe: ocluso keep --back %s FILE\n", t.Name)
		return
	}
	more := " To keep a spare in 1Password: ocluso edit " + t.Name + " --keep-in 1password"
	if t.KeptIn != "" {
		more = " Or bring it back from 1Password: ocluso edit " + t.Name + " --touch-id"
	}
	a.printf("  "+touchLoss, more)
}

// checkTouchOptions validates the options together, before anything happens.
func (a *App) checkTouchOptions(p *args) error {
	if p.has("every") {
		if err := a.loosen("--every"); err != nil {
			return err
		}
		if p.has("no-touch-id") {
			return usagef("--every goes with Touch ID keys; --no-touch-id makes it ask never")
		}
		if e := p.str("every"); e != "0" {
			if _, err := unlock.ParseEvery(e); err != nil {
				return usagef("--every: %v (0: at every use)", err)
			}
		}
	}
	if !p.has("touch-id") && !p.has("no-touch-id") && !p.has("keep-in") {
		return nil
	}
	if err := a.refuseOrLoosen(p.has("no-touch-id"), "--touch-id"); err != nil {
		return err
	}
	switch {
	case p.has("touch-id") && p.has("no-touch-id"), p.has("no-touch-id") && p.has("keep-in"):
		return usagef("choose --touch-id or --no-touch-id")
	case p.has("from"), p.has("aws-profile"), p.has("store"):
		return usagef("--touch-id keeps the key in this Mac's keychain, so it doesn't go with --from, --store or --aws-profile")
	case p.has("keep-in") && normalizeStore(p.str("keep-in")) != keyring.OnePasswordName:
		return usagef("--keep-in can only be 1password")
	}
	if p.has("keep-in") {
		if _, err := keyring.OnePasswordBinary(); err != nil {
			return err
		}
	}
	if p.has("touch-id") {
		return touchid.Ready()
	}
	return nil
}

// prepareTouch has the user open the lock a value will go into, before the
// value is typed, made or fetched. After that, storing it can't be declined.
func (a *App) prepareTouch(name string) error {
	b, err := a.touch()
	if err != nil {
		return err
	}
	if err := b.Prepare(name); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	return nil
}

func (a *App) touch() (*touchid.Backend, error) {
	kr, err := a.keyring()
	if err != nil {
		return nil, err
	}
	b, err := kr.Backend(touchid.StoreName)
	if err != nil {
		return nil, err
	}
	return b.(*touchid.Backend), nil
}

// adoptTouch takes back a sealed copy that ocluso has no record of, for
// example after its folder was deleted: it may be the only copy.
func (a *App) adoptTouch(t *store.Token, force bool) (bool, error) {
	b, err := a.touch()
	if err != nil || force {
		return false, err
	}
	if has, err := keyring.Has(b.Inner, t.Name, 5*time.Second); err != nil || !has {
		return false, err
	}
	a.printf("Your keychain already has a Touch ID copy called %s that ocluso has no record of. Opening it.\n", t.Name)
	v, err := b.Get(t.Name)
	if err != nil {
		return false, fmt.Errorf("it was left alone: %w\n  To replace it with a new value: ocluso add %s --touch-id --force", err, t.Name)
	}
	if t.Provider == "" {
		t.Provider = checks.Detect(v, t.Env...)
	}
	t.Store = touchid.StoreName
	if err := a.update(func(f *store.File) error {
		if err := f.Conflict(t); err != nil {
			return err
		}
		f.Note(t, v, a.Now().UTC())
		f.Put(t)
		a.syncShims(f)
		return nil
	}); err != nil {
		return false, err
	}
	a.kr = nil
	a.audit(audit.Entry{Event: "add", Via: "cli", Tokens: []string{t.Name}, Result: "found again behind Touch ID"})
	a.printf("%s is back, with the value it had. To replace it: ocluso rotate %s\n", t.Name, t.Name)
	return true, nil
}

// editTouch applies --touch-id, --no-touch-id and --keep-in to a stored token.
func (a *App) editTouch(p *args, name string) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(name)
	switch {
	case t == nil:
		return fmt.Errorf("unknown token %s", name)
	case t.AWSProfile != "":
		return fmt.Errorf("%s has no stored value; its AWS sign-in already asks you", name)
	case t.From != "":
		return fmt.Errorf("%s is kept in %s. To lock it on this Mac instead: ocluso migrate --to keychain %s, then this again", name, storeLabel(t.Store), name)
	case !isTouch(t) && p.has("no-touch-id"):
		return a.dropLocked(t, p.has("force"))
	case !isTouch(t) && !p.has("touch-id"):
		return usagef("--keep-in goes with --touch-id")
	case p.has("no-touch-id"):
		return a.cmdMigrate([]string{"--to", "keychain", name})
	case isTouch(t):
		return a.repairTouch(f, t, p.has("keep-in"))
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	from := kr.StoreName(name)
	src, err := kr.Backend(from)
	if err != nil {
		return err
	}
	b, err := a.touch()
	if err != nil {
		return err
	}
	a.printf("Touch ID or your password, once, to prove that you can open it.\n")
	has, err := keyring.Has(b.Inner, name, 5*time.Second)
	if err != nil {
		return err
	}
	value, proven := "", false
	if has && !p.has("force") { // an earlier try was cut short, or another key's only copy
		old, err := b.Get(name)
		v, verr := src.Get(name)
		if err == nil && errors.Is(verr, keyring.ErrNotFound) {
			v = old // the settings were changed, the locked copy is the only one
		}
		if err != nil || v == "" || old != v {
			return fmt.Errorf("nothing was changed: the keychain already has a Touch ID copy called %s that %s. To replace it: ocluso edit %s --touch-id --force",
				name, map[bool]string{true: "holds another value", false: "did not open"}[err == nil], name)
		}
		value, proven = v, true
	}
	if !proven {
		if err := a.prepareTouch(name); err != nil {
			return err
		}
		if value, err = src.Get(name); err != nil {
			return fmt.Errorf("nothing was changed, because %s could not be read: %w", name, err)
		}
		if err := b.Set(name, value); err != nil {
			return fmt.Errorf("nothing was changed: %w", err)
		}
	}
	undo := func() { // only while the settings, under their lock, say the old copy is in use
		_ = a.update(func(f *store.File) error {
			if _, err := src.Get(name); err == nil && !isTouch(f.Get(name)) && b.Proven(name) {
				_ = b.Delete(name)
			}
			return errors.New("nothing to save")
		})
	}
	keptIn := ""
	if p.has("keep-in") {
		if keptIn, err = a.keepSpare(kr, name, value); err != nil {
			undo()
			return fmt.Errorf("nothing was changed: %w", err)
		}
	}
	if err := a.update(func(f *store.File) error {
		x := f.Get(name)
		if x == nil || x.Store != t.Store || x.From != "" {
			return fmt.Errorf("%s was changed by another command just now; try again", name)
		}
		// The value may have been replaced while the prompt was up.
		if now, err := src.Get(name); err == nil && now != value || err != nil && !proven {
			return fmt.Errorf("%s was replaced by another command just now; try again", name)
		}
		if !b.Proven(name) { // another ocluso is doing the same
			return fmt.Errorf("the locked copy of %s was changed by another command just now; try again", name)
		}
		x.Store, x.KeptIn, x.LastPrint = touchid.StoreName, keptIn, ""
		f.Note(x, value, a.Now().UTC())
		t = x
		return nil
	}); err != nil {
		undo()
		return err
	}
	a.kr = nil
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{name}, Result: "moved " + storeLabel(from) + " -> Touch ID"})
	if now, err := src.Get(name); err == nil && now != value {
		return fmt.Errorf("%s now asks for Touch ID, but another command stored a newer value in %s meanwhile. Both were kept; see: ocluso doctor", name, storeLabel(from))
	}
	if from != keyring.OnePasswordName || keptIn == "" {
		if err := src.Delete(name); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return fmt.Errorf("%s now asks for Touch ID, but the old copy is still in %s: %w\n  Try again: ocluso edit %s --touch-id", name, storeLabel(from), err, name)
		}
	}
	when := "every time it is used"
	if p.has("every") && p.str("every") != "0" { // edit says how often, next
		when = "when it is used"
	}
	a.printf("%s now asks for Touch ID or your password %s. The copy that didn't ask is gone.\n", name, when)
	a.printTouchLoss(t)
	a.printf("  A program could have read it before today. To be sure, replace it once: ocluso rotate %s\n", name)
	for _, l := range f.Settings.MCP {
		if contains(placeholders(l), name) {
			a.printf("  An MCP server uses it, so your AI app will ask each time it starts.\n")
			break
		}
	}
	return nil
}

// dropLocked is `edit --no-touch-id` on a key that doesn't ask: it removes a
// leftover locked copy, unless that has a value nothing else has.
func (a *App) dropLocked(t *store.Token, force bool) error {
	b, err := a.touch()
	if err != nil {
		return err
	}
	if has, err := keyring.Has(b.Inner, t.Name, 5*time.Second); err != nil || !has {
		a.printf("%s doesn't ask for Touch ID.\n", t.Name)
		return err
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	open, err := kr.Fetch(t.Name)
	if err != nil {
		return fmt.Errorf("the locked copy is the only one of %s. To use it: ocluso edit %s --touch-id", t.Name, t.Name)
	}
	if !force {
		if v, err := b.Get(t.Name); err != nil || v != open {
			return fmt.Errorf("a locked copy of %s is left that could not be matched with the one in use, so it was kept. To delete it: ocluso edit %s --no-touch-id --force", t.Name, t.Name)
		}
	}
	if err := b.Delete(t.Name); err != nil {
		return err
	}
	a.printf("Removed a locked copy of %s that was left over. It doesn't ask for Touch ID.\n", t.Name)
	return nil
}

// keepSpare stores a second copy in 1Password.
func (a *App) keepSpare(kr *keyring.Router, name, value string) (string, error) {
	op, err := kr.Backend(keyring.OnePasswordName)
	if err != nil {
		return "", err
	}
	if err := op.Set(name, value); err != nil {
		return "", fmt.Errorf("1Password did not store the spare copy: %w", err)
	}
	return keyring.OnePasswordName, nil
}

// repairTouch is `edit --touch-id` on a key that has it already: it removes a
// leftover unlocked copy, adds a spare one, or on a new Mac locks the spare
// again.
func (a *App) repairTouch(f *store.File, t *store.Token, spare bool) error {
	b, err := a.touch()
	if err != nil {
		return err
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	plain, err := kr.Backend(keyring.PlatformDefault())
	if err != nil {
		return err
	}
	old, perr := plain.Get(t.Name)
	if perr != nil && !errors.Is(perr, keyring.ErrNotFound) {
		return perr
	}
	if perr != nil && !spare && t.KeptIn == "" {
		a.printf("%s already asks for Touch ID every time.\n", t.Name)
		return nil
	}
	v, err := b.Get(t.Name)
	if err == nil && perr != nil && !spare {
		a.printf("%s asks for Touch ID every time, and it opens on this Mac.\n", t.Name)
	}
	var no touchid.ErrDeclined
	if err != nil && t.KeptIn != "" && !errors.As(err, &no) && !notNow(err) {
		a.printf("The Touch ID copy can't be opened on this Mac (%v).\nTaking %s from 1Password and locking it here.\n", err, t.Name)
		if err := a.prepareTouch(t.Name); err != nil {
			return err
		}
		op, err := kr.Backend(t.KeptIn)
		if err != nil {
			return err
		}
		if v, err = op.Get(t.Name); err != nil {
			return fmt.Errorf("cannot read the spare copy from 1Password: %w", err)
		}
		if err := b.Set(t.Name, v); err != nil {
			return err
		}
		a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{t.Name}, Result: "locked again from the spare copy"})
		a.printf("%s works again and asks for Touch ID every time.\n", t.Name)
	} else if err != nil {
		return err
	}
	if perr == nil {
		if old != v {
			return fmt.Errorf("the keychain also has an unlocked copy of %s with a different value, so it was not removed. If it is not needed, delete it in Keychain Access (service %s, account %s)", t.Name, config.KeychainService(), t.Name)
		}
		if err := plain.Delete(t.Name); err != nil {
			return err
		}
		a.printf("Removed an unlocked copy of %s that was left in the keychain.\n", t.Name)
	}
	if spare {
		in, err := a.keepSpare(kr, t.Name, v)
		if err != nil {
			return err
		}
		if err := a.update(func(f *store.File) error {
			if x := f.Get(t.Name); x != nil {
				x.KeptIn = in
			}
			return nil
		}); err != nil {
			return err
		}
		a.printf("A spare copy of %s is in 1Password. While 1Password is unlocked, programs you approved there can read it.\n", t.Name)
	}
	return nil
}

// updateSpare keeps the second copy in step after a rotation. The new value is
// safely stored by then, so a failure is only reported.
func (a *App) updateSpare(t *store.Token, value string) {
	if t == nil || t.KeptIn == "" {
		return
	}
	kr, err := a.keyring()
	if err == nil {
		_, err = a.keepSpare(kr, t.Name, value)
	}
	if err != nil {
		a.eprintf("ocluso: warning: the spare copy in 1Password still has the old value: %v\n  Try again: ocluso edit %s --keep-in 1password\n", err, t.Name)
	}
}

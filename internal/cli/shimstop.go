package cli

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/awsprofile"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/rules"
	"github.com/ocluso/ocluso/internal/sources"
	"github.com/ocluso/ocluso/internal/store"
)

// A linked command whose key can't be had is not started: it could go on with
// another login that it finds, such as another cloud account in an old file.
//
// What counts is whether ocluso tried. A key it tried to get and couldn't
// (the keychain, a missing value, a declined Touch ID, a helper that doesn't
// answer) stops the command. A key it decided not to give (withheld) doesn't:
// the user, their company or the project chose that, and the message says so.

// unreadKey is a key for a command that could not be had, and why.
type unreadKey struct{ name, msg string }

func (r *resolved) miss(name, msg string) { r.unread = append(r.unread, unreadKey{name, msg}) }

// withheldErr marks a refusal that is a decision, where nothing else shows it.
type withheldErr struct{ error }

func (e withheldErr) Unwrap() error { return e.error }

// withheld reports whether err means that ocluso decided not to give a key,
// rather than that it could not get it. What it doesn't know counts as the
// latter, which stops the command.
func (a *App) withheld(err error) bool {
	// ocluso's own regular checks leave alone what could ask somebody. A check
	// command goes on with the key it was given.
	var left keyring.ErrNotRead
	if a.kr != nil && a.kr.Background && errors.As(err, &left) {
		return true
	}
	var no notApproved
	if errors.As(err, &no) {
		return !no.unanswered
	}
	var w withheldErr
	return errors.As(err, &w)
}

// warnUnread says which keys a command runs without.
func (a *App) warnUnread(r *resolved) {
	if r == nil {
		return
	}
	for _, m := range r.unread {
		a.eprintf("ocluso: warning: %s\n", m.msg)
	}
	r.unread = nil
}

// goWithout decides about the keys of in that could not be had: nil, after a
// warning, if it may run without them.
func (a *App) goWithout(f *store.File, r *resolved, in []string) error {
	if r == nil || len(r.unread) == 0 {
		return nil
	}
	cmd := filepath.Base(in[0])
	if keyOptional(f, cmd) || needsNoKey(cmd, in[1:]) {
		a.warnUnread(r)
		return nil
	}
	var names, why []string
	for _, m := range r.unread {
		if !contains(names, m.name) {
			names = append(names, m.name)
		}
		if l := "\n  " + m.msg; !contains(why, l) {
			why = append(why, l)
		}
	}
	cmd = printable(cmd)
	keys, it := "key", "it"
	if len(names) > 1 {
		keys, it = "keys", "them"
	}
	msg := fmt.Sprintf("not run: %s gets its %s %s from ocluso, which could not get %s:%s\n  Without %s, %s could go on with another login it finds.",
		cmd, keys, andList(names), it, strings.Join(why, ""), it, cmd)
	if a.Agent { // not told how to go around it: that is for the user to decide
		return fmt.Errorf("%s\n  Don't retry or work around this. Ask the user: `ocluso check %s` shows them what is wrong, and only they decide to run it without the %s", msg, names[0], keys)
	}
	return fmt.Errorf("%s\n  See what is wrong:            ocluso check %s\n  Run it without, this once:    %s=1 %s ...\n  Always run it without then:   ocluso shims optional %s",
		msg, strings.Join(names, " "), awsprofile.NoInjectEnv, cmd, cmd)
}

// allOptional in Settings.KeyOptional stands for every command.
const allOptional = "*"

// keyOptional reports whether the user lets cmd run without a key that can't
// be had (ocluso shims optional).
func keyOptional(f *store.File, cmd string) bool {
	return f != nil && (contains(f.Settings.KeyOptional, cmd) || contains(f.Settings.KeyOptional, allOptional))
}

// cmdShimsOptional: ocluso shims optional|required CMD...|--all
func (a *App) cmdShimsOptional(optional bool, in []string) error {
	if err := a.refuseOrLoosen(optional, "letting commands run without their key"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"all", "", kBool}}, false)
	if err != nil {
		return err
	}
	if p.has("all") == (len(p.pos) > 0) {
		return usagef("usage: ocluso shims %s CMD...|--all", map[bool]string{true: "optional", false: "required"}[optional])
	}
	var now []string
	if err := a.update(func(f *store.File) error {
		set := map[string]bool{}
		for _, c := range f.Settings.KeyOptional {
			set[c] = true
		}
		if p.has("all") {
			set = map[string]bool{allOptional: optional}
		} else if !optional && set[allOptional] {
			return usagef("the key is optional for every command now. First: ocluso shims required --all. Then name the commands it is optional for: ocluso shims optional CMD...")
		}
		for _, c := range p.pos {
			if !store.ValidCommandName(c) {
				return usagef("invalid command name %q", c)
			}
			set[c] = optional
		}
		f.Settings.KeyOptional = nil
		for c, on := range set {
			if on {
				f.Settings.KeyOptional = append(f.Settings.KeyOptional, c)
			}
		}
		slices.Sort(f.Settings.KeyOptional)
		now = f.Settings.KeyOptional
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "commands that run without a key that can't be read: " + firstNonEmpty(strings.Join(now, ", "), "none")})
	switch {
	case contains(now, allOptional):
		a.printf("Every linked command now runs, with a warning, when its key can't be read. It may use another login it finds. Undo: ocluso shims required --all\n")
	case len(now) == 0:
		a.printf("Every linked command now stops when its key can't be read.\n")
	default:
		a.printf("When their key can't be read, these run without it, with a warning: %s. They may use another login they find. Every other linked command stops.\n", strings.Join(now, ", "))
	}
	return nil
}

// needsNoKey reports whether this command plainly has no use for a key: help,
// a version, shell completion, signing in, and what works only on this
// computer. If that can't be told, it says no.
func needsNoKey(cmd string, args []string) bool {
	if len(args) == 1 && contains([]string{"--help", "-help", "-h", "--version", "-version"}, args[0]) {
		return true // elsewhere, -h can be a host and --version the one to install
	}
	own := args
	if i := slices.Index(args, "--"); i >= 0 {
		own = args[:i] // what follows is for another program
	}
	for i, w := range own {
		if w != "--help" && w != "-help" {
			continue
		}
		// After another option it could be that one's value: --title --help.
		return i == 0 || !strings.HasPrefix(own[i-1], "-") || strings.Contains(own[i-1], "=")
	}
	if len(own) > 0 && own[0] == "completion" {
		return len(own) == 1 || slices.ContainsFunc(own[1:], func(w string) bool {
			return contains([]string{"bash", "zsh", "fish", "powershell", "pwsh"}, w)
		})
	}
	if signsIn(cmd, own) {
		return true
	}
	if slices.Contains(own, "-h") || slices.Contains(own, "--version") {
		return false // the rules take these for help wherever they stand
	}
	switch cmd {
	case "tofu", "terraform":
		for len(own) > 0 && strings.HasPrefix(own[0], "-chdir=") {
			own = own[1:]
		}
		return len(own) > 0 && contains([]string{"version", "fmt", "validate"}, own[0])
	case "git":
		// The rules take each word they don't know for a local command. It can
		// be an alias that pushes.
		sub := strings.TrimPrefix(rules.Classify(cmd, own).Label, "git ")
		return strings.Contains(gitLocal, " "+sub+" ")
	}
	return rules.Classify(cmd, own).Class == rules.None
}

const gitLocal = " git add am apply bisect blame branch cat-file check-ignore checkout cherry-pick clean commit config describe diff diff-files " +
	"diff-index diff-tree for-each-ref grep hash-object help init log ls-files ls-tree merge merge-base mv name-rev notes rebase reflog reset restore " +
	"rev-list rev-parse revert rm shortlog show show-ref stash status switch symbolic-ref tag update-index update-ref var version worktree "

// signsIn reports whether this is a command that ocluso tells people to type
// when a secret manager or AWS has signed them out. Stopping it would leave
// no way back to the key.
func signsIn(cmd string, args []string) bool {
	if cmd == "bao" {
		cmd = "vault" // OpenBao, read as vault://
	}
	for _, s := range sources.All {
		how, _, _ := strings.Cut(s.SignIn, ",")
		w := strings.Fields(strings.TrimSuffix(how, " EMAIL"))
		if len(w) > 1 && w[0] == cmd && len(args) >= len(w)-1 && slices.Equal(args[:len(w)-1], w[1:]) {
			return true
		}
	}
	return false
}

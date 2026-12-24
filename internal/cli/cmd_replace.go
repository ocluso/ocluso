package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// A key that was moved out of a plain-text file is still the same key. Its
// old value is in git history, shell history, backups, a teammate's copy and
// CI, and works there until the provider has a new key and refuses the old
// one. `ocluso replace` goes through such keys: it has the provider make the
// new key where there is a way (checks/replace.go), takes it the way `add`
// does where there is none, and then asks the provider with the OLD value.
// Only a refusal counts as done.
//
// The old value is held in this process's memory for that question. It is
// never written, logged or printed: messages that come back from a provider
// are masked as for any check.

// replaceWait is how long a provider gets until a key it was told to end, or
// has just made, behaves that way.
var replaceWait = []time.Duration{0, 2 * time.Second, 4 * time.Second, 6 * time.Second, 8 * time.Second}

// openPage shows a web page in the person's browser. Test builds only note it.
var openPage = func(url string) error {
	if !strings.HasPrefix(url, "https://") {
		return errors.New("not a web page")
	}
	bin := "xdg-open"
	if runtime.GOOS == "darwin" {
		bin = "/usr/bin/open"
	}
	return exec.Command(bin, url).Start()
}

const replaceWhy = "They are still the same keys. Copies of the old values, in git history, backups, CI or a teammate's files,\n" +
	"work until each provider has a new key and refuses the old one."

// replaceItem is one key to replace; both halves of an AWS key are one.
// It never holds a value.
type replaceItem struct {
	Name     string     `json:"name"`
	Other    string     `json:"other_half,omitempty"` // of an AWS key: replaced together
	Provider string     `json:"provider,omitempty"`
	Way      string     `json:"way"` // auto: ocluso makes the new key and ends the old one | guided: you make it | hand: not with this command
	How      string     `json:"how"` // the same in a few words
	Page     string     `json:"page,omitempty"`
	UsedIn   string     `json:"used_in,omitempty"`
	Copies   []copyView `json:"copies"`
	// Only for a key that was replaced already:
	Old   string     `json:"old_key,omitempty"` // live: the value before still worked | unchecked: that could not be checked
	OldAt *time.Time `json:"old_key_at,omitempty"`
	Why   string     `json:"why,omitempty"`
}

func providerLabel(name string) string {
	for _, p := range checks.All() {
		if p.Name == name && name != "custom" && name != "jwt" {
			return p.Label
		}
	}
	return ""
}

func providerPage(t *store.Token) string {
	for _, p := range checks.All() {
		if p.Name == t.Provider && t.APIURL == "" && t.BaseURL == "" {
			return p.Page
		}
	}
	return ""
}

// replacePage is where the new key is made. With the old value at hand, a
// fine-grained GitHub token gets its own page.
func replacePage(t *store.Token, old string) string {
	page := providerPage(t)
	if t.Provider == "github" && page != "" && strings.HasPrefix(old, "github_pat_") {
		return "https://github.com/settings/personal-access-tokens/new"
	}
	return page
}

// awsHalves returns both tokens of an AWS key that t is one half of, the
// access key id first as far as names tell, or nil. It also pairs halves that
// convert named after their folder (MY_APP_AWS_ACCESS_KEY_ID), which the
// checks don't.
func awsHalves(f *store.File, t *store.Token) (id, secret *store.Token) {
	const a, b = "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"
	o := awsOther(f, t)
	for _, p := range [][2]string{{a, b}, {b, a}} {
		if i := strings.Index(t.Name, p[0]); o == nil && i > 0 && (t.Provider == "aws" || t.Provider == "") {
			o = f.Get(t.Name[:i] + p[1] + t.Name[i+len(p[0]):])
		}
	}
	plain := func(x *store.Token) bool {
		return x.AWSProfile == "" && x.KeyFile == nil && x.Kube == nil && x.From == "" && x.SignIn == "" && x.APIURL == "" && x.BaseURL == "" && (x.Provider == "aws" || x.Provider == "")
	}
	if o == nil || o.Name == t.Name || !plain(o) || !plain(t) || o.Provider != "aws" && t.Provider != "aws" {
		return nil, nil
	}
	for _, n := range append([]string{o.Name}, o.Env...) {
		if strings.Contains(n, a) {
			return o, t
		}
	}
	return t, o
}

func awsPair(f *store.File, t *store.Token) bool { id, _ := awsHalves(f, t); return id != nil }

// openAIAdmin finds a stored admin key of OpenAI's by its usual name.
func openAIAdmin(f *store.File, t *store.Token) *store.Token {
	const usual = "OPENAI_ADMIN_KEY"
	for _, x := range f.Tokens {
		if x.Name == t.Name || x.AWSProfile != "" || x.KeyFile != nil || x.Kube != nil || x.BaseURL != "" || x.Provider != "" && x.Provider != "openai" {
			continue
		}
		for _, n := range append([]string{x.Name}, x.Env...) {
			if strings.HasSuffix(n, usual) {
				return x
			}
		}
	}
	return nil
}

// replaceWay says how t is replaced, going by what ocluso has noted about
// it: nothing is read.
func replaceWay(f *store.File, t *store.Token) (way, how, page string) {
	name, label := shellQuoteIf(t.Name), firstNonEmpty(providerLabel(t.Provider), "its provider")
	page = providerPage(t)
	switch {
	case t.AWSProfile != "":
		return "hand", "nothing is stored to replace; sign in again: ocluso login " + name, ""
	case t.SignIn != "":
		return "hand", "it is a sign-in, and the keys commands get from it change by themselves", ""
	case t.From != "":
		if src := sources.ByID(t.Store); src != nil && src.Writes() { // ocluso writes the new one there
			return "hand", "make a new one at " + label + ", then write it to " + src.Name + " for everyone who reads it there: ocluso rotate " + name, ""
		}
		return "hand", "replace it in " + storeLabel(t.Store) + ", then: ocluso rotate " + name + " --check", ""
	case t.Kube.Whole():
		return "hand", "put the new login in kubeconfig the way you got the first, then: ocluso kube move", ""
	case t.KeyFile != nil:
		return "hand", "get a new key file, then: ocluso keep FILE --replace " + name, ""
	case t.Kube != nil:
		return "hand", "get a new token from your cluster, then: ocluso rotate " + name, ""
	case t.BaseURL != "":
		return "guided", "you make the new key and end the old one where your company's gateway keys are made; ocluso can't check it", ""
	case awsPair(f, t):
		return "auto", "AWS makes a new key for the same user and switches the old one off", providerPage(&store.Token{Provider: "aws"})
	case t.Provider == "aws" && t.APIURL == "":
		return "guided", "ocluso has one half of this AWS key only: you make the new key and end the old one", page
	case t.Provider == "gitlab":
		return "auto", "GitLab replaces it and stops the old one at once", page
	case t.Provider == "openai" && t.APIURL == "" && openAIAdmin(f, t) != nil:
		return "auto", "with your admin key " + openAIAdmin(f, t).Name + ", OpenAI makes a new key for a new service account in the same project and deletes the old key", page
	case t.Provider == "stripe" && t.APIURL == "":
		return "guided", "you rotate it on Stripe's page; ocluso checks that Stripe refuses the old one", page
	case checks.Cancels(t) != "":
		return "guided", "you make the new one; ocluso has " + label + " end the old one and checks it", page
	case t.Check != nil || t.Provider != "" && t.Provider != "custom" && t.Provider != "jwt":
		return "guided", "you make the new one and end the old one; ocluso checks that " + label + " refuses it", page
	}
	return "guided", "you make the new one and end the old one; ocluso has no check for it", ""
}

func (a *App) replaceItemOf(f *store.File, t *store.Token, u *uses) *replaceItem {
	it := &replaceItem{Name: t.Name, Provider: t.Provider, Copies: copiesView(t)}
	it.Way, it.How, it.Page = replaceWay(f, t)
	it.UsedIn = usedInOf(u, t.Name)
	if id, sec := awsHalves(f, t); id != nil && it.Way == "auto" {
		it.Name, it.Other, it.Provider = id.Name, sec.Name, "aws"
		it.Copies = append(copiesView(id), copiesView(sec)...)
		it.UsedIn = firstNonEmpty(usedInOf(u, id.Name), usedInOf(u, sec.Name))
	}
	if n := t.ReplaceNote; n != nil && n.Old != "" {
		it.Old, it.OldAt, it.Why = n.Old, n.At, n.Why
	}
	return it
}

// replaceList is what is left: keys that were taken out of plain text and
// never replaced, and keys whose value before the last replacement was not
// seen to be refused.
func (a *App) replaceList(f *store.File) (left, old []*replaceItem) {
	u, _ := a.findUses(f)
	seen := map[string]bool{}
	for _, t := range f.Tokens {
		if t.OldKey() != "" {
			it := a.replaceItemOf(f, t, u)
			it.Name, it.Other = t.Name, ""
			old = append(old, it)
		}
		if !t.ToReplace() || seen[t.Name] {
			continue
		}
		it := a.replaceItemOf(f, t, u)
		seen[it.Name], seen[it.Other] = true, true
		it.Old, it.OldAt, it.Why = "", nil, ""
		left = append(left, it)
	}
	return left, old
}

// unreplaced counts what replaceList would list, without looking at the log.
func unreplaced(f *store.File) (left, old int) {
	seen := map[string]bool{}
	for _, t := range f.Tokens {
		if t.OldKey() != "" {
			old++
		}
		if !t.ToReplace() || seen[t.Name] {
			continue
		}
		left++
		if id, sec := awsHalves(f, t); id != nil {
			seen[id.Name], seen[sec.Name] = true, true
		}
	}
	return left, old
}

func unrepKeys(f *store.File) int { n, _ := unreplaced(f); return n }

// unreplacedLine says it in one line, for report and doctor.
func unreplacedLine(left, old int) string {
	var parts []string
	if left == 1 {
		parts = append(parts, "1 key was taken out of a file but never replaced, so copies of its old value still work")
	} else if left > 1 {
		parts = append(parts, fmt.Sprintf("%d keys were taken out of files but never replaced, so copies of their old values still work", left))
	}
	if old > 0 {
		parts = append(parts, plural(old, "old key")+" not seen to stop working after a replacement")
	}
	return upperFirst(strings.Join(parts, "; ")) + ". See: ocluso replace"
}

func (a *App) cmdReplace(in []string) error {
	if err := a.refuseAgent("replacing keys"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"list", "", kBool}, {"json", "", kBool}, {"ended", "", kBool}, {"leave", "", kBool}, {"no-open", "", kBool}}, false)
	if err != nil {
		return err
	}
	const usage = "usage: ocluso replace [NAME...] [--no-open], ocluso replace --list [--json], ocluso replace --ended NAME..., or ocluso replace --leave NAME..."
	listing, marking := p.has("list") || p.has("json"), p.has("ended") || p.has("leave")
	if listing && (marking || len(p.pos) > 0) || marking && len(p.pos) == 0 || p.has("ended") && p.has("leave") {
		return usagef(usage)
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	for _, n := range p.pos {
		if f.Get(n) == nil {
			return noToken(f, n)
		}
	}
	if marking {
		return a.replaceMark(p.pos, p.has("leave"))
	}
	left, old := a.replaceList(f)
	if p.has("json") {
		none := []*replaceItem{}
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"left": append(none, left...), "old_keys": append(none, old...), "coverage": impactCoverage})
	}
	names := p.pos
	if len(names) == 0 {
		a.printReplaceList(left, old)
		if listing || len(left) == 0 || !a.stdinTTY() {
			if len(left) > 0 {
				a.printf("\nGo through them, in a terminal: ocluso replace   (it asks before each key)\n" +
					"One that needs no replacing, a test key for example: ocluso replace --leave NAME\n")
			}
			return nil
		}
		for _, it := range left {
			names = append(names, it.Name)
		}
	} else if !a.stdinTTY() {
		return errors.New("replacing a key asks questions, so run it in a terminal. What is left: ocluso replace --list")
	}
	if err := a.loosen("replacing a key"); err != nil {
		return err
	}
	return a.replaceKeys(names, !p.has("no-open"))
}

// replaceMark is --ended and --leave: the person's word, where ocluso can't
// find out by itself.
func (a *App) replaceMark(names []string, leave bool) error {
	if err := a.loosen("marking a key as dealt with"); err != nil {
		return err
	}
	var said []string
	if err := a.update(func(f *store.File) error {
		for _, n := range names {
			t := f.Get(n)
			switch {
			case t == nil:
				return noToken(f, n)
			case leave && !t.Cleaned:
				said = append(said, n+" was not waiting to be replaced.")
			case leave:
				if t.ReplaceNote == nil {
					t.ReplaceNote = &store.ReplaceNote{}
				}
				t.ReplaceNote.Left = true
				said = append(said, n+" stays as it is, and is not listed again. Its old copies go on working.")
				a.audit(audit.Entry{Event: "edit", Via: "replace", Tokens: []string{n}, Result: "not to be replaced, by your word"})
			case t.OldKey() == "":
				said = append(said, "Nothing is open about an old value of "+n+".")
			default:
				t.NoteOld("", "", a.Now().UTC())
				said = append(said, "Noted: the old value of "+n+" is ended. That is your word; ocluso did not check it.")
				a.audit(audit.Entry{Event: "check", Via: "replace", Tokens: []string{n}, Result: "the value before: ended, by your word"})
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, s := range said {
		a.printf("%s\n", s)
	}
	return nil
}

func (a *App) printReplaceItems(items []*replaceItem) {
	for _, it := range items {
		name := it.Name
		if it.Other != "" {
			name += " + " + it.Other
		}
		how := it.How
		switch it.Way {
		case "auto":
			how = "by itself: " + how
		case "hand":
			how = "not here: " + how
		}
		if l := providerLabel(it.Provider); l != "" && it.Way != "hand" && !strings.Contains(how, l) {
			how = l + ": " + how
		}
		if len(name) > 28 {
			a.printf("  %s\n  %-28s %s\n", name, "", how)
		} else {
			a.printf("  %-28s %s\n", name, how)
		}
		var also []string
		if it.UsedIn != "" {
			also = append(also, "used in "+it.UsedIn)
		}
		if n := len(it.Copies); n > 0 {
			also = append(also, plural(n, "copy")+" elsewhere")
		}
		if len(also) > 0 {
			a.printf("  %-28s %s\n", "", strings.Join(also, "; "))
		}
	}
}

func (a *App) printReplaceList(left, old []*replaceItem) {
	if len(left) == 0 && len(old) == 0 {
		a.printf("No key is waiting to be replaced.\n")
		return
	}
	if len(left) > 0 {
		a.printf("%s taken out of plain-text files and never replaced.\n%s\n\n", plural(len(left), "key"), replaceWhy)
		a.printReplaceItems(left)
	}
	if len(old) > 0 {
		if len(left) > 0 {
			a.printf("\n")
		}
		a.printf("Replaced, but the old key was not seen to stop working:\n")
		for _, it := range old {
			what := "whether it still works could not be checked"
			if it.Old == store.OldLive {
				what = "the old key still worked"
			}
			if it.OldAt != nil {
				what += " on " + it.OldAt.Local().Format("2 Jan 15:04")
			}
			if it.Why != "" && it.Old != store.OldLive {
				what += " (" + printable(it.Why) + ")"
			}
			a.printf("  %-28s %s. End it: %s\n", it.Name, what, firstNonEmpty(it.Page, "where it was made"))
		}
		a.printf("Once one is ended: ocluso replace --ended NAME   (ocluso no longer has the old value, so it takes your word)\n")
	}
}

// leadToReplace ends a convert that took keys out of files: at a terminal it
// leads into replacing them, anywhere else it names what is left.
func (a *App) leadToReplace(asked bool) error {
	if len(a.movedNow) == 0 {
		return nil
	}
	f, err := a.load()
	if err != nil {
		return nil // the convert itself went through
	}
	u, _ := a.findUses(f)
	var items []*replaceItem
	var names []string
	seen := map[string]bool{}
	for _, n := range a.movedNow {
		if t := f.Get(n); t != nil && t.ToReplace() && !seen[n] {
			it := a.replaceItemOf(f, t, u)
			seen[it.Name], seen[it.Other] = true, true
			it.Old, it.OldAt, it.Why = "", nil, ""
			items, names = append(items, it), append(names, it.Name)
		}
	}
	if len(items) == 0 {
		return nil
	}
	if !asked || !a.stdinTTY() || a.Agent {
		at := "its provider"
		if len(items) > 1 {
			at = "their providers"
		}
		for i, it := range items {
			if it.Other != "" {
				names[i] += " + " + it.Other
			}
		}
		a.printf("\nStill to replace at %s: %s\nIn a terminal: ocluso replace\n", at, strings.Join(names, ", "))
		return nil
	}
	a.noteRemoved(nil)
	a.removedNow = 0 // said
	a.printf("\n%s\n\n%s to replace:\n", replaceWhy, plural(len(items), "key"))
	a.printReplaceItems(items)
	if !a.confirm("\nReplace them now? Each one asks before anything changes.") {
		a.printf("Later: ocluso replace\n")
		return nil
	}
	if err := a.loosen("replacing a key"); err != nil {
		return err
	}
	return a.replaceKeys(names, true)
}

// --- going through them --------------------------------------------------------

// oldKey is the value a key had before, kept in memory only until its
// provider has been asked about it.
type oldKey struct {
	value  string
	aws    *checks.AWSCreds // both halves of an AWS key
	before checks.Result    // what the provider said while it was still the stored one
	worked bool             // it is known to have been accepted once
	unread string           // why there is no value to ask with
}

type replaceFlow struct {
	a    *App
	tty  *os.File
	open bool
	quit bool
}

func (rf *replaceFlow) ask(q string) string {
	fmt.Fprint(rf.tty, q)
	line, err := bufio.NewReader(rf.tty).ReadString('\n')
	if err != nil {
		rf.quit = true
	}
	return strings.ToLower(strings.TrimSpace(line))
}

// hidden reads a pasted key without showing it. "" means skipped.
func (rf *replaceFlow) hidden(label string) string {
	defer quietInput(rf.tty)()
	fmt.Fprintf(rf.tty, "  %s (input is hidden; Return skips): ", label)
	b, err := term.ReadPassword(int(rf.tty.Fd()))
	fmt.Fprintln(rf.tty)
	if err != nil {
		rf.quit = true
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (a *App) replaceKeys(names []string, open bool) error {
	if err := policyBroken(); err != nil {
		return err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("no terminal to ask on; nothing was replaced")
	}
	defer tty.Close()
	rf := &replaceFlow{a: a, tty: tty, open: open}
	done := map[string]bool{}
	replaced, failed := 0, 0
	for _, n := range names {
		if done[n] || rf.quit {
			continue
		}
		a.kr = nil // each key is read as it is now
		f, err := a.load()
		if err != nil {
			return err
		}
		t := f.Get(n)
		if t == nil {
			continue
		}
		covered, stored, err := rf.one(f, t)
		for _, x := range covered {
			done[x] = true
		}
		if stored {
			replaced++
		}
		if err != nil {
			failed++
			a.eprintf("ocluso: %s: %v\n", n, err)
		}
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	left, old := unreplaced(f)
	a.printf("\n%s replaced.", plural(replaced, "key"))
	if left+old > 0 {
		a.printf(" %d still open: ocluso replace --list", left+old)
	}
	a.printf("\n")
	if failed > 0 {
		return exitError{exitErr, ""}
	}
	return nil
}

// holders says what else has the old value, because ending it breaks them.
func (rf *replaceFlow) holders(f *store.File, u *uses, names []string) {
	a := rf.a
	known := false
	var used []string
	for _, n := range names {
		t := f.Get(n)
		if t == nil {
			continue
		}
		for i, c := range copiesView(t) {
			if i == 0 {
				a.printf("  %s is also in:\n", n)
			}
			how := "yours to change, then: ocluso send " + shellQuoteIf(n) + " --by-hand " + shellQuoteIf(c.Place)
			if !c.ByHand && sendable(t) == nil {
				how = "ocluso updates it when the new key is stored"
			} else if !c.ByHand {
				how = "update it afterwards: ocluso send " + shellQuoteIf(n)
			}
			a.printf("    %-26s %s\n", c.Place, how)
			known = true
		}
		if in := usedInOf(u, n); in != "" && !contains(used, in) {
			used = append(used, in)
		}
	}
	if len(used) > 0 {
		a.printf("  Used in %s. Restart what runs there afterwards.\n", strings.Join(used, ", "))
		known = true
	}
	if known {
		a.printf("  That is what ocluso saw or was told about (ocluso impact %s). Any other copy stops working too.\n", shellQuoteIf(names[0]))
	} else {
		a.printf("  Ocluso knows of no other place that has it. Any copy there is stops working when the old key ends.\n")
	}
}

// askProvider asks t's provider whether value, or the AWS key c, works. The
// answer never holds the value.
func (a *App) askProvider(f *store.File, t *store.Token, value string, c *checks.AWSCreds) checks.Result {
	if c != nil {
		if why := checkRefused(t, value); why != "" {
			return checks.Result{Status: "skipped", Message: why}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		return checks.AWSIdentity(ctx, checks.AWSBase(t), *c, checks.Env{HTTP: a.HTTP, Now: a.Now})
	}
	kr, err := a.keyring()
	if err != nil {
		return checks.Result{Status: "error", Message: err.Error()}
	}
	return a.checkValue(f, kr, t, value, config.ShimDir())
}

// readOld reads the value that is about to be replaced, and asks its
// provider about it while it still is the stored one.
func (rf *replaceFlow) readOld(f *store.File, t, id, sec *store.Token) *oldKey {
	a := rf.a
	old := &oldKey{worked: t.LastCheck.Worked()}
	kr, err := a.keyring()
	if err != nil {
		old.unread = err.Error()
		return old
	}
	read := func(x *store.Token) (string, error) {
		v, err := kr.Get(x.Name)
		if err == nil && v != "" {
			return v, nil
		}
		// Behind Touch ID or in another manager: it has to be asked for.
		where := "in " + storeLabel(x.Store)
		if isTouch(x) {
			where = "behind Touch ID"
		}
		a.printf("  %s is %s, so you are asked before it is read. Ocluso needs the old value once: to ask %s afterwards whether it is refused.\n",
			x.Name, where, firstNonEmpty(providerLabel(t.Provider), "its provider"))
		return kr.Fetch(x.Name)
	}
	if id != nil {
		a1, err1 := read(id)
		b1, err2 := read(sec)
		if err := errors.Join(err1, err2); err != nil {
			old.unread = "the old key could not be read: " + err.Error()
			return old
		}
		if !strings.HasPrefix(a1, "AKIA") && strings.HasPrefix(b1, "AKIA") {
			a1, b1 = b1, a1
		}
		old.aws = &checks.AWSCreds{ID: a1, Secret: b1}
		if !strings.HasPrefix(a1, "AKIA") {
			old.aws, old.unread = nil, "it is not a long-lived AWS access key (AKIA...)"
			return old
		}
		old.worked = old.worked || sec.LastCheck.Worked() || id.LastCheck.Worked()
	} else {
		v, err := read(t)
		if err != nil {
			old.unread = "the old key could not be read: " + err.Error()
			return old
		}
		old.value = v
	}
	old.before = a.askProvider(f, t, old.value, old.aws)
	old.worked = old.worked || old.before.Status == "valid"
	return old
}

// one replaces one key, or both halves of an AWS key. covered are the names
// it dealt with; stored reports whether a new value is in place.
func (rf *replaceFlow) one(f *store.File, t *store.Token) (covered []string, stored bool, err error) {
	a := rf.a
	u, _ := a.findUses(f)
	it := a.replaceItemOf(f, t, u)
	id, sec := awsHalves(f, t)
	covered = []string{t.Name}
	head := t.Name
	if id != nil {
		covered, head = []string{id.Name, sec.Name}, id.Name+" + "+sec.Name
	}
	if id != nil {
		t = id // the half that says what it is: the other may have no provider noted
		if id.Provider != "aws" {
			t = sec
		}
	}
	if l := providerLabel(t.Provider); l != "" {
		head += " (" + l + ")"
	}
	a.printf("\n%s\n", a.paint(a.Stdout, bold, head))
	if it.Way == "hand" {
		a.printf("  Not with this command: %s.\n", it.How)
		return covered, false, nil
	}
	rf.holders(f, u, covered)
	old := rf.readOld(f, t, id, sec)
	if old.before.Dead() && old.worked {
		a.printf("  %s refuses this key already, so its old copies are dead. It still needs a new one.\n", firstNonEmpty(providerLabel(t.Provider), "Its provider"))
	}
	way := it.Way
	if way == "auto" && (old.unread != "" || old.before.Status != "valid") {
		who := firstNonEmpty(providerLabel(t.Provider), "its provider")
		why := who + " does not accept the key as it is (" + strings.TrimRight(old.before.Message, ": ") + ")"
		if !old.before.Dead() {
			why = who + " could not be asked about the key as it is (" + strings.TrimRight(old.before.Message, ": ") + ")"
		}
		a.printf("  Ocluso can't do this one by itself: %s.\n", printable(firstNonEmpty(old.unread, why)))
		way = "guided"
	}
	ended, tried := false, false // ocluso has told the provider to end the old key; it tried to
	var fresh *checks.AWSCreds
	if way == "auto" {
		switch ans := rf.ask("  " + upperFirst(it.How) + ".\n  Replace it now? y = yes, h = I make the new key by hand, Return = skip: "); ans {
		case "y", "yes":
			switch {
			case id != nil:
				fresh, stored, err = rf.autoAWS(f, id, sec, old)
			case t.Provider == "gitlab":
				stored, err = rf.autoGitLab(f, t)
			default:
				stored, err = rf.autoOpenAI(f, t, old)
			}
			if !stored {
				if err == nil {
					return covered, false, nil
				}
				a.printf("  Nothing was changed: %s\n  You can still make the new key by hand.\n", printable(err.Error()))
				way, err = "guided", nil
			} else if err != nil {
				a.printf("  The new key is stored, but %s\n", printable(err.Error()))
				err, tried = nil, true
			} else {
				ended = true
			}
		case "h":
			way = "guided"
		default:
			a.printf("  Skipped. Later: ocluso replace %s\n", shellQuoteIf(t.Name))
			return covered, false, nil
		}
	}
	if !stored {
		if fresh, stored, err = rf.guided(f, t, id, sec, old); !stored {
			if err == nil && !rf.quit {
				a.printf("  Skipped. Later: ocluso replace %s\n", shellQuoteIf(t.Name))
			}
			return covered, false, err
		}
	}
	state, why := rf.settleOld(f, t, old, fresh, ended, tried)
	now := a.Now().UTC()
	if uerr := a.update(func(f *store.File) error {
		for _, n := range covered {
			if x := f.Get(n); x != nil {
				x.NoteOld(state, why, now)
			}
		}
		return nil
	}); uerr != nil {
		a.eprintf("ocluso: warning: what became of the old key could not be noted: %v\n", uerr)
	}
	said := map[string]string{"": "refused by its provider", store.OldLive: "still works", store.OldUnchecked: "not checked: " + why}[state]
	a.audit(audit.Entry{Event: "check", Via: "replace", Tokens: covered, Result: "the value before: " + said})
	return covered, true, nil
}

// guided takes the new key the way `add` does: the person makes it at the
// provider and pastes it. It is asked about before it replaces anything.
func (rf *replaceFlow) guided(f *store.File, t, id, sec *store.Token, old *oldKey) (fresh *checks.AWSCreds, stored bool, err error) {
	a := rf.a
	page := replacePage(t, old.value)
	label := firstNonEmpty(providerLabel(t.Provider), "its provider")
	switch {
	case page == "":
		a.printf("  Make the new key where you made this one.\n")
	case t.Provider == "stripe":
		a.printf("  Rotate it here: %s\n  Choose Rotate key from the key's menu, with Expiration set to Now. Stripe then deletes the old key.\n", page)
	default:
		a.printf("  Make the new key here, with the same rights: %s\n", page)
	}
	if page != "" && rf.open && !sshVars() && openPage(page) == nil {
		a.printf("  That page is opening in your browser.\n")
	}
	halves := []*store.Token{t}
	if id != nil {
		halves = []*store.Token{id, sec}
	}
	for _, x := range halves {
		if isTouch(x) {
			a.printf("  Touch ID or your password, for the lock of the new %s.\n", x.Name)
			if err := a.prepareTouch(x.Name); err != nil {
				return nil, false, err
			}
		}
	}
	for try := 0; try < 3 && !rf.quit; try++ {
		var vals []string
		for _, x := range halves {
			v := rf.hidden("New " + x.Name)
			if v == "" {
				return nil, false, nil
			}
			vals = append(vals, v)
		}
		problem := error(nil)
		for i, v := range vals {
			if problem = validateValue(v); problem == nil {
				problem = a.refuseRetired(v)
			}
			if problem == nil && (v == old.value || old.aws != nil && (i == 0 && v == old.aws.ID || i == 1 && v == old.aws.Secret)) {
				problem = errors.New("that is the key you have now")
			}
			if problem != nil {
				break
			}
		}
		if problem != nil {
			fmt.Fprintf(rf.tty, "    %v\n", problem)
			continue
		}
		var c *checks.AWSCreds
		if id != nil {
			c = &checks.AWSCreds{ID: vals[0], Secret: vals[1]}
		}
		r := a.askProvider(f, t, vals[0], c)
		if r.Dead() {
			fmt.Fprintf(rf.tty, "    %s does not accept that key (%s). Nothing was changed.\n", label, printable(strings.TrimRight(r.Message, ": ")))
			continue
		}
		now := time.Time{}
		for i, x := range halves {
			if now, err = a.rotateValue(x.Name, vals[i], nil, "replace"); err != nil {
				if i == 1 { // one half without the other is no key: put the first back
					_, _ = a.rotateValue(halves[0].Name, old.aws.ID, nil, "replace")
				}
				return nil, false, err
			}
		}
		switch r.Status {
		case "valid":
			a.printf("  Stored. %s accepts the new key.\n", label)
		case "skipped":
			a.printf("  Stored. Ocluso has no way to ask whether it works.\n")
		default:
			a.printf("  Stored. Whether it works could not be checked: %s\n", printable(r.Message))
		}
		rf.afterStored(f, halves, vals, now, &r)
		return c, true, nil
	}
	return nil, false, nil
}

// afterStored does what `rotate` does once a new value is in place.
func (rf *replaceFlow) afterStored(f *store.File, halves []*store.Token, vals []string, now time.Time, r *checks.Result) {
	a := rf.a
	for i, x := range halves {
		a.afterRotation(x.Name, vals[i], now, true)
	}
	if r != nil && r.Status != "skipped" {
		_ = a.update(func(f *store.File) error {
			for _, x := range halves {
				if t := f.Get(x.Name); t != nil {
					a.recordCheck(t, *r, a.Now().UTC())
				}
			}
			return nil
		})
	}
}

// settleOld asks the provider with the old value until it is refused, or the
// person puts it off. It returns "" for refused, else what to note.
func (rf *replaceFlow) settleOld(f *store.File, t *store.Token, old *oldKey, fresh *checks.AWSCreds, ended, tried bool) (state, why string) {
	a := rf.a
	label := firstNonEmpty(providerLabel(t.Provider), "its provider")
	page := firstNonEmpty(replacePage(t, old.value), "where it was made")
	if t.Provider == "github" {
		page = firstNonEmpty(providerPage(t), page) // the list, not the page for a new one
	}
	if old.unread != "" {
		a.printf("  The old key was not checked: %s. End it here: %s\n", printable(old.unread), page)
		return store.OldUnchecked, old.unread
	}
	if old.before.Dead() && !old.worked {
		why = label + " refused it before it was replaced too, so it may be a key for another server"
		a.printf("  The old key was not checked: %s. End it where it was made.\n", why)
		return store.OldUnchecked, why
	}
	snap := *t // as it was: the provider and its check
	poll := func(wait bool) checks.Result {
		var r checks.Result
		for _, d := range replaceWait {
			time.Sleep(d)
			if r = a.askProvider(f, &snap, old.value, old.aws); r.Status != "valid" || !wait {
				break
			}
		}
		return r
	}
	asked := tried // it said no already
	for round := 0; round < 8 && !rf.quit; round++ {
		r := poll(ended)
		ended = false
		switch {
		case r.Dead() && !old.worked:
			// A no from a provider that was never seen to say yes proves little.
			why = label + " refuses it, but was never seen to accept it, so it may be a key for another server"
			a.printf("  The old key was not checked: %s. End it where it was made.\n", why)
			return store.OldUnchecked, why
		case r.Dead():
			a.printf("  %s\n", a.paint(a.Stdout, green, "The old key is refused now."))
			if old.aws != nil {
				a.printf("  AWS has it switched off, not deleted, and the console can switch it on again. Delete it once nothing has broken: %s\n", page)
			}
			return "", ""
		case r.Status == "valid":
			if can := rf.canEnd(&snap, old, fresh); can != "" && !asked {
				asked = true
				if ans := rf.ask("  The old key still works. " + can + " [y/N] "); ans == "y" || ans == "yes" {
					if err := rf.end(&snap, old, fresh); err != nil {
						a.printf("  %s did not end it: %s\n", label, printable(err.Error()))
					} else {
						ended = true
					}
					continue
				}
			}
			a.printf("  %s End it here: %s\n", a.paint(a.Stdout, red, "The old key still works."), page)
			if ans := rf.ask("  Press Return once it is ended, and ocluso asks " + label + " again. To leave it for now, type later: "); ans != "" || rf.quit {
				a.printf("  It stays on the list: ocluso replace --list\n")
				return store.OldLive, ""
			}
		default:
			why = strings.TrimRight(r.Message, ": ")
			a.printf("  Whether the old key still works could not be checked: %s. End it here: %s\n", printable(why), page)
			return store.OldUnchecked, why
		}
	}
	a.printf("  %s End it here: %s\n", a.paint(a.Stdout, red, "The old key still works."), page)
	return store.OldLive, ""
}

// canEnd is the question to ask before ocluso has the provider end the old
// key, or "" if only the person can.
func (rf *replaceFlow) canEnd(t *store.Token, old *oldKey, fresh *checks.AWSCreds) string {
	switch {
	case old.aws != nil && fresh != nil:
		return "Have AWS switch it off now? The console can switch it on again."
	case old.aws != nil || t.Provider == "aws":
		return ""
	case t.Provider == "github" && checks.Cancels(t) != "":
		return "Have GitHub revoke it now? That can't be undone, and GitHub sends you an email."
	case checks.Cancels(t) != "":
		return "Have " + providerLabel(t.Provider) + " revoke it now? That can't be undone."
	}
	return ""
}

func (rf *replaceFlow) end(t *store.Token, old *oldKey, fresh *checks.AWSCreds) error {
	a := rf.a
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	e := checks.Env{HTTP: a.HTTP, Now: a.Now}
	if old.aws != nil {
		return checks.AWSKeyOff(ctx, *fresh, old.aws.ID, e)
	}
	plain := *t
	plain.Check = nil
	switch r := checks.Cancel(ctx, &plain, old.value, e); r.Status {
	case "cancelled", "invalid":
		return nil
	default:
		return errors.New(r.Message)
	}
}

func usedInOf(u *uses, token string) string {
	if u == nil {
		return ""
	}
	var names []string
	for _, p := range u.of(token) {
		if p.Folder == "/" { // started by an app or a service: says nothing to the user
			continue
		}
		if p.Exists {
			names = append(names, p.label())
		} else if p.Folder == "" && len(p.Servers) > 0 {
			names = append(names, "an MCP server ("+strings.Join(p.Servers, ", ")+")")
		}
	}
	if n := len(names); n > 4 {
		names = append(names[:3], fmt.Sprintf("%d more", n-3))
	}
	return strings.Join(names, ", ")
}

// --- where the provider makes the new key ---------------------------------------

// keepSignals: from the moment a provider has made a key until it is stored,
// being interrupted would lose it.
func keepSignals() func() {
	signal.Ignore(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	return func() { signal.Reset(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP) }
}

// autoAWS has AWS make a second access key with the old one, stores it once
// AWS accepts it, and then has AWS switch the old one off.
func (rf *replaceFlow) autoAWS(f *store.File, id, sec *store.Token, old *oldKey) (fresh *checks.AWSCreds, stored bool, err error) {
	a := rf.a
	page := providerPage(id)
	for _, x := range []*store.Token{id, sec} {
		if isTouch(x) {
			a.printf("  Touch ID or your password, for the lock of the new %s.\n", x.Name)
			if err := a.prepareTouch(x.Name); err != nil {
				return nil, false, err
			}
		}
	}
	if err := a.update(func(*store.File) error { return nil }); err != nil {
		return nil, false, fmt.Errorf("ocluso's settings are not writable: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	e := checks.Env{HTTP: a.HTTP, Now: a.Now}
	defer keepSignals()()
	n, err := checks.AWSNewKey(ctx, *old.aws, e)
	if err != nil {
		if strings.Contains(err.Error(), "as many as AWS allows") {
			err = fmt.Errorf("%w: %s", err, page)
		}
		return nil, false, err
	}
	takeBack := func(why string) error {
		if checks.AWSDeleteKey(ctx, *old.aws, n.ID, e) == nil {
			return errors.New(why + ". AWS deleted the new key again")
		}
		return fmt.Errorf("%s. AWS still has the new key, which nothing uses: delete the newest one at %s", why, page)
	}
	var last checks.Result
	for _, d := range replaceWait { // a new key takes a moment to be known everywhere
		time.Sleep(d)
		if last = checks.AWSIdentity(ctx, checks.AWSBase(id), n, e); last.Status == "valid" {
			break
		}
	}
	if last.Status != "valid" {
		return nil, false, takeBack("AWS made a new key but does not accept it yet (" + last.Message + ")")
	}
	now := time.Time{}
	if now, err = a.rotateValue(sec.Name, n.Secret, nil, "replace"); err != nil {
		return nil, false, takeBack("the new key could not be stored (" + err.Error() + ")")
	}
	if _, err = a.rotateValue(id.Name, n.ID, nil, "replace"); err != nil {
		_, _ = a.rotateValue(sec.Name, old.aws.Secret, nil, "replace") // one half without the other is no key
		return nil, false, takeBack("the new key could not be stored (" + err.Error() + ")")
	}
	a.printf("  AWS made a new key and accepts it. It is stored.\n")
	rf.afterStored(f, []*store.Token{id, sec}, []string{n.ID, n.Secret}, now, &last)
	if err := checks.AWSKeyOff(ctx, n, old.aws.ID, e); err != nil {
		return &n, true, fmt.Errorf("AWS did not switch the old key off: %v", err)
	}
	return &n, true, nil
}

// autoOpenAI uses the organization's admin key: a new service account in the
// old key's project gets the new key, then the old key is deleted.
func (rf *replaceFlow) autoOpenAI(f *store.File, t *store.Token, old *oldKey) (stored bool, err error) {
	a := rf.a
	admin := openAIAdmin(f, t)
	if admin == nil {
		return false, errors.New("the admin key is gone")
	}
	kr, err := a.keyring()
	if err != nil {
		return false, err
	}
	adminValue, err := kr.Fetch(admin.Name)
	if err != nil {
		return false, fmt.Errorf("%s could not be read: %v", admin.Name, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	e := checks.Env{HTTP: a.HTTP, Now: a.Now}
	k, err := checks.OpenAIFind(ctx, t, adminValue, old.value, e)
	if err != nil {
		return false, err
	}
	if isTouch(t) {
		a.printf("  Touch ID or your password, for the lock of the new %s.\n", t.Name)
		if err := a.prepareTouch(t.Name); err != nil {
			return false, err
		}
	}
	if err := a.update(func(*store.File) error { return nil }); err != nil {
		return false, fmt.Errorf("ocluso's settings are not writable: %w", err)
	}
	defer keepSignals()()
	account := "ocluso " + t.Name + " " + a.Now().UTC().Format("2006-01-02")
	value, err := checks.OpenAINewKey(ctx, t, adminValue, k.Project, account, e)
	if err != nil {
		return false, err
	}
	var last checks.Result
	for _, d := range replaceWait {
		time.Sleep(d)
		if last = a.askProvider(f, t, value, nil); last.Status == "valid" {
			break
		}
	}
	unused := fmt.Sprintf(". The service account %q in project %s has a key nothing uses: delete it in the project's settings", account, k.Project)
	if last.Status != "valid" {
		return false, errors.New("OpenAI made a new key but does not accept it yet (" + last.Message + ")" + unused)
	}
	now, err := a.rotateValue(t.Name, value, nil, "replace")
	if err != nil {
		return false, errors.New("the new key could not be stored (" + err.Error() + ")" + unused)
	}
	a.printf("  OpenAI made a new key and accepts it. It is stored. It belongs to the service account %q, not to you.\n", account)
	rf.afterStored(f, []*store.Token{t}, []string{value}, now, &last)
	if err := checks.OpenAIDeleteKey(ctx, t, adminValue, k, e); err != nil {
		return true, fmt.Errorf("OpenAI did not delete the old key: %v", err)
	}
	return true, nil
}

// autoGitLab is `ocluso rotate NAME --auto`, after this command's own yes.
func (rf *replaceFlow) autoGitLab(f *store.File, t *store.Token) (stored bool, err error) {
	p, err := parse([]string{"--yes"}, []spec{{"yes", "y", kBool}, {"expires", "", kString}, {"no-send", "", kBool}}, false)
	if err != nil {
		return false, err
	}
	was := ""
	err = rf.a.rotateAutoWas(f, t, p, &was)
	return was != "", err
}

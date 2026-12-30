package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ocluso/ocluso/internal/alerts"
	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/rules"
	"github.com/ocluso/ocluso/internal/store"
	"github.com/ocluso/ocluso/internal/unlock"
)

// Acting on the rules (phase 2). A decision that isn't watched:
//
//   - deny refuses, naming the rule, and says when the key opens again if a
//     time rule closed it. The refusal is logged, which raises a "refused"
//     alert for agents.
//   - touch-id each asks in ocluso's Touch ID window every time; touch-id 15m
//     asks once per window. Windows belong to the asker (the terminal or the
//     agent's conversation), the key and the class: approving write doesn't
//     open admin. A window ends early where a time rule closes it.
//   - notify allows and raises an alert.
//   - approve needs the company's approval server, which rules can't ask yet,
//     so it refuses.
//
// Over SSH nobody can be asked, so a decision that asks refuses.

// ruleUse is the use of t by the command that is about to run.
func (a *App) ruleUse(t *store.Token) rules.Use {
	u := rules.Use{Key: t.Name, Provider: t.Provider, Action: rules.Classify(a.ruleCmd[0], a.ruleCmd[1:]), Who: a.ruleWho(), Folder: a.workDir(), Now: a.ruleNow()}
	if z, err := a.ruleZone(); err == nil {
		u.Zone = &z
	}
	u.Rate = a.rateReached
	return u
}

// ruleNow is the time rules are read at. Tests set it.
func (a *App) ruleNow() time.Time {
	if testEnv("OCLUSO_TEST_NOW") {
		if t, err := time.Parse(time.RFC3339, os.Getenv("OCLUSO_TEST_NOW")); err == nil {
			return t
		}
	}
	return a.Now()
}

// ruleZone is the system's time zone, never TZ (rules.SystemZone).
func (a *App) ruleZone() (rules.Zone, error) {
	if testEnv("OCLUSO_TEST_LOCALTIME") && os.Getenv("OCLUSO_TEST_LOCALTIME") != "" {
		rules.SetLocaltime(os.Getenv("OCLUSO_TEST_LOCALTIME"))
	}
	return rules.SystemZone()
}

// enforce acts on a decision that isn't watched. nil: the key may be used.
func (a *App) enforce(t *store.Token, sets []*rules.Set, u rules.Use, r rules.Result) error {
	act := u.Action
	if r.Timed {
		a.clockCheck()
	}
	defer a.ruleThen(t, r)
	switch {
	case r.RemoteRefused:
		return a.ruleDeny(t, u, r, fmt.Sprintf("%s for %s (%s) asks for Touch ID, and nobody can be asked over SSH (%s)", t.Name, act.Label, act.Class, strings.Join(r.Because, "; ")))
	case r.Decision.Kind == rules.Deny:
		msg := rules.Sentence(t.Name, act, r)
		if at, ok := rules.OpensAt(sets, u); ok {
			z := ruleZoneOf(r, u)
			msg += fmt.Sprintf(". It opens again %s (%s)", rules.Spoken(at, u.Now, z), z.Name)
		} else if r.Timed && u.Zone == nil {
			msg += ". The Mac's time zone can't be read, so rules with times count as holding"
		}
		return a.ruleDeny(t, u, r, msg)
	case r.Decision.Kind == rules.Approve:
		return a.ruleDeny(t, u, r, fmt.Sprintf("%s for %s needs the company's approval (%s), which ocluso can't ask for rules yet", t.Name, act.Label, strings.Join(r.Because, "; ")))
	case r.Decision.Kind == rules.Notify:
		a.audit(audit.Entry{Event: "rules", Via: a.use.via, Tokens: []string{t.Name}, Command: a.asked(), Cwd: a.askDir, Result: "notify: " + ruleDone(act, r)})
		a.ruleAlert(t, "rule: "+act.Class.String()+", "+act.Label+" ("+strings.Join(r.Because, "; ")+")")
		return nil
	case r.Decision.Asks():
		return a.ruleAsk(t, sets, u, r)
	}
	return nil
}

func ruleZoneOf(r rules.Result, u rules.Use) rules.Zone {
	for _, x := range r.Rules {
		if x.TZ != nil {
			return *x.TZ
		}
	}
	if u.Zone != nil {
		return *u.Zone
	}
	return rules.Zone{Name: "UTC", Loc: time.UTC}
}

// ruleDone is the log's Result for a decision that was acted on.
func ruleDone(act rules.Action, r rules.Result) string {
	return fmt.Sprintf("%s, %s (%s)", act.Class, act.Label, strings.Join(r.Because, "; "))
}

// ruleDeny refuses the key, logs it and says why. The agent hears the same
// sentence, with when it opens again, so that it stops retrying.
func (a *App) ruleDeny(t *store.Token, u rules.Use, r rules.Result, msg string) error {
	e := audit.Entry{Event: "denied", Via: firstNonEmpty(a.use.via, "cli"), Tokens: []string{t.Name}, Command: a.asked(), Cwd: a.askDir, Result: "rules: " + msg}
	if a.use.entry != nil {
		e = a.use.entry(e)
	}
	a.audit(e)
	tail := ". To change it: ocluso rules explain " + t.Name
	if a.Agent {
		tail = ". Don't retry; ask the user, who can change the rule"
	}
	return notApproved{msg: fmt.Sprintf("%s was not used: %s%s", t.Name, msg, tail)}
}

// ruleAlert raises an alert of kind "rule": a rule said to tell the user.
func (a *App) ruleAlert(t *store.Token, why string) {
	folder, path := whereUsed(&audit.Entry{Cwd: a.askDir})
	who := ""
	if a.Agent {
		who = a.AgentName
	}
	it := alerts.Item{ID: audit.NewID(), Kind: "rule", At: a.Now().UTC(), Tokens: []string{t.Name}, Who: who, Why: why,
		Command: audit.MaskCommand(a.asked(), nil), Folder: folder, Path: path, Session: a.sessionID()}
	_ = alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool { s.Tell(it); return true })
}

// ruleThen does what the rules that held say besides their decision: pause
// the conversation, or tell the user.
func (a *App) ruleThen(t *store.Token, r rules.Result) {
	for _, then := range r.Then {
		once := "then:" + then + ":" + strings.Join(r.Because, ";")
		if a.rateSeen[once] { // a command with several keys does it once
			continue
		}
		if a.rateSeen == nil {
			a.rateSeen = map[string]bool{}
		}
		a.rateSeen[once] = true
		switch then {
		case "notify":
			a.ruleAlert(t, "rule: "+strings.Join(r.Because, "; "))
		case "pause":
			if !a.Agent {
				continue
			}
			id := a.sessionID()
			if id == "" {
				a.audit(audit.Entry{Event: "rules", Via: a.use.via, Tokens: []string{t.Name}, Command: a.asked(), Result: "a rule says to pause this conversation, but the agent gives no conversation id"})
				continue
			}
			paused := false
			_ = a.update(func(f *store.File) error {
				if f.Settings.Paused == nil {
					f.Settings.Paused = &store.Paused{}
				}
				paused = f.Settings.Paused.PauseSession(id, a.Now())
				return nil
			})
			if paused {
				a.audit(audit.Entry{Event: "pause", Via: "rules", Tokens: []string{t.Name}, Command: a.asked(), Result: "keys paused for conversation " + id + " by " + strings.Join(r.Because, "; ")})
				a.ruleAlert(t, "paused conversation "+id+": "+strings.Join(r.Because, "; "))
			}
		}
	}
}

// ruleAsk asks for Touch ID in ocluso's own window. The prompt names the
// action. A "touch-id 15m" approval lasts for that asker, key and class, and
// ends early where a time rule closes them.
func (a *App) ruleAsk(t *store.Token, sets []*rules.Set, u rules.Use, r rules.Result) error {
	act := u.Action
	scope := "rule:" + t.Name + ":" + act.Class.String()
	deny := func(why string) error {
		err := a.ruleDeny(t, u, r, why)
		var no notApproved
		if errors.As(err, &no) {
			no.unanswered = true
			err = no
		}
		if a.timed != nil {
			a.timed.refuse(a.stateKey(scope), err)
		}
		return err
	}
	if a.timed != nil {
		if a.timed.allowed(a.stateKey(scope), t.Name) {
			return nil
		}
		if err := a.timed.refused(a.stateKey(scope)); err != nil {
			return err
		}
	}
	because := strings.Join(r.Because, "; ")
	switch {
	case a.noWindows:
		return deny(fmt.Sprintf("%s for %s asks for Touch ID (%s), which works only for the command itself, not through the broker", t.Name, act.Label, because))
	case a.kr != nil && a.kr.Background:
		return deny(fmt.Sprintf("%s for %s asks for Touch ID (%s), and nobody is asked in the background", t.Name, act.Label, because))
	}
	b, err := a.touch()
	if err != nil {
		return deny(fmt.Sprintf("%s for %s asks for Touch ID (%s): %v", t.Name, act.Label, because, err))
	}
	window := r.Decision.Kind == rules.TouchID && !a.noWindows
	if window {
		if until, held, err := unlock.Get(unlockSocket(), a.holderScope(scope)); err == nil {
			if k, ok := held[t.Name]; ok && isTouch(t) {
				b.Give(t.Name, k.Sum, k.Value)
			}
			if a.timed != nil {
				a.timed.allow(a.stateKey(scope), t.Name)
			}
			a.passedOn(passRule, []string{t.Name}, openUntil(a, fmt.Sprintf("%s for %s actions", t.Name, act.Class), until))
			return nil
		}
	}
	q := a.windowAsk([]string{t.Name})
	q.Title = fmt.Sprintf("%s wants %s to %s", q.Who, t.Name, actionWords(act))
	most := r.Decision.Window
	closes, cut := time.Time{}, false
	if window {
		closes, cut = rules.ClosesAt(sets, u, r.Decision, u.Now.Add(most))
		if cut {
			most = closes.Sub(u.Now).Truncate(time.Minute)
		}
		if most >= time.Minute {
			offer(q, most, most)
			q.Preset = true
		}
	}
	var touches []string
	if isTouch(t) {
		touches = []string{t.Name}
	}
	reason := fmt.Sprintf("let %s use %s to %s (“%s”). A rule says to ask: %s", whoAsks(a), t.Name, actionWords(act), q.Command, because)
	values, sums, lasts, err := b.OpenAll(touches, t.Name, reason, q)
	if err != nil {
		var no keyring.ErrNotRead
		why := err.Error()
		if errors.As(err, &no) {
			why = no.Why
		}
		return deny(fmt.Sprintf("%s for %s asks for Touch ID (%s), and it was not given: %s", t.Name, act.Label, because, why))
	}
	if a.timed != nil {
		a.timed.allow(a.stateKey(scope), t.Name)
	}
	if !window || lasts <= 0 {
		a.audit(audit.Entry{Event: "unlock", Via: "touch-id", Tokens: []string{t.Name}, Command: a.asked(), Cwd: a.askDir, Result: "rules: approved for this command only: " + ruleDone(act, r)})
		return nil
	}
	if lasts > r.Decision.Window {
		lasts = r.Decision.Window
	}
	until := u.Now.Add(lasts)
	if cut && closes.Before(until) {
		until = closes
	}
	kept := a.startHolder() == nil && unlock.Put(unlockSocket(), a.holderScope(scope), until, keysOf(values, sums)) == nil
	result := fmt.Sprintf("rules: %s open for %s actions until %s: %s", t.Name, act.Class, a.inZone(until).Format("15:04"), ruleDone(act, r))
	if !kept {
		result = "rules: approved for this command only, as ocluso could not keep the approval: " + ruleDone(act, r)
	}
	a.audit(audit.Entry{Event: "unlock", Via: "touch-id", Tokens: []string{t.Name}, Command: a.asked(), Cwd: a.askDir, Result: result})
	if kept && (a.Agent || a.atTerminal()) {
		end := a.inZone(until).Format("15:04")
		if cut && !closes.After(until) {
			end += ", when a rule closes it"
		}
		a.eprintf("ocluso: %s is open for %s actions until %s. It closes early when the screen locks; to close now: ocluso lock\n", t.Name, act.Class, end)
	}
	return nil
}

// inZone is t in the system's time zone, as the rules read it; never TZ.
func (a *App) inZone(t time.Time) time.Time {
	if z, err := a.ruleZone(); err == nil {
		return t.In(z.Loc)
	}
	return t.UTC()
}

func whoAsks(a *App) string {
	switch {
	case a.Agent:
		return "the AI agent " + printable(a.AgentName)
	case a.stdinTTY():
		return "this terminal"
	}
	return "this program"
}

// actionWords says what an action does, for the prompt's title.
func actionWords(act rules.Action) string {
	switch act.Class {
	case rules.Read:
		return "read: " + act.Label
	case rules.Write:
		return "change something: " + act.Label
	case rules.Admin:
		return "do an admin action: " + act.Label
	}
	return "run " + act.Label + ", which ocluso can't sort"
}

// --- rate: how often ------------------------------------------------------------

func ratesFile() string { return filepath.Join(config.Dir(), "rules-rates.json") }

// rateAsker is whom a rate is counted for: the agent's conversation, or the
// terminal.
func (a *App) rateAsker() string {
	if a.Agent {
		if id := a.sessionID(); id != "" {
			return "session:" + id
		}
	}
	if id := a.askerID(); id != "" {
		return id
	}
	id, _ := unlock.Who(os.Getpid())
	return id
}

// rateReached counts this command for x once, and reports whether it is over
// x's rate. The counts live in ocluso's folder, which a program running as
// the user can reset: a clue for agents that go through ocluso, not a lock.
func (a *App) rateReached(x *rules.Rule) bool {
	id := x.ID("") + "|" + a.rateAsker()
	if v, ok := a.rateSeen[id]; ok {
		return v
	}
	if a.rateSeen == nil {
		a.rateSeen = map[string]bool{}
	}
	repo := ""
	if x.Rate.Repos {
		act := rules.Classify(a.ruleCmd[0], a.ruleCmd[1:])
		repo = rules.RepoOf(act, func(name string) string { return gitRemote(a.workDir(), name) })
	}
	reached := false
	err := updateRates(func(m map[string][]rules.Count) {
		var kept []rules.Count
		reached, kept = x.Rate.Reached(m[id], a.ruleNow(), repo)
		m[id] = kept
	})
	if err != nil {
		reached = true // the counts can't be kept: fail closed
	}
	a.rateSeen[id] = reached
	return reached
}

// gitRemote is a remote's address in the repository at dir, "" if it can't be
// read.
func gitRemote(dir, name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "config", "--get", "remote."+name+".url")
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func updateRates(fn func(map[string][]rules.Count)) error {
	if err := config.EnsureDir(); err != nil {
		return err
	}
	lf, err := os.OpenFile(ratesFile()+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	for try := 0; syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; try++ {
		if try == 100 {
			return errors.New("the counts are busy")
		}
		time.Sleep(5 * time.Millisecond)
	}
	m := map[string][]rules.Count{}
	if b, err := os.ReadFile(ratesFile()); err == nil {
		_ = json.Unmarshal(b, &m) // damaged: start again
	}
	fn(m)
	for k, v := range m { // nothing older than a day is needed
		if len(v) == 0 || time.Since(v[len(v)-1].At) > 25*time.Hour {
			delete(m, k)
		}
	}
	b, _ := json.Marshal(m)
	tmp := ratesFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ratesFile())
}

// --- the ready-made rule: an agent tries to read a key or a secret -------------

// readGuards are the guard's rules about reading a key's value. The guard
// always refuses these; the ready-made rule decides whether they alert.
var readGuards = map[string]bool{"print-token": true, "env-dump": true, "keychain-cli": true, "keychain-dump": true, "keychain-file": true,
	"keyring-file": true, "keyring-lib": true, "login-file": true, "1password-cli": true, "secret-store-cli": true, "secret-tool": true, "pass": true,
	"proc-environ": true, "ps-env": true, "clipboard": true, "rc-token": true, "ocluso-reveal": true, "ocluso-nomask": true, "git-url-token": true,
	"git-trace": true, "file-copy": true, "tool-login": true, "kube-login": true}

// guardRule is the guard's rule in a refusal ("guard: print-token …"), "" if
// it isn't the guard's.
func guardRule(result string) string {
	r, ok := strings.CutPrefix(result, "guard: ")
	if !ok {
		return ""
	}
	r, _, _ = strings.Cut(r, " ")
	return r
}

// secretAlertsOff reports whether a refusal of the guard's, for an agent
// reading a key, should go without an alert: the ready-made rule says Off
// (`action = "read-secret"`, `decision = "allow"`). Turning alerts off is less
// strict, so every set of rules in force must say so: an unsigned change
// alone can't.
func (a *App) secretAlertsOff(e *audit.Entry) bool {
	if e.Actor == "human" || e.Actor == "" || !readGuards[guardRule(e.Result)] {
		return false
	}
	sets, err := a.ruleSets()
	if err != nil || len(sets) == 0 {
		return false
	}
	who := a.ruleWho()
	who.Agent = e.Actor
	for _, s := range sets {
		off := false
		for i := range s.Rules {
			x := &s.Rules[i]
			if !x.Off && x.Action == "read-secret" && x.Do.Kind == rules.Allow && who.Is(x.Who) {
				off = true
			}
		}
		if !off {
			return false
		}
	}
	return true
}

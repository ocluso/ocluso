package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ocluso/ocluso/internal/agent"
	"github.com/ocluso/ocluso/internal/alerts"
	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/store"
	"github.com/ocluso/ocluso/internal/touchid"
)

// Keys used in an SSH session. Someone who got into the Mac over SSH can run
// gh there as you. Touch ID keys are refused (nobody can be asked there); any
// other key is handed out with an alert, at most one a day for each key and
// address, so that your own `ssh mac` doesn't flood. One answer at the Mac
// quiets it: `ocluso edit NAME --remote`. `--no-remote`, or `ocluso remote
// refuse` for every key without a mark, refuses instead.
//
// Letting keys out to SSH sessions can't be done from one: an attacker there
// would just do it. At the Mac it takes Touch ID where the Mac has it.

const remoteAlert = "alert" // what a key without a mark gets, unless the setting says refuse

// where says how this command came in. Once per process; ocluso's SSH agent
// sets it for each program that connects.
func (a *App) where() agent.Where {
	if a.came == nil {
		w := agent.RemoteHere()
		a.came = &w
	}
	return *a.came
}

// remoteText is the log's words for w: "ssh from 192.0.2.7".
func remoteText(w agent.Where) string {
	s := w.How
	if s == "the variables" {
		s = "ssh (only the variables say so)"
	}
	if w.Addr != "" {
		s += " from " + w.Addr
	}
	return s
}

// remoteParts reads remoteText back.
func remoteParts(s string) (how, addr string) {
	if i := strings.LastIndex(s, " from "); i >= 0 {
		return s[:i], s[i+len(" from "):]
	}
	return s, ""
}

// remoteMode says what t gets in an SSH session (allow, alert or refuse), and
// why: "touch-id", "mark", "setting" or "default".
func remoteMode(f *store.File, t *store.Token) (mode, why string) {
	switch {
	case isTouch(t) || levelAsks(f, t):
		return store.RemoteRefuse, "touch-id"
	case t.Remote != "":
		return t.Remote, "mark"
	case f.Settings.Remote == store.RemoteRefuse:
		return store.RemoteRefuse, "setting"
	}
	return remoteAlert, "default"
}

func remoteRank(mode string) int {
	return map[string]int{store.RemoteAllow: 0, remoteAlert: 1, store.RemoteRefuse: 2}[mode]
}

// remoteGate refuses a key that is kept from SSH sessions, before it is read.
// Keys that are handed out get their alert from the log entry (watchRemote).
func (a *App) remoteGate(name string) error {
	w := a.where()
	if !w.SSH {
		return nil
	}
	f, err := a.load()
	if err != nil {
		return nil // the read itself will say what is wrong
	}
	t := f.Get(name)
	if t == nil {
		return nil
	}
	mode, why := remoteMode(f, t)
	if mode != store.RemoteRefuse {
		return nil
	}
	var msg, fix string
	switch why {
	case "touch-id":
		msg = "it asks for Touch ID, which works only at the Mac itself, not over SSH"
	case "mark":
		msg, fix = "it is kept from SSH sessions (--no-remote)", ". To allow it, in a terminal at the Mac: ocluso edit "+name+" --remote"
	default:
		msg, fix = "keys are refused in SSH sessions (ocluso remote refuse)", ". To allow this one, in a terminal at the Mac: ocluso edit "+name+" --remote"
	}
	e := audit.Entry{Event: "denied", Via: firstNonEmpty(a.use.via, "cli"), Tokens: []string{name}, Command: a.asked(), Cwd: a.askDir, Result: "remote: " + msg}
	if a.use.entry != nil {
		e = a.use.entry(e)
	}
	a.audit(e)
	if a.Agent {
		fix = ". Don't retry; ask the user"
	}
	return notApproved{msg: fmt.Sprintf("%s was not used: %s (this command came in %s)%s", name, msg, remoteText(w), fix), unanswered: why == "touch-id"}
}

// watchRemote raises the alert for a use of a key in an SSH session, or for a
// refusal there. Keys marked --remote are quiet.
func (a *App) watchRemote(e *audit.Entry, from, command string) {
	f, err := a.load()
	if err != nil {
		return
	}
	how, addr := remoteParts(e.Remote)
	refused := e.Event == "denied"
	folder, path := whereUsed(e)
	for _, n := range e.Tokens {
		t := f.Get(n)
		if t == nil {
			continue
		}
		if mode, _ := remoteMode(f, t); mode == store.RemoteAllow && !refused {
			continue
		}
		it := alerts.Item{ID: audit.NewID(), At: a.Now().UTC(), Kind: "remote", Tokens: []string{n}, Who: e.Actor, Client: e.Client, From: from, Chain: e.Chain,
			Command: command, Folder: folder, Path: path, Session: firstNonEmpty(e.Session, agentSession(e)), Use: e.ID, Remote: how, Addr: addr, Refused: refused}
		if refused {
			it.Command, it.Why = "", strings.TrimPrefix(e.Result, "remote: ") // the key was not read, so its value could not be hidden there
		}
		_ = alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool { s.Tell(it); return true })
	}
}

// remoteLine is an alert's line in `ocluso alerts`.
func remoteLine(it alerts.Item) string {
	keys := strings.Join(it.Tokens, ", ")
	in := "an SSH session"
	if it.Remote != "" && it.Remote != "ssh" {
		in += " (" + printable(it.Remote) + ")"
	}
	if it.Addr != "" {
		in += " from " + printable(it.Addr)
	}
	if it.Who != "" && it.Who != "human" {
		in += ", by " + agentLabel(it.Who, it.Client)
	}
	s := keys + " was used in " + in
	if it.Refused {
		s = keys + " was refused to " + in + ": " + printable(it.Why)
	}
	if it.Count > 1 {
		s += ", " + times(it.Count) + " that day"
	}
	return s
}

// remoteHelp says how to answer one, under it.
func remoteHelp(it alerts.Item) string {
	n := strings.Join(it.Tokens, ",")
	if it.Refused {
		if strings.Contains(it.Why, "Touch ID") {
			return "Was it you? Use it at the Mac. Not you: ocluso hacked"
		}
		return "Was it you? To allow it, at the Mac: ocluso edit " + n + " --remote   Not you: ocluso hacked"
	}
	return "Yours? Quiet from now on, at the Mac: ocluso edit " + n + " --remote   Refuse it: ocluso edit " + n + " --no-remote   Not you: ocluso hacked"
}

// remoteMark reads --remote, --remote=default and --no-remote for t, and asks
// where it lets the key out to more than before.
func (a *App) remoteMark(f *store.File, t *store.Token, p *args) (string, error) {
	if p.has("remote") && p.has("no-remote") {
		return "", usagef("choose --remote or --no-remote")
	}
	mark := store.RemoteRefuse
	if p.has("remote") {
		mark = store.RemoteAllow
		if v := p.vals["remote"]; len(v) > 0 && v[len(v)-1] != "" {
			if v[len(v)-1] != "default" {
				return "", usagef("--remote takes nothing, or =default to follow `ocluso remote` again")
			}
			mark = ""
		}
	}
	if _, why := remoteMode(f, t); why == "touch-id" && mark == store.RemoteAllow {
		return "", fmt.Errorf("nothing was changed: %s asks for Touch ID, which can't be asked in an SSH session, so it stays refused there. --remote would change nothing for it", t.Name)
	}
	probe := *t
	probe.Remote = mark
	before, _ := remoteMode(f, t)
	after, _ := remoteMode(f, &probe)
	if remoteRank(after) < remoteRank(before) {
		what := "Let " + t.Name + " be used in SSH sessions without an alert?"
		if after == remoteAlert {
			what = "Let " + t.Name + " be used in SSH sessions, with an alert?"
		}
		if _, err := a.loosenRemote(what, "let "+t.Name+" be used in SSH sessions"); err != nil {
			return "", err
		}
	}
	return mark, nil
}

// remoteCanAsk and remoteConfirm: Touch ID for letting keys out. Tests
// replace them.
var (
	remoteCanAsk  = func() bool { return notifyCanAsk() }
	remoteConfirm = func(a *App, title, reason string) error {
		b, err := a.touch()
		if err != nil {
			return err
		}
		_, _, _, err = b.OpenAll(nil, "SSH sessions", reason, &touchid.Ask{Who: a.askerName(), Title: title})
		return err
	}
)

// loosenRemote lets keys out to SSH sessions. Never from one: whoever is
// there would just do it. At the Mac: Touch ID where it can be asked, else
// the person at the keyboard decides. It says whether Touch ID was asked.
func (a *App) loosenRemote(title, reason string) (bool, error) {
	if w := a.where(); w.SSH {
		return false, fmt.Errorf("nothing was changed: that lets keys out to SSH sessions, so it can't be done from one (this command came in %s). Do it in a terminal at the Mac", remoteText(w))
	}
	if !remoteCanAsk() {
		return false, nil
	}
	if err := remoteConfirm(a, title, reason); err != nil {
		if errors.Is(err, touchid.ErrNoEnclave) {
			return false, nil
		}
		return true, fmt.Errorf("nothing was changed: %w", err)
	}
	return true, nil
}

// cmdRemote: `ocluso remote` shows what keys get in SSH sessions;
// `ocluso remote refuse|alert` sets it for every key without a mark.
func (a *App) cmdRemote(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 1 || len(p.pos) == 1 && p.has("json") {
		return usagef("usage: ocluso remote [--json], or: ocluso remote alert|refuse")
	}
	if len(p.pos) == 0 {
		return a.remoteShow(p.has("json"))
	}
	want := strings.ToLower(p.pos[0])
	if want != remoteAlert && want != store.RemoteRefuse {
		return usagef("say alert or refuse, not %q", p.pos[0])
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	now := firstNonEmpty(f.Settings.Remote, remoteAlert)
	if now == want {
		a.printf("Keys without a mark of their own: already %s in SSH sessions.\n", map[string]string{remoteAlert: "handed out with an alert", store.RemoteRefuse: "refused"}[want])
		return nil
	}
	asked := false
	if want == remoteAlert { // less strict
		if err := a.refuseAgent("letting keys out to SSH sessions"); err != nil {
			return err
		}
		if asked, err = a.loosenRemote("Let keys be used in SSH sessions, with an alert?", "let keys be used in SSH sessions"); err != nil {
			return err
		}
	}
	if err := a.update(func(f *store.File) error {
		f.Settings.Remote = map[string]string{remoteAlert: "", store.RemoteRefuse: store.RemoteRefuse}[want]
		return nil
	}); err != nil {
		return err
	}
	result := "remote " + now + " -> " + want
	if asked {
		result += " (Touch ID)"
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: result})
	if want == store.RemoteRefuse {
		a.printf("Keys without a mark of their own are refused in SSH sessions from now on. One key back, at the Mac: ocluso edit NAME --remote\n")
	} else {
		a.printf("Keys without a mark of their own are handed out in SSH sessions, with an alert.\n")
	}
	return nil
}

func (a *App) remoteShow(asJSON bool) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	type row struct {
		Name string `json:"name"`
		Gets string `json:"gets"` // allow | alert | refuse
		By   string `json:"by"`   // mark | setting | default | touch-id
	}
	rows := []row{}
	for _, t := range f.Tokens {
		mode, by := remoteMode(f, t)
		rows = append(rows, row{t.Name, mode, by})
	}
	w := a.where()
	if asJSON {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"setting": firstNonEmpty(f.Settings.Remote, remoteAlert), "keys": rows, "here": w})
	}
	if f.Settings.Remote == store.RemoteRefuse {
		a.printf("In SSH sessions, keys without a mark of their own are refused.\n")
	} else {
		a.printf("In SSH sessions, keys without a mark of their own are handed out, with an alert (one a day for each key and address).\n")
	}
	words := map[string]string{store.RemoteAllow: "handed out, no alert", remoteAlert: "handed out, with an alert", store.RemoteRefuse: "refused"}
	for _, r := range rows {
		why := map[string]string{"mark": "its mark", "setting": "the setting", "default": "the setting", "touch-id": "it asks for Touch ID"}[r.By]
		a.printf("  %-28s %s (%s)\n", r.Name, words[r.Gets], why)
	}
	if w.SSH {
		a.printf("\nThis command came in %s.\n", remoteText(w))
	} else if w.Mux != "" {
		a.printf("\nThis command runs in %s, and no client attached over SSH was found: it counts as at the Mac.\n", w.Mux)
	} else {
		a.printf("\nThis command was typed at the Mac.\n")
	}
	a.printf("Quiet for one key, at the Mac: ocluso edit NAME --remote. Refuse it: --no-remote. All keys without a mark: ocluso remote refuse\n")
	return nil
}

// remoteSaid is what `edit --remote` and `--no-remote` say they did.
func remoteSaid(t *store.Token) string {
	switch t.Remote {
	case store.RemoteAllow:
		return t.Name + ": handed out in SSH sessions, without an alert. Undo: ocluso edit " + t.Name + " --remote=default"
	case store.RemoteRefuse:
		return t.Name + ": refused in SSH sessions. Undo, at the Mac: ocluso edit " + t.Name + " --remote=default"
	}
	return t.Name + ": in SSH sessions it follows the setting for all keys (ocluso remote)"
}

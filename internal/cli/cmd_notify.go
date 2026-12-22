package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// The Mac app's safety switches: whether it tells the user about new uses of
// keys, keys in plain text, key files in Downloads and projects changed
// outside it. They used to live in the app's preferences, which any program
// running as the user changes with one `defaults write`: an agent could
// silence the very alerts that would tell on it. Here they sit in ocluso's own
// settings, which the guard keeps agents out of; agents can't change them
// through ocluso either, turning one off takes Touch ID where the Mac has it,
// and each change is logged with what made it.

type notifySwitch struct {
	id, title, about string
	def              bool // its default; also what is safe
	get              func(*store.Notify) bool
	set              func(*store.Notify, bool)
}

var notifySwitches = []notifySwitch{
	{"alerts", "Alerts", "a new program or agent uses a key, or a request is refused", true,
		func(n *store.Notify) bool { return !n.AlertsOff }, func(n *store.Notify, on bool) { n.AlertsOff = !on }},
	{"plain", "Plain-text alerts", "a key appears in plain text in a file", true,
		func(n *store.Notify) bool { return !n.PlainOff }, func(n *store.Notify, on bool) { n.PlainOff = !on }},
	{"downloads", "Downloads watch", "a key file lands in Downloads", false,
		func(n *store.Notify) bool { return n.Downloads }, func(n *store.Notify, on bool) { n.Downloads = on }},
	{"projects", "Project notifications", "a project is made, approved or withdrawn outside the app", true,
		func(n *store.Notify) bool { return !n.ProjectsOff }, func(n *store.Notify, on bool) { n.ProjectsOff = !on }},
}

func findSwitch(id string) *notifySwitch {
	for i := range notifySwitches {
		if notifySwitches[i].id == strings.ToLower(id) {
			return &notifySwitches[i]
		}
	}
	return nil
}

func switchIDs() string {
	ids := make([]string, len(notifySwitches))
	for i, s := range notifySwitches {
		ids[i] = s.id
	}
	return strings.Join(ids, ", ")
}

func parseOnOff(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "on", "true", "yes", "1":
		return true, nil
	case "off", "false", "no", "0":
		return false, nil
	}
	return false, usagef("say on or off, not %q", s)
}

// notifyCanAsk says whether this Mac asks for Touch ID. Tests replace it.
var notifyCanAsk = func() bool {
	_, err := touchid.Helper()
	return err == nil
}

// notifyConfirm has the person approve with Touch ID. Tests replace it.
var notifyConfirm = func(a *App, title, reason string) error {
	b, err := a.touch()
	if err != nil {
		return err
	}
	_, _, _, err = b.OpenAll(nil, "the app's alerts", reason, &touchid.Ask{Who: a.askerName(), Title: title})
	return err
}

// confirmOff asks for Touch ID before a switch goes off, where this Mac has
// it. A Mac without it (or without a Secure Enclave) can't ask: the person at
// the command line decides. It says whether Touch ID was asked.
func (a *App) confirmOff(title, reason string) (bool, error) {
	if a.alreadyAsked() {
		return true, nil
	}
	if !notifyCanAsk() {
		return false, nil
	}
	if err := notifyConfirm(a, title, reason); err != nil {
		if errors.Is(err, touchid.ErrNoEnclave) {
			return false, nil
		}
		return true, err
	}
	return true, nil
}

var notifySpecs = []spec{{"json", "", kBool}, {"from-app", "", kString}}

func (a *App) cmdNotify(in []string) error {
	p, err := parse(in, notifySpecs, false)
	if err != nil {
		return err
	}
	switch {
	case p.has("from-app"):
		if len(p.pos) > 0 || p.has("json") {
			return usagef("--from-app goes alone")
		}
		return a.notifyFromApp(p.str("from-app"))
	case len(p.pos) == 0:
		return a.showNotify(p.has("json"))
	case len(p.pos) != 2 || p.has("json"):
		return usagef("usage: ocluso notify [SWITCH on|off]   (switches: %s)", switchIDs())
	}
	s := findSwitch(p.pos[0])
	if s == nil {
		return usagef("no switch %q: choose %s", p.pos[0], switchIDs())
	}
	on, err := parseOnOff(p.pos[1])
	if err != nil {
		return err
	}
	return a.setSwitch(s, on)
}

func onOff(on bool) string { return map[bool]string{true: "on", false: "off"}[on] }

// setSwitch is `ocluso notify SWITCH on|off`.
func (a *App) setSwitch(s *notifySwitch, on bool) error {
	if err := a.loosen("changing what the Ocluso app tells you about"); err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	if s.get(&f.Settings.Notify) == on {
		a.printf("%s: already %s.\n", s.title, onOff(on))
		return nil
	}
	asked := false
	if !on {
		asked, err = a.confirmOff("Turn off "+s.title+"?", "turn off the Ocluso app's "+strings.ToLower(s.title))
		if err != nil {
			return fmt.Errorf("nothing was changed: %w", err)
		}
	}
	if err := a.update(func(f *store.File) error {
		s.set(&f.Settings.Notify, on)
		return nil
	}); err != nil {
		return err
	}
	result := "notify " + s.id + " " + onOff(!on) + " -> " + onOff(on)
	if asked {
		result += " (Touch ID)"
	}
	a.auditSwitch(result)
	a.printf("%s: %s. The app %s when %s.\n", s.title, onOff(on), map[bool]string{true: "tells you", false: "no longer tells you"}[on], s.about)
	return nil
}

// auditSwitch logs a change with the programs that made it.
func (a *App) auditSwitch(result string) {
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: result, Chain: chainNames(chainFrom(os.Getppid()))})
}

// notifyFromApp carries the app's old preferences over, once:
// --from-app alerts=off,plain=on,downloads=on,projects=on. Those preferences
// may have been changed by any program, so a switch the app had off stays off
// only if the person confirms it with Touch ID, where the Mac has it.
func (a *App) notifyFromApp(list string) error {
	if err := a.loosen("changing what the Ocluso app tells you about"); err != nil {
		return err
	}
	want := map[string]bool{}
	for _, kv := range strings.Split(list, ",") {
		if strings.TrimSpace(kv) == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		s := findSwitch(strings.TrimSpace(k))
		if !ok || s == nil {
			return usagef("--from-app takes SWITCH=on|off,...; switches: %s", switchIDs())
		}
		on, err := parseOnOff(strings.TrimSpace(v))
		if err != nil {
			return err
		}
		want[s.id] = on
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	if f.Settings.Notify.FromApp {
		a.printf("The app's settings were carried over before; nothing was changed.\n")
		return nil
	}
	// Once ocluso has its own switches, they win: only mark it done.
	untouched := f.Settings.Notify == store.Notify{}
	var offs []string
	if untouched {
		for _, s := range notifySwitches {
			if on, ok := want[s.id]; ok && !on && s.def {
				offs = append(offs, s.title)
			}
		}
	}
	keepOff, asked := true, false
	if len(offs) > 0 {
		var err error
		asked, err = a.confirmOff("Keep "+strings.Join(offs, " and ")+" off, as you had them in the app?",
			"keep the Ocluso app's "+strings.ToLower(strings.Join(offs, " and "))+" off")
		if err != nil {
			keepOff = false
			a.eprintf("ocluso: %s stay on: %v\n", strings.Join(offs, " and "), err)
		}
	}
	var changed []string
	if err := a.update(func(f *store.File) error {
		n := &f.Settings.Notify
		if n.FromApp {
			return nil
		}
		if *n == (store.Notify{}) {
			for _, s := range notifySwitches {
				on, ok := want[s.id]
				if !ok || on == s.get(n) || !on && !keepOff {
					continue
				}
				changed = append(changed, s.id+" "+onOff(!on)+" -> "+onOff(on))
				s.set(n, on)
			}
		}
		n.FromApp = true
		return nil
	}); err != nil {
		return err
	}
	for _, c := range changed {
		r := "notify " + c + " (from the app's old preferences)"
		if asked && strings.HasSuffix(c, "-> off") {
			r += " (Touch ID)"
		}
		a.auditSwitch(r)
	}
	a.printf("Carried over the app's settings: %s.\n", firstNonEmpty(strings.Join(changed, ", "), "all at their defaults"))
	return nil
}

// switchState is one switch in `ocluso notify --json`.
type switchState struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	About   string `json:"about"`
	On      bool   `json:"on"`
	Default bool   `json:"default"`
	// Warn: off, and either on by default or turned off since. The app
	// shows it until the switch is on again.
	Warn bool `json:"warn,omitempty"`
	// When it was turned off and what did it, from the log. Unrecorded: the
	// log has no such change, so something changed ocluso's file itself.
	OffAt      *time.Time `json:"off_at,omitempty"`
	OffBy      string     `json:"off_by,omitempty"`
	OffChain   []string   `json:"off_chain,omitempty"`
	OffActor   string     `json:"off_actor,omitempty"`
	Unrecorded bool       `json:"unrecorded,omitempty"`
}

func (a *App) showNotify(asJSON bool) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	n := f.Settings.Notify
	states := make([]switchState, len(notifySwitches))
	var off []int
	for i, s := range notifySwitches {
		states[i] = switchState{ID: s.id, Title: s.title, About: s.about, On: s.get(&n), Default: s.def}
		if !states[i].On {
			off = append(off, i)
		}
	}
	if len(off) > 0 {
		last := map[string]audit.Entry{} // the newest change of each switch
		_ = audit.Each(func(e audit.Entry) {
			if e.Event != "edit" || !strings.HasPrefix(e.Result, "notify ") {
				return
			}
			if id, _, ok := strings.Cut(strings.TrimPrefix(e.Result, "notify "), " "); ok {
				last[id] = e
			}
		})
		for _, i := range off {
			st := &states[i]
			e, ok := last[st.ID]
			switch {
			case ok && strings.Contains(e.Result, "-> off"):
				t := e.Time
				st.Warn, st.OffAt, st.OffChain, st.OffActor = true, &t, e.Chain, e.Actor
				st.OffBy = offBy(e)
			case st.Default:
				st.Warn, st.Unrecorded = true, true
			}
		}
	}
	if asJSON {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"switches": states, "from_app": n.FromApp, "touch_id": notifyCanAsk()})
	}
	for _, st := range states {
		a.printf("  %-22s %-3s  %s\n", st.Title, onOff(st.On), st.About)
		switch {
		case st.Unrecorded:
			a.printf("  %-22s      ! off, but the log has no record of who turned it off\n", "")
		case st.Warn:
			a.printf("  %-22s      ! turned off %s, %s\n", "", st.OffAt.Local().Format("2 Jan 15:04"), st.OffBy)
		}
	}
	a.printf("\nChange one: ocluso notify SWITCH on|off   (%s)\n", switchIDs())
	return nil
}

// offBy says in words what turned a switch off.
func offBy(e audit.Entry) string {
	if e.Actor != "" && e.Actor != "human" {
		return "by " + e.Actor
	}
	how := "with ocluso"
	switch {
	case strings.Contains(e.Result, "from the app's old preferences"):
		how = "carried over from the app's old preferences"
	case slices.Contains(e.Chain, "Ocluso"):
		how = "in the Ocluso app"
	default:
		for i := len(e.Chain) - 1; i >= 0; i-- { // the outermost program: Terminal, iTerm2, Code
			if c := e.Chain[i]; c != "launchd" && c != "" {
				how = "with ocluso in " + c
				break
			}
		}
	}
	if strings.Contains(e.Result, "(Touch ID)") {
		how += ", approved with Touch ID"
	}
	return how
}

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
	"github.com/DeeAjayi/ocluso/internal/unlock"
)

// Levels: one choice per key, how careful ocluso is with it, instead of a
// pile of flags. The flags stay and map onto them:
//
//	Standard          shims hand it to the commands it is for
//	Ask               --touch-id, --every, protect: Touch ID before use
//	Never handed out  --stand-in, --short-lived, an SSH key, an AWS login
//	Vault             the installed broker holds it, under its own user
//
// A key is at the highest of its own choice (Token.Level), the floor for all
// keys (Settings.Floor) and what its settings give. Where no mechanism gives
// the level, the key falls back to Ask: ocluso asks for Touch ID before it
// hands the key out, wherever that is (unlockTokens), and `ocluso level` says
// why. Anyone may raise a level; lowering one is for people, takes Touch ID
// from Ask up, and is logged.

func rank(level string) int { return store.LevelRank(level) }

var (
	rankAsk    = rank(store.LevelAsk)
	rankNever  = rank(store.LevelNever)
	rankSealed = rank(store.LevelSealed)
	rankVault  = rank(store.LevelVault)
)

// keyMech is the level t's own settings give, and how, in words.
func keyMech(t *store.Token) (level, how string) {
	switch {
	case t.Store == brokerStore:
		return store.LevelVault, "the broker holds it under its own macOS user; programs only get what it does with the key"
	case t.Store == holderStore:
		return store.LevelSealed, "the key holder in Ocluso.app keeps it, where other programs can't read it; programs only get what it does with the key"
	case t.SSH():
		return store.LevelNever, "ocluso signs for ssh; the key never leaves it"
	case t.StandIn:
		return store.LevelNever, "programs get a stand-in, never the key"
	case t.ShortLived && t.Provider == "aws":
		return store.LevelNever, "programs get an AWS key that ends within the hour"
	case t.ShortLived:
		return store.LevelNever, "programs get a key made from it that ends within the hour"
	case strings.HasPrefix(t.Login, "aws:"):
		return store.LevelNever, "AWS tools get a key that ends within the hour"
	case isTouch(t):
		return store.LevelAsk, "Touch ID before each use; the value is sealed in this Mac's keychain"
	}
	return store.LevelStandard, ""
}

// keyLevel is the level t is at, and what puts it there: key (its own
// choice), floor, settings (its flags) or default.
func keyLevel(f *store.File, t *store.Token) (level, by string) {
	level, by = store.LevelStandard, "default"
	if t.Level != "" {
		level, by = t.Level, "key"
	}
	if rank(f.Settings.Floor) > rank(level) {
		level, by = f.Settings.Floor, "floor"
	}
	if m, _ := keyMech(t); rank(m) > rank(level) {
		level, by = m, "settings"
	}
	return level, by
}

// levelAsks reports whether ocluso must ask for Touch ID before it hands t
// out: its level is Ask or more, and nothing in its settings gives that.
func levelAsks(f *store.File, t *store.Token) bool {
	if f == nil || t == nil {
		return false
	}
	level, _ := keyLevel(f, t)
	m, _ := keyMech(t)
	return rank(level) >= rankAsk && rank(m) < rankAsk
}

// levelEvery is how long one approval of such a key lasts: what --every
// says, else 0, at every use.
func levelEvery(ts timedSettings, t *store.Token) time.Duration {
	e, ok := ts.Keys[t.Name]
	if !ok {
		return 0
	}
	d, err := unlock.ParseEvery(e)
	if err != nil {
		return unlock.Min
	}
	return d
}

// groupLabel names what g opens, for the prompt's hooks and the log.
func groupLabel(g *timedGroup) string {
	if g.level {
		return g.place
	}
	return "the keys in " + g.place
}

// groupReason completes the system's sentence "ocluso-touch-id is trying to …".
func (a *App) groupReason(g *timedGroup, touches []string, q *touchid.Ask) string {
	if !g.level {
		return a.timedReason(g, touches, g.every)
	}
	who := "this terminal"
	if a.Agent {
		who = "the AI agent " + printable(a.AgentName)
	} else if !a.stdinTTY() {
		who = "this program"
	}
	return fmt.Sprintf("give %s to %s, to run “%s”. Its level asks first.\n\nTo stop asking: ocluso edit %s --level standard", g.place, who, q.Command, g.place)
}

// notThroughBroker is the answer for a key that asks first, when the broker
// wants it: nobody can be asked there.
func notThroughBroker(f *store.File, t *store.Token) error {
	level, _ := keyLevel(f, t)
	return keyring.ErrNotRead{Store: "Touch ID", Why: fmt.Sprintf("%s is at level %s, so it asks for Touch ID before use, which works only for the command itself, not through the broker", t.Name, store.LevelTitle(level))}
}

// touchHere says why this computer can't ask for Touch ID, or nil.
func touchHere() error {
	_, err := touchid.Helper()
	return err
}

// sealable reports whether t's value could be moved behind Touch ID.
func sealable(t *store.Token) bool {
	return !isTouch(t) && t.From == "" && t.AWSProfile == "" && t.RealStore() != keyring.OnePasswordName &&
		t.KeyFile == nil && t.Kube == nil && t.Login == "" && !t.Incomplete()
}

// --- what a key could reach -------------------------------------------------

type levelGap struct {
	Level string `json:"level"`
	Why   string `json:"why"`
}

type brokerState struct {
	installed bool
	holds     map[string]bool // names in the installed broker's policy
	// raw: for keys in the app's holder, the tools that may have the key
	// itself. Empty if the holder doesn't answer.
	raw map[string][]string
}

func readBrokerState(f *store.File) brokerState {
	s := brokerState{holds: map[string]bool{}}
	if fi, err := os.Lstat(broker.SystemSocket); err == nil && fi.Mode()&os.ModeSocket != 0 {
		s.installed = true
		if p, err := broker.Load(broker.SystemPolicy); err == nil {
			for n := range p.Tokens {
				s.holds[n] = true
			}
		}
	}
	if slices.ContainsFunc(f.Tokens, func(t *store.Token) bool { return t.Store == holderStore }) {
		s.raw, _ = heldRaw()
	}
	return s
}

// canAsk says how t can be at Ask, or why not.
func canAsk(t *store.Token) (ok bool, how string) {
	switch m, mhow := keyMech(t); {
	case rank(m) >= rankAsk && isTouch(t):
		return true, mhow
	case touchHere() != nil:
		return false, touchHere().Error()
	case sealable(t):
		return true, "Touch ID before each use; the value is sealed in this Mac's keychain"
	case t.From != "":
		return true, "Touch ID before ocluso hands it out; the value stays in " + storeLabel(t.Store) + ", which ocluso can't seal"
	}
	return true, "Touch ID before ocluso hands it out"
}

// canNever says how t can be at Never handed out, or why not.
func canNever(f *store.File, t *store.Token) (ok bool, how string) {
	if m, mhow := keyMech(t); rank(m) >= rankNever {
		return true, mhow
	}
	if t.Provider == "aws" && t.AWSProfile == "" {
		return true, "programs get an AWS key that ends within the hour (--short-lived)"
	}
	why := standInProblem(t)
	if why == "" {
		probe := *t
		probe.StandIn = true
		if err := checkStandIn(f, &probe); err != nil {
			why = err.Error()
		}
	}
	if why == "" {
		return true, "programs get a stand-in, never the key (--stand-in)"
	}
	return false, "no stand-in or 1-hour key: " + why
}

// canSeal says how t can be at Sealed, or why not: the key holder takes
// tokens and SSH keys.
func canSeal(t *store.Token) (ok bool, how string) {
	why := sealProblem(t)
	switch {
	case t.Store == holderStore:
		return true, "the key holder keeps it"
	case why != "":
		return false, why
	case !holderOn():
		return false, "the key holder isn't on: turn it on in Ocluso → Settings → Access, then: ocluso holder move " + t.Name
	case t.SSH():
		return true, "move it into the key holder: ocluso holder move " + t.Name
	}
	return true, "move it into the key holder: ocluso holder move " + t.Name + " --host HOST"
}

// sealProblem says why the key holder can't take t, whether it is on or not,
// or "".
func sealProblem(t *store.Token) string {
	switch {
	case t.Login != "" || t.ShortLived || t.AWSProfile != "" || t.Kube != nil:
		return "the key holder can't use logins or keys that make short-lived ones"
	case t.From != "":
		return "ocluso has only a reference to it in " + storeLabel(t.Store) + "; the key holder needs the key itself"
	case t.KeyFile != nil && !t.SSH():
		return "the key holder doesn't hold key files other than SSH keys"
	}
	return ""
}

// holderOn says whether the key holder's socket is there.
func holderOn() bool {
	fi, err := os.Lstat(holderSocket())
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

// canVault says why t can't be at Vault; the broker holds no key that ocluso
// also keeps here.
func canVault(t *store.Token, bs brokerState) string {
	switch {
	case t.Login != "" || t.ShortLived || t.AWSProfile != "":
		return "the broker can't use logins or keys that make short-lived ones"
	case t.KeyFile != nil || t.Kube != nil:
		return "the broker doesn't hold key files or Kubernetes logins"
	case !bs.installed:
		return "the broker isn't installed on this Mac; it is a preview (docs/BROKER.md)"
	case bs.holds[t.Name]:
		return "the broker has it, but a copy is still kept here. Once the broker works for it: ocluso remove " + t.Name
	}
	return "the installed broker's policy doesn't name it"
}

type levelKey struct {
	Name     string     `json:"name"`
	Level    string     `json:"level"` // the level it is at
	Title    string     `json:"title"`
	SetBy    string     `json:"set_by"`           // key | floor | settings | default | broker
	Chosen   string     `json:"chosen,omitempty"` // its own choice, if it made one
	Enforced string     `json:"enforced"`         // what ocluso really does: a level, or "refused"
	How      string     `json:"how"`
	Falls    bool       `json:"falls_back,omitempty"` // Enforced is less than Level
	Why      string     `json:"why,omitempty"`        // why it falls back
	Tools    []string   `json:"tools,omitempty"`
	Reach    string     `json:"reach"` // the highest level it could have
	ReachHow string     `json:"reach_how,omitempty"`
	WhyNot   []levelGap `json:"why_not,omitempty"` // for each level above Reach
	Lowering string     `json:"lowering"`          // what lowering it takes: touch-id | person | nothing (at Standard)
	Raising  string     `json:"raising,omitempty"` // what raising it would change
	Weaker   string     `json:"weaker,omitempty"`  // what makes it weaker than its level promises (ocluso broker raw, holder policy --raw)
	Raw      []string   `json:"raw,omitempty"`     // at Sealed: the tools that get the key itself, with Touch ID each time
	// LockedOnly: agents get it only while locked down, and what that holds against.
	LockedOnly string `json:"locked_only,omitempty"`
}

func (a *App) describeLevel(f *store.File, t *store.Token, bs brokerState) levelKey {
	level, by := keyLevel(f, t)
	m, mhow := keyMech(t)
	k := levelKey{Name: t.Name, Level: level, Title: store.LevelTitle(level), SetBy: by, Chosen: t.Level, Tools: t.Commands, Enforced: m, How: mhow, LockedOnly: lockdownOnlyNote(t, level)}
	if k.How == "" {
		k.How = "shims hand it to the commands it is for; output is masked"
	}
	okAsk, askHow := canAsk(t)
	okNever, neverHow := canNever(f, t)
	vaultWhy := canVault(t, bs)
	okSeal, sealHow := canSeal(t)
	if rank(level) > rank(m) { // the level asks more than the settings give
		k.Falls = rank(level) > rankAsk
		switch {
		case rank(m) >= rankAsk:
		case !okAsk:
			k.Enforced, k.How = "refused", "refused wherever it is asked for: its level needs Touch ID, and "+lowerFirst(askHow)
		default:
			k.Enforced, k.How = store.LevelAsk, "Touch ID before ocluso hands it out"
		}
		switch {
		case !k.Falls:
		case rank(level) == rankNever:
			k.Why = neverHow
		case rank(level) == rankSealed:
			k.Why = sealHow
		default:
			k.Why = vaultWhy
		}
		if k.Falls && k.Enforced == store.LevelAsk && rank(level) == rankNever && okNever {
			k.Why = "it can have one: ocluso edit " + t.Name + " --level never-handed-out"
		}
	}
	k.Reach, k.ReachHow = store.LevelStandard, ""
	if okAsk {
		k.Reach, k.ReachHow = store.LevelAsk, askHow
	} else {
		k.WhyNot = append(k.WhyNot, levelGap{store.LevelAsk, askHow})
	}
	if okNever {
		k.Reach, k.ReachHow = store.LevelNever, neverHow
	} else {
		k.WhyNot = append(k.WhyNot, levelGap{store.LevelNever, strings.TrimPrefix(neverHow, "no stand-in or 1-hour key: ")})
	}
	if okSeal {
		k.Reach, k.ReachHow = store.LevelSealed, sealHow
	} else {
		k.WhyNot = append(k.WhyNot, levelGap{store.LevelSealed, sealHow})
	}
	if rank(m) >= rankVault {
		k.Reach, k.ReachHow = store.LevelVault, mhow
	}
	if t.VaultRaw && rank(level) >= rankVault && t.Store != brokerStore {
		k.Weaker = "tools that need the key itself get it from this Mac's keychain, with Touch ID (ocluso broker raw " + t.Name + " off)"
	}
	if raw := bs.raw[t.Name]; len(raw) > 0 && t.Store == holderStore {
		k.Raw = raw
		k.Weaker = strings.Join(raw, ", ") + " can have the key itself, with Touch ID each time (ocluso holder policy " + t.Name + " --no-raw)"
	}
	k.WhyNot = append(k.WhyNot, levelGap{store.LevelVault, vaultWhy})
	var above []levelGap // only what is above the reach matters
	for _, g := range k.WhyNot {
		if rank(g.Level) > rank(k.Reach) {
			above = append(above, g)
		}
	}
	k.WhyNot = above
	switch {
	case rank(level) >= rankAsk:
		k.Lowering = "touch-id"
	case rank(level) > rank(f.Settings.Floor):
		k.Lowering = "person"
	default:
		k.Lowering = "nothing"
	}
	if rank(level) < rankAsk && okAsk && sealable(t) {
		k.Raising = "at Ask its value is sealed in this Mac's keychain, so commands that run while you are away can't use it"
	}
	return k
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// --- ocluso level -------------------------------------------------------------

var levelSpecs = []spec{{"floor", "", kString}, {"json", "", kBool}}

var levelMeans = map[string][2]string{ // what it stops, what it costs
	store.LevelStandard: {"keys in plain files and in every process's environment, leaks in output, naive reads by agents", "nothing; works with every tool"},
	store.LevelAsk:      {"silent reads: nobody gets the key without your finger", "a touch per use, or per window (15 min to 8 h, ends when the screen locks)"},
	store.LevelNever:    {"an approved command sending the key anywhere; the key in a command's environment", "only for providers and tools that have a stand-in or a 1-hour key; others fall back to Ask"},
	store.LevelSealed:   {"everything above, plus reading the keychain: the key holder in the app keeps it, as you", "turn the key holder on in the app; tools that need the raw key can't use it, unless you name them (weaker)"},
	store.LevelVault:    {"everything above, plus reading memory, changing ocluso's files, editing the log", "the broker, installed with your admin password; tools that need the raw key can't use it"},
}

func (a *App) cmdLevel(in []string) error {
	p, err := parse(in, levelSpecs, false)
	if err != nil {
		return err
	}
	if p.has("floor") {
		if len(p.pos) > 0 || p.has("json") {
			return usagef("--floor goes alone: ocluso level --floor ask")
		}
		return a.setFloor(p.str("floor"))
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	toks := f.Tokens
	if len(p.pos) > 0 {
		toks = nil
		for _, n := range p.pos {
			t := f.Get(n)
			if t == nil {
				return noToken(f, n)
			}
			toks = append(toks, t)
		}
	}
	bs := readBrokerState(f)
	keys := []levelKey{}
	for _, t := range toks {
		keys = append(keys, a.describeLevel(f, t, bs))
	}
	var held []string // only the broker has them
	if len(p.pos) == 0 {
		for n := range bs.holds {
			if f.Get(n) == nil {
				held = append(held, n)
			}
		}
		sort.Strings(held)
	}
	for _, n := range held {
		keys = append(keys, levelKey{Name: n, Level: store.LevelVault, Title: store.LevelTitle(store.LevelVault), SetBy: "broker", Enforced: store.LevelVault,
			How: "the broker holds it under its own macOS user; programs only get what it does with the key", Reach: store.LevelVault, Lowering: "person"})
	}
	floor := firstNonEmpty(f.Settings.Floor, store.LevelStandard)
	if p.has("json") {
		type lv struct {
			ID    string `json:"id"`
			Title string `json:"title"`
			Stops string `json:"stops"`
			Costs string `json:"costs"`
		}
		levels := []lv{}
		for _, l := range store.Levels {
			levels = append(levels, lv{l, store.LevelTitle(l), levelMeans[l][0], levelMeans[l][1]})
		}
		_, touchErr := touchid.Helper()
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"floor": floor, "levels": levels, "keys": keys,
			"touch_id": touchErr == nil, "broker_installed": bs.installed})
	}
	a.printf("Every key is at least %s. Change that: ocluso level --floor LEVEL\n\n", store.LevelTitle(floor))
	if len(keys) == 0 {
		a.printf("No keys yet. Add one: ocluso add NAME\n")
		return nil
	}
	wide := 12
	for _, k := range keys {
		wide = max(wide, min(len(k.Name), 32))
	}
	a.printf("  %-*s  %-17s %-17s %s\n", wide, "KEY", "LEVEL", "COULD BE", "HOW")
	for _, k := range keys {
		title := k.Title
		if k.Enforced == "refused" {
			title += "!"
		} else if k.Falls {
			title += "*"
		}
		a.printf("  %-*s  %-17s %-17s %s\n", wide, k.Name, title, store.LevelTitle(k.Reach), k.How)
		if k.Falls && k.Enforced == store.LevelAsk {
			tools := "programs"
			if len(k.Tools) > 0 {
				tools = strings.Join(k.Tools, ", ")
			}
			a.printf("  %-*s  * %s get it after Touch ID instead: %s\n", wide, "", tools, k.Why)
		} else if k.Falls && k.Enforced != "refused" {
			a.printf("  %-*s  * %s instead: %s\n", wide, "", store.LevelTitle(k.Enforced), k.Why)
		}
		if k.Weaker != "" {
			a.printf("  %-*s    weaker: %s\n", wide, "", k.Weaker)
		}
		for _, g := range k.WhyNot {
			if rank(g.Level) > rank(k.Level) && rank(g.Level) <= rankNever {
				a.printf("  %-*s    not %s: %s\n", wide, "", store.LevelTitle(g.Level), g.Why)
			}
		}
	}
	a.printf("\nRaise one: ocluso edit NAME --level ask. All the reasons, and Vault: ocluso level --json\n")
	return nil
}

// setFloor is `ocluso level --floor X`.
func (a *App) setFloor(want string) error {
	to, err := store.ParseLevel(want)
	if err != nil {
		return usagef("%v", err)
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	from := firstNonEmpty(f.Settings.Floor, store.LevelStandard)
	if rank(to) == rank(from) {
		a.printf("Every key is at least %s already.\n", store.LevelTitle(to))
		return nil
	}
	if rank(to) < rank(from) {
		if err := a.loosen("lowering the floor for all keys"); err != nil {
			return err
		}
		if rank(from) >= rankAsk {
			if err := a.confirmLower("every key", from, to); err != nil {
				return err
			}
		}
	} else if rank(to) >= rankAsk {
		if err := touchHere(); err != nil {
			return fmt.Errorf("nothing was changed: at %s a key that has no stand-in asks for Touch ID, and %s", store.LevelTitle(to), lowerFirst(err.Error()))
		}
	}
	asking := 0
	if err := a.update(func(f *store.File) error {
		f.Settings.Floor = to
		if to == store.LevelStandard {
			f.Settings.Floor = ""
		}
		for _, t := range f.Tokens {
			if levelAsks(f, t) {
				asking++
			}
		}
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "floor " + from + " -> " + to})
	a.printf("Every key is now at least %s. Keys keep their own level if it is higher.\n", store.LevelTitle(to))
	if asking > 0 {
		if asking == 1 {
			a.printf("1 key asks for Touch ID before ocluso hands it out. Commands that run while you are away can't use it. Which one: ocluso level\n")
		} else {
			a.printf("%d keys ask for Touch ID before ocluso hands them out. Commands that run while you are away can't use them. Which ones: ocluso level\n", asking)
		}
	}
	return nil
}

// confirmLower has the person approve a lower level with Touch ID.
func (a *App) confirmLower(what, from, to string) error {
	if a.alreadyAsked() {
		return nil
	}
	b, err := a.touch()
	if err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	q := &touchid.Ask{Who: a.askerName(), Title: fmt.Sprintf("Lower %s from %s to %s?", what, store.LevelTitle(from), store.LevelTitle(to))}
	reason := fmt.Sprintf("lower %s from %s to %s", what, store.LevelTitle(from), store.LevelTitle(to))
	if _, _, _, err := b.OpenAll(nil, what, reason, q); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	return nil
}

// --- ocluso edit NAME --level X ------------------------------------------------

// hasLevel reports whether the command line has --level.
func hasLevel(in []string) bool {
	for _, w := range in {
		if w == "--" {
			return false
		}
		if w == "--level" || strings.HasPrefix(w, "--level=") {
			return true
		}
	}
	return false
}

func (a *App) editLevel(p *args) error {
	if len(p.pos) != 1 {
		return usagef("usage: ocluso edit NAME --level standard|ask|never-handed-out|sealed|vault")
	}
	for o := range p.set {
		if o != "level" {
			return usagef("--level goes alone; change --%s with another ocluso edit", o)
		}
	}
	want, err := store.ParseLevel(p.str("level"))
	if err != nil {
		return usagef("%v", err)
	}
	name := p.pos[0]
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(name)
	if t == nil {
		return noToken(f, name)
	}
	if rank(want) < rank(f.Settings.Floor) {
		return fmt.Errorf("every key is at least %s, so %s can't be %s. Lower that first: ocluso level --floor %s",
			store.LevelTitle(f.Settings.Floor), name, store.LevelTitle(want), want)
	}
	before, _ := keyLevel(f, t)
	if rank(want) < rank(before) {
		return a.lowerLevel(f, t, before, want)
	}
	return a.raiseLevel(f, t, before, want)
}

// lowerLevel takes away what gives t more than want, after the person said so.
func (a *App) lowerLevel(f *store.File, t *store.Token, before, want string) error {
	name := t.Name
	// Opening a sealed key asks by itself: then that is the one question.
	if err := a.loosenAsks("lowering a key's level", rank(want) < rankAsk && isTouch(t)); err != nil {
		return err
	}
	m, _ := keyMech(t)
	switch {
	case rank(m) >= rankNever && rank(want) < rankNever && t.SSH():
		return fmt.Errorf("%s is an SSH key: ocluso signs for ssh and never hands it out, so it can't be lower than Never handed out", name)
	case rank(m) >= rankNever && rank(want) < rankNever && strings.HasPrefix(t.Login, "aws:"):
		return fmt.Errorf("%s is an AWS login: AWS tools only ever get keys that end within the hour, so it can't be lower than Never handed out", name)
	case rank(want) < rankNever && t.BaseURL != "":
		return fmt.Errorf("%s is a key for your company's gateway, which programs only reach through a stand-in, so it can't be lower than Never handed out", name)
	}
	unseal := rank(want) < rankAsk && isTouch(t)
	if !unseal && rank(before) >= rankAsk { // opening the sealed value asks by itself
		if err := a.confirmLower(name, before, want); err != nil {
			return err
		}
	}
	if unseal {
		a.printf("Touch ID or your password, to take %s out of its seal.\n", name)
		if err := a.cmdMigrate([]string{"--to", "keychain", name}); err != nil {
			return err
		}
		if err := setKeyEvery(name, ""); err != nil {
			return err
		}
	}
	if err := a.update(func(f *store.File) error {
		x := f.Get(name)
		if x == nil {
			return noToken(f, name)
		}
		x.Level = want
		if want == store.LevelStandard {
			x.Level = ""
		}
		if rank(want) < rankNever {
			x.StandIn = false
			if x.ShortLived {
				x.ShortLived, x.ShortPolicies = false, nil
				if o := shortPartner(f, x); o != nil {
					o.ShortLived = false
				}
			}
		}
		t = x
		a.syncShims(f)
		return nil
	}); err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	after, _ := keyLevel(f, t)
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{name}, Command: cmdline(), Result: "level " + before + " -> " + after})
	a.printf("%s is at %s now (was %s).\n", name, store.LevelTitle(after), store.LevelTitle(before))
	if after != want {
		a.printf("  Not %s: every key is at least %s.\n", store.LevelTitle(want), store.LevelTitle(after))
	}
	return nil
}

// raiseLevel gives t what it takes to be at want. Anyone may.
func (a *App) raiseLevel(f *store.File, t *store.Token, before, want string) error {
	name := t.Name
	if rank(want) == rank(before) && t.Level == want {
		a.printf("%s is at %s already.\n", name, store.LevelTitle(want))
		return nil
	}
	m, _ := keyMech(t)
	standIn, short := false, false
	if rank(want) >= rankNever && rank(m) < rankNever {
		probe := *t
		probe.StandIn = true
		switch {
		case standInProblem(t) == "" && checkStandIn(f, &probe) == nil:
			standIn, m = true, store.LevelNever
		case t.Provider == "aws" && t.AWSProfile == "": // what checkShort allows
			short, m = true, store.LevelNever
		}
	}
	seal := false
	if rank(want) >= rankAsk && rank(m) < rankAsk { // it falls back to Ask
		if err := touchHere(); err != nil {
			return fmt.Errorf("nothing was changed: at %s, %s would ask for Touch ID before use, and %s", store.LevelTitle(want), name, lowerFirst(err.Error()))
		}
		seal = !a.Agent && sealable(t)
	}
	if seal {
		if err := a.cmdEdit([]string{name, "--touch-id"}); err != nil {
			return err
		}
	}
	if err := a.update(func(f *store.File) error {
		x := f.Get(name)
		if x == nil {
			return noToken(f, name)
		}
		x.Level = want
		x.StandIn = x.StandIn || standIn
		if short {
			x.ShortLived = true
			if o := awsOther(f, x); o != nil {
				o.ShortLived = true
			}
		}
		t = x
		a.syncShims(f)
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Tokens: []string{name}, Command: cmdline(), Result: "level " + before + " -> " + want})
	f2, err := a.load()
	if err != nil {
		return err
	}
	k := a.describeLevel(f2, f2.Get(name), readBrokerState(f2))
	a.printf("%s is at %s now: %s.\n", name, store.LevelTitle(want), k.How)
	switch {
	case standIn:
		a.printf("  Programs get a stand-in from now on. If one can't use it: ocluso edit %s --level ask\n", name)
	case short:
		a.printf("  Commands get a key that ends within the hour from now on; this one can't be used with IAM by them.\n")
	}
	if k.Falls {
		a.printf("  It falls back to Ask, because %s\n", lowerFirst(strings.TrimSuffix(k.Why, ".")))
	}
	if !seal && k.Enforced == store.LevelAsk && sealable(t) && !isTouch(t) {
		a.printf("  Its value can still be read from the keychain without asking. To seal it, the person runs: ocluso edit %s --touch-id\n", name)
	}
	return nil
}

// lowerByFlags checks an edit whose flags would take t lower (--no-touch-id,
// --no-stand-in, --no-short-lived). It returns the levels before and after,
// both "" if the level stays.
func (a *App) lowerByFlags(f *store.File, t *store.Token, p *args) (before, after string, err error) {
	probe := *t
	switch {
	case p.has("no-touch-id"):
		probe.Store = ""
	case p.has("touch-id"):
		probe.Store = touchid.StoreName
	}
	if p.has("no-stand-in") {
		probe.StandIn = false
	} else if p.has("stand-in") {
		probe.StandIn = true
	}
	if p.has("no-short-lived") {
		probe.ShortLived = false
	} else if p.has("short-lived") {
		probe.ShortLived = true
	}
	before, _ = keyLevel(f, t)
	after, _ = keyLevel(f, &probe)
	if rank(after) >= rank(before) {
		return "", "", nil
	}
	// Taking a key out of its seal opens it, which asks already.
	if rank(before) >= rankAsk && !(p.has("no-touch-id") && isTouch(t) && rank(after) < rankAsk) {
		if err := a.confirmLower(t.Name, before, after); err != nil {
			return "", "", err
		}
	}
	return before, after, nil
}

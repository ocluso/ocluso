package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
	"github.com/DeeAjayi/ocluso/internal/unlock"
)

// Timed access: in a folder the user chose, every key asks for Touch ID, once
// for a while ("ask every hour"), and a Touch ID key can do the same on its
// own. The approval belongs to whoever asked (one terminal, or one AI agent's
// conversation) and ends early when the screen locks, the Mac sleeps, or
// someone runs `ocluso lock`. See package unlock.
//
// The settings are the user's own and stay on this Mac, in a file of their
// own: an older ocluso that rewrites tokens.json can't drop them, and no
// repository can turn them off.

func timedFile() string    { return filepath.Join(config.Dir(), "timed.json") }
func unlockSocket() string { return filepath.Join(config.Dir(), "unlock.sock") }

type timedSettings struct {
	Folders map[string]string `json:"folders,omitempty"` // folder -> how long one approval lasts
	Keys    map[string]string `json:"keys,omitempty"`    // Touch ID key -> the same
	// Folders where AI agents ask at every use, and the same for scratch
	// folders (askeach.go).
	AgentsEach    []string `json:"agents_each,omitempty"`
	AgentsScratch bool     `json:"agents_scratch,omitempty"`
}

func readTimed() (timedSettings, error) {
	var s timedSettings
	b, err := os.ReadFile(timedFile())
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err != nil {
		// Unreadable: ask at every use rather than not at all.
		return s, fmt.Errorf("can't read %s (%v); fix or delete it", tilde(timedFile()), err)
	}
	return s, nil
}

func writeTimed(s timedSettings) error {
	if err := config.EnsureDir(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := timedFile() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, timedFile())
}

// timedState is what this process knows: the keys it may read, and the
// approvals that were declined, so that nobody is asked twice for one command.
// The MCP server lives long and runs several commands at once, so nothing here
// is believed for more than timedTrust: then the holder is asked again.
type timedState struct {
	mu       sync.Mutex
	ok       map[string]time.Time // folder + key -> when it was allowed
	declined map[string]declined  // scope
	// What the log says of a use that nobody was asked about (earlier.go).
	passed map[string]passed // asker + key -> the earlier yes that let it through
	asked  map[string]bool   // asker + key -> somebody was asked for this command
}

type declined struct {
	err error
	at  time.Time
}

const timedTrust = 2 * time.Second

// askerID names the process a acts for, "" if it acts for itself: then the
// holder finds out by itself who it is.
func (a *App) askerID() string {
	if a.asker == nil {
		return ""
	}
	id, _ := a.asker()
	return id
}

// stateKey is where a's approvals are remembered: never shared between the
// callers of one SSH agent.
func (a *App) stateKey(what string) string { return what + "\x00" + a.askerID() }

// holderScope is scope as the holder knows it. The holder sees only this
// process, so what it does for another is kept apart from the rest.
func (a *App) holderScope(scope string) string {
	if id := a.askerID(); id != "" {
		return scope + "\x1f" + id
	}
	return scope
}

func (s *timedState) allowed(dir, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.ok[dir+"\x00"+name]
	return ok && time.Since(at) < timedTrust
}

func (s *timedState) allow(dir, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ok == nil {
		s.ok = map[string]time.Time{}
	}
	s.ok[dir+"\x00"+name] = time.Now()
}

// refused is the last "no" for scope, if this command just got one.
func (s *timedState) refused(scope string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d, ok := s.declined[scope]; ok && time.Since(d.at) < 5*time.Second {
		return d.err
	}
	return nil
}

func (s *timedState) refuse(scope string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.declined == nil {
		s.declined = map[string]declined{}
	}
	s.declined[scope] = declined{err, time.Now()}
}

// timedScope says where t's approval comes from when it is used in dir: a
// folder of the user's, or the key itself. "" when it needs none. each: a
// Touch ID key asks at every use, whatever its own setting says.
func timedScope(ts timedSettings, t *store.Token, dir string, each bool) (scope string, every time.Duration, place string) {
	best := ""
	for _, d := range []string{physical(dir), repoRoot(dir)} {
		for f := range ts.Folders {
			if (d == f || strings.HasPrefix(d, f+string(filepath.Separator))) && len(f) > len(best) {
				best = f
			}
		}
	}
	if best != "" {
		every, err := unlock.ParseEvery(ts.Folders[best])
		if err != nil {
			every = unlock.Min // a damaged setting asks often rather than never
		}
		return "dir:" + best, every, tilde(best)
	}
	if e, ok := ts.Keys[t.Name]; ok && isTouch(t) && !each {
		every, err := unlock.ParseEvery(e)
		if err != nil {
			every = unlock.Min
		}
		return "key:" + t.Name, every, t.Name
	}
	return "", 0, ""
}

func (a *App) workDir() string {
	if a.askDir != "" {
		return a.askDir
	}
	d, _ := os.Getwd()
	return d
}

// timedGate is asked before a key is read. It asks for Touch ID if a timed
// setting covers the key and no approval of this terminal or agent is open.
func (a *App) timedGate(name string) error {
	if a.timed == nil { // an App made by a test
		return nil
	}
	if a.timed.allowed(a.stateKey(a.workDir()), name) {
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
	return a.unlockTokens(f, []*store.Token{t})
}

// unlockNames is timedGate for all the keys of one command, so that it asks
// once.
func (a *App) unlockNames(f *store.File, names []string, aliases map[string]string) error {
	var toks []*store.Token
	seen := map[string]bool{}
	add := func(n string) {
		t := f.Get(n)
		if t == nil {
			t = f.ByEnv(n)
		}
		if t != nil && !seen[t.Name] {
			seen[t.Name] = true
			toks = append(toks, t)
		}
	}
	for _, n := range names {
		add(n)
	}
	for _, n := range aliases {
		add(n)
	}
	return a.unlockTokens(f, toks)
}

type timedGroup struct {
	scope, place string
	every        time.Duration
	toks         []*store.Token
	level        bool // the key's level asks, not a folder or its own Touch ID (see levels.go)
	each         bool // an AI agent in a folder where agents ask at every use (askeach.go)
}

// unlockTokens asks once for the keys that need it here: those of a timed
// folder, Touch ID keys that ask once per window, and keys whose level asks
// before they are handed out. f has the floor.
func (a *App) unlockTokens(f *store.File, toks []*store.Token) error {
	if a.timed == nil || a.pausedWhy(f) != "" { // nobody is asked for keys that are refused anyway
		return nil
	}
	dir := a.workDir()
	var todo []*store.Token
	for _, t := range toks {
		if a.outside(t) { // asked about on its own, where it is read
			continue
		}
		if !a.timed.allowed(a.stateKey(dir), t.Name) {
			todo = append(todo, t)
			a.timed.forget(a.askerID(), passTimed, t.Name) // looked up again below
		}
	}
	if len(todo) == 0 {
		return nil
	}
	ts, err := readTimed()
	if err != nil {
		return err
	}
	groups := map[string]*timedGroup{}
	var order []string
	each := a.asksEachTime(ts, dir) // for agents it wins over windows and levels
	for _, t := range todo {
		if each != "" {
			g := groups["each:"+each]
			if g == nil {
				g = &timedGroup{scope: "each:" + each, place: each, each: true}
				groups[g.scope] = g
				order = append(order, g.scope)
			}
			g.toks = append(g.toks, t)
			continue
		}
		scope, every, place := timedScope(ts, t, dir, a.noWindows)
		level := scope == "" && levelAsks(f, t)
		if level && a.noWindows {
			return notThroughBroker(f, t)
		}
		if level {
			scope, every, place = "key:"+t.Name, levelEvery(ts, t), t.Name
		}
		if scope == "" { // it asks at every use, whatever was opened elsewhere
			if isTouch(t) {
				a.giveOpenKey(t.Name)
			}
			a.timed.allow(a.stateKey(dir), t.Name)
			continue
		}
		g := groups[scope]
		if g == nil {
			g = &timedGroup{scope: scope, place: place, every: every, level: level}
			groups[scope] = g
			order = append(order, scope)
		}
		g.toks = append(g.toks, t)
	}
	sort.Strings(order)
	for _, s := range order {
		if err := a.openGroup(groups[s]); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) openGroup(g *timedGroup) error {
	if g.each {
		return a.openEach(g)
	}
	if a.noWindows {
		return keyring.ErrNotRead{Store: "Touch ID", Why: "asks for Touch ID in " + g.place + ", which works only for the command itself, not through the broker"}
	}
	if err := a.timed.refused(a.stateKey(g.scope)); err != nil {
		return err
	}
	dir := a.stateKey(a.workDir())
	var touches, names []string
	for _, t := range g.toks {
		names = append(names, t.Name)
		if isTouch(t) {
			touches = append(touches, t.Name)
		}
	}
	sock := unlockSocket()
	var b *touchid.Backend
	if len(touches) > 0 {
		var err error
		if b, err = a.touch(); err != nil {
			return err
		}
	}
	if until, held, err := unlock.Get(sock, a.holderScope(g.scope)); err == nil {
		var missing []string
		for _, n := range touches {
			if k, ok := held[n]; ok {
				b.Give(n, k.Sum, k.Value)
			} else {
				missing = append(missing, n)
			}
		}
		if len(missing) > 0 { // opened in this window for the first time
			q := a.windowAsk(missing)
			if left := max(time.Minute, until.Sub(a.Now()).Round(time.Minute)); !q.Cut { // a cut command opens them once, outside the window
				q.Offers, q.Usual, q.Preset = []float64{left.Seconds()}, left.Seconds(), true
			}
			values, sums, lasts, err := b.OpenAll(missing, strings.Join(missing, ", "), a.timedReason(g, missing, 0), q)
			if err != nil {
				return a.timedDeclined(g, err)
			}
			if lasts > 0 { // it ends with the window, whatever was shown
				_ = unlock.Add(sock, a.holderScope(g.scope), keysOf(values, sums))
			}
		}
		for _, n := range names {
			a.timed.allow(dir, n)
		}
		if len(missing) == 0 { // nobody was asked: the approval was still open
			a.passedOn(passTimed, names, openUntil(a, g.place, until))
		}
		return nil
	}
	if a.kr != nil && a.kr.Background {
		return keyring.ErrNotRead{Store: "Touch ID", Why: "asks for Touch ID in " + g.place + ", and nobody is asked in the background"}
	}
	if b == nil {
		var err error
		if b, err = a.touch(); err != nil {
			return err
		}
	}
	q := a.windowAsk(names)
	if g.every > 0 {
		offer(q, g.every, g.every) // shorter is fine; longer takes a change of the setting
		q.Preset = true
	} else if a.askFor != "" { // a level that asks at every use, as a Touch ID key does
		offer(q, 8*time.Hour, unlock.Default)
	}
	if strings.HasPrefix(g.scope, "dir:") {
		q.Title = q.Who + " wants to use the keys in\n" + g.place
	}
	values, sums, lasts, err := b.OpenAll(touches, groupLabel(g), a.groupReason(g, touches, q), q)
	if err != nil {
		return a.timedDeclined(g, err)
	}
	for _, n := range names {
		a.timed.allow(dir, n)
	}
	if lasts == 0 { // "Just this once"
		a.audit(audit.Entry{Event: "unlock", Via: "touch-id", Tokens: names, Command: a.asked(), Result: "approved for this command only"})
		return nil
	}
	a.keepWindow(g.scope, g.place, names, lasts, keysOf(values, sums))
	return nil
}

// keepWindow has the holder remember an approval, and says so.
func (a *App) keepWindow(scope, place string, names []string, every time.Duration, held map[string]unlock.Key) {
	until := a.Now().Add(every)
	kept := a.startHolder() == nil && unlock.Put(unlockSocket(), a.holderScope(scope), until, held) == nil
	_, label := unlock.Who(os.Getpid())
	if a.asker != nil {
		_, label = a.asker()
	}
	if label == "a terminal" {
		label = "this terminal"
	}
	result := fmt.Sprintf("open in %s for %s, for %s", place, label, unlock.Spoken(every))
	if !kept {
		result = "approved for this command only: ocluso could not keep the approval"
	}
	a.audit(audit.Entry{Event: "unlock", Via: "touch-id", Tokens: names, Command: a.asked(), Result: result})
	if a.Agent || a.atTerminal() {
		if kept {
			what, they := "keys in "+place+" are", "They close"
			if strings.HasPrefix(scope, "key:") {
				what, they = place+" is", "It closes"
			}
			a.eprintf("ocluso: %s open for %s, %s. %s early when the screen locks; to close now: ocluso lock\n", what, label, until.Local().Format("until 15:04"), they)
		} else {
			a.eprintf("ocluso: approved for this command only; ocluso could not keep the approval, so it will ask again\n")
		}
	}
}

// keepOpenKey is told that the person let one key's approval last, though the
// key asks at every use. It changes no setting: after the window it asks again.
func (a *App) keepOpenKey(name, sum, value string, lasts time.Duration) {
	if a.timed == nil || a.noWindows || a.scopeTitle[name] != "" {
		return
	}
	a.keepWindow("key:"+name, name, []string{name}, lasts, map[string]unlock.Key{name: {Value: value, Sum: sum}})
}

// giveOpenKey hands on a Touch ID key that this terminal or agent may use for
// a while, or takes back what an approval that is over had given.
func (a *App) giveOpenKey(name string) {
	b, err := a.touch()
	if err != nil {
		return
	}
	if !a.noWindows {
		if until, held, err := unlock.Get(unlockSocket(), a.holderScope("key:"+name)); err == nil {
			if k, ok := held[name]; ok {
				b.Give(name, k.Sum, k.Value)
				a.passedOn(passTimed, []string{name}, openUntil(a, name, until))
				return
			}
		}
	}
	b.Take(name)
}

func (a *App) timedDeclined(g *timedGroup, err error) error {
	var no keyring.ErrNotRead
	if !errors.As(err, &no) {
		err = keyring.ErrNotRead{Store: "Touch ID", Why: "asks for Touch ID in " + g.place + ": " + err.Error()}
	}
	a.timed.refuse(a.stateKey(g.scope), err)
	return err
}

func keysOf(values, sums map[string]string) map[string]unlock.Key {
	out := map[string]unlock.Key{}
	for n, v := range values {
		out[n] = unlock.Key{Value: v, Sum: sums[n]}
	}
	return out
}

// timedReason completes the system's sentence "ocluso-touch-id is trying to …".
// every is 0 when the window is open already and only more keys are opened.
func (a *App) timedReason(g *timedGroup, touches []string, every time.Duration) string {
	who := "this terminal"
	if a.Agent {
		who = "the AI agent " + printable(a.AgentName)
	} else if !a.stdinTTY() {
		who = "this program"
	}
	cmd, _, _ := a.promptParts(100)
	if every == 0 {
		return fmt.Sprintf("open %s for %s, to run “%s”, while the keys in %s are open", strings.Join(touches, ", "), who, cmd, g.place)
	}
	what := "the keys in “" + g.place + "”"
	if strings.HasPrefix(g.scope, "key:") {
		what = g.place
	}
	return fmt.Sprintf("open %s for %s for %s, to run “%s”.\n\nOcluso asks again after that, or when the screen locks. Close them sooner: ocluso lock", what, who, unlock.Spoken(every), cmd)
}

// startHolder makes sure the process that keeps approvals is running.
func (a *App) startHolder() error {
	if c, err := net.DialTimeout("unix", unlockSocket(), time.Second); err == nil {
		c.Close()
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	return startDetached(self, "_unlock", unlockSocket())
}

// holderIdle is how long the holder stays with nothing to hold.
func holderIdle() time.Duration {
	if testEnv("OCLUSO_TEST_UNLOCK_IDLE") { // never in a release
		if d, err := time.ParseDuration(os.Getenv("OCLUSO_TEST_UNLOCK_IDLE")); err == nil {
			return d
		}
	}
	return 2 * time.Minute
}

// cmdUnlockHolder is the process that keeps approvals (`ocluso _unlock`).
func (a *App) cmdUnlockHolder() error {
	if err := config.EnsureDir(); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(config.Dir(), "unlock.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	for try := 0; syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; try++ {
		if try == 40 {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	// Without a way to see the screen lock it keeps nothing: every use asks.
	locked, stop, err := touchid.Watch()
	if err != nil {
		return err
	}
	defer stop()
	os.Remove(unlockSocket())
	old := syscall.Umask(0o077)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: unlockSocket(), Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return err
	}
	defer os.Remove(unlockSocket())
	s := unlock.NewServer()
	go func() { _ = s.Serve(l) }()
	defer l.Close()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	wall, mono := time.Now().Round(0), time.Now()
	for {
		select {
		case <-locked: // gone with everything; the next approval starts another
			s.Forget()
			return nil
		case <-tick.C:
			// The monotonic clock stands still while the Mac sleeps; the wall
			// clock doesn't. A gap between them means it slept.
			now := time.Now()
			if now.Round(0).Sub(wall)-now.Sub(mono) > 10*time.Second {
				s.Forget()
			}
			wall, mono = now.Round(0), now
			a.reapWindows(s)
			if s.Idle() > holderIdle() {
				return nil
			}
		}
	}
}

var lockSpecs = []spec{{"every", "", kString}, {"off", "", kBool}, {"list", "", kBool}, {"json", "", kBool}, {"session", "", kString}, {"agents", "", kBool}, {"scratch", "", kBool}}

// cmdLock: close what is open, show it, or choose folders that ask.
func (a *App) cmdLock(in []string) error {
	p, err := parse(in, lockSpecs, false)
	if err != nil {
		return err
	}
	if p.has("agents") || p.has("scratch") {
		return a.lockAgents(p)
	}
	if len(p.pos) > 1 {
		return usagef("usage: ocluso lock [FOLDER] [--every 1h | --off]")
	}
	if p.has("session") {
		if len(p.pos) > 0 || p.has("every") || p.has("off") || p.has("list") || p.has("json") {
			return usagef("--session goes alone: ocluso lock --session ID")
		}
		return a.lockConversation(p.str("session"))
	}
	if len(p.pos) == 0 {
		if p.has("every") || p.has("off") {
			return usagef("name the folder: ocluso lock FOLDER --every 1h (a key: ocluso edit NAME --touch-id --every 15m)")
		}
		if p.has("list") || p.has("json") {
			return a.lockList(p.has("json"))
		}
		n, err := unlock.Lock(unlockSocket())
		if err != nil {
			return err
		}
		a.audit(audit.Entry{Event: "lock", Via: "cli", Command: cmdline(), Result: fmt.Sprintf("closed %d", n)})
		switch n {
		case 0:
			a.printf("Nothing was open.\n")
		case 1:
			a.printf("Closed. The next use of those keys asks for Touch ID again.\n")
		default:
			a.printf("Closed %d. The next use of those keys asks for Touch ID again.\n", n)
		}
		return nil
	}
	if p.has("list") || p.has("json") {
		return usagef("--list goes alone: ocluso lock --list")
	}
	if err := a.refuseOrLoosen(p.has("off") || p.has("every"), "choosing what asks for Touch ID"); err != nil {
		return err
	}
	dir := p.pos[0]
	if strings.HasPrefix(dir, "~/") {
		dir = filepath.Join(config.Home(), dir[2:])
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	dir = repoRoot(dir)
	ts, err := readTimed()
	if err != nil && !p.has("off") {
		return err
	}
	if p.has("off") {
		if p.has("every") {
			return usagef("choose --every or --off")
		}
		if _, ok := ts.Folders[dir]; !ok {
			a.printf("%s doesn't ask for Touch ID.\n", tilde(dir))
			return nil
		}
		delete(ts.Folders, dir)
		if err := writeTimed(ts); err != nil {
			return err
		}
		a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Cwd: dir, Result: "keys here no longer ask for Touch ID"})
		a.printf("Keys used in %s no longer ask for Touch ID. Windows already open stay open until they end; close them now: ocluso lock\n", tilde(dir))
		return nil
	}
	every := unlock.Default
	if p.has("every") {
		if every, err = unlock.ParseEvery(p.str("every")); err != nil {
			return usagef("%v", err)
		}
	}
	if err := touchid.Ready(); err != nil {
		return err
	}
	if ts.Folders == nil {
		ts.Folders = map[string]string{}
	}
	ts.Folders[dir] = every.String()
	if err := writeTimed(ts); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Cwd: dir, Result: "keys here ask for Touch ID every " + unlock.Spoken(every)})
	a.printf("Every key used in %s now asks for Touch ID, once per %s for each terminal or AI agent conversation.\n", tilde(dir), unlock.Spoken(every))
	a.printf("It asks again when the screen locks or the Mac sleeps. Close it sooner: ocluso lock. Undo: ocluso lock %s --off\n", tilde(dir))
	return nil
}

// lockConversation closes the windows of one AI agent conversation, from
// `ocluso lock --session ID`.
func (a *App) lockConversation(id string) error {
	if audit.PlainID(id) == "" {
		return usagef("%q is not a conversation id; see them with: ocluso lock --list", id)
	}
	n, err := a.closeConversation(id, "cli")
	if err != nil {
		return err
	}
	switch n {
	case 0:
		a.printf("Nothing was open for that conversation.\n")
	case 1:
		a.printf("Closed its window. The next use of those keys in that conversation asks for Touch ID again.\n")
	default:
		a.printf("Closed its %d windows. The next use of those keys in that conversation asks for Touch ID again.\n", n)
	}
	return nil
}

// closeConversation closes the windows of conversation id and logs it: via
// "cli" always, via "hook" (the conversation ended) only if one was open.
func (a *App) closeConversation(id, via string) (int, error) {
	n, names, err := unlock.LockSession(unlockSocket(), id)
	if err != nil {
		return 0, err
	}
	if n > 0 || via == "cli" {
		result := fmt.Sprintf("closed %d for conversation %s", n, id)
		if via == "hook" {
			result += ": it ended"
		}
		a.audit(audit.Entry{Event: "lock", Via: via, Tokens: names, Command: cmdline(), Result: result})
	}
	return n, nil
}

// reapWindows closes, in the holder, the windows of conversations whose
// agent has quit, and logs each.
func (a *App) reapWindows(s *unlock.Server) {
	for _, e := range s.Reap() {
		a.audit(audit.Entry{Event: "lock", Via: "holder", Actor: e.Label, Tokens: e.Keys, Result: "closed: the conversation ended (" + e.Label + " quit)"})
	}
}

func (a *App) lockList(asJSON bool) error {
	ts, terr := readTimed()
	open, err := unlock.List(unlockSocket())
	if err != nil {
		return err
	}
	if asJSON {
		type window struct {
			Scope   string    `json:"scope"`
			Who     string    `json:"who"`
			Until   time.Time `json:"until"`
			Keys    []string  `json:"keys,omitempty"`
			Session string    `json:"session,omitempty"` // the AI agent conversation, for lock --session
		}
		out := struct {
			Folders map[string]string `json:"folders"`
			Keys    map[string]string `json:"keys"`
			Open    []window          `json:"open"`
			// Where AI agents ask at every use; scratch_folders is what
			// agents_scratch covers.
			AgentsEach    []string `json:"agents_each"`
			AgentsScratch bool     `json:"agents_scratch"`
			Scratch       []string `json:"scratch_folders"`
		}{map[string]string{}, map[string]string{}, []window{}, append([]string{}, ts.AgentsEach...), ts.AgentsScratch, scratchFolders()}
		for f, e := range ts.Folders {
			out.Folders[f] = e
		}
		for k, e := range ts.Keys {
			out.Keys[k] = e
		}
		for _, w := range open {
			scope, _, _ := strings.Cut(w.Scope, "\x1f")
			out.Open = append(out.Open, window{scope, w.Label, w.Until, w.Keys, w.Session})
		}
		return json.NewEncoder(a.Stdout).Encode(out)
	}
	if terr != nil {
		a.eprintf("ocluso: %v\n", terr)
	}
	if len(ts.AgentsEach) > 0 || ts.AgentsScratch {
		var rows []string
		for _, f := range ts.AgentsEach {
			rows = append(rows, "  "+tilde(f))
		}
		if ts.AgentsScratch {
			rows = append(rows, "  "+scratchMark+" ("+strings.Join(tildes(scratchFolders()), ", ")+")")
		}
		a.printf("AI agents ask for Touch ID at every use:\n%s\n\n", strings.Join(rows, "\n"))
	}
	if len(ts.Folders) == 0 && len(ts.Keys) == 0 && len(open) == 0 {
		a.printf("No folder or key asks once per window. To start: ocluso lock FOLDER --every 1h\n")
		return nil
	}
	var rows []string
	for f, e := range ts.Folders {
		rows = append(rows, fmt.Sprintf("  %-40s every %s", tilde(f), e))
	}
	for k, e := range ts.Keys {
		rows = append(rows, fmt.Sprintf("  %-40s every %s", k, e))
	}
	sort.Strings(rows)
	if len(rows) > 0 {
		a.printf("Ask for Touch ID once per window:\n%s\n\n", strings.Join(rows, "\n"))
	}
	if len(open) == 0 {
		a.printf("Nothing is open.\n")
		return nil
	}
	a.printf("Open now:\n")
	sessions := 0
	for _, w := range open {
		scope, _, _ := strings.Cut(w.Scope, "\x1f")
		place := strings.TrimPrefix(strings.TrimPrefix(scope, "dir:"), "key:")
		if strings.HasPrefix(w.Scope, "dir:") {
			place = tilde(place)
		}
		line := fmt.Sprintf("  %-40s %-16s %s left", place, w.Label, unlock.Spoken(time.Until(w.Until)))
		if w.Session != "" {
			line += "  conversation " + w.Session
			sessions++
		}
		a.printf("%s\n", line)
	}
	a.printf("\nClose them now: ocluso lock\n")
	if sessions > 0 {
		a.printf("Only one conversation's: ocluso lock --session ID\n")
	}
	return nil
}

// setKeyEvery records how often a Touch ID key asks: "" or "0" means at
// every use.
func setKeyEvery(name, every string) error {
	ts, err := readTimed()
	if err != nil {
		return err
	}
	if every == "" || every == "0" {
		if _, ok := ts.Keys[name]; !ok {
			return nil
		}
		delete(ts.Keys, name)
		return writeTimed(ts)
	}
	d, err := unlock.ParseEvery(every)
	if err != nil {
		return err
	}
	if ts.Keys == nil {
		ts.Keys = map[string]string{}
	}
	ts.Keys[name] = d.String()
	return writeTimed(ts)
}

// keyEvery records --every for a Touch ID key and says what it means.
func (a *App) keyEvery(name, every string) error {
	if err := setKeyEvery(name, every); err != nil {
		return err
	}
	if every == "0" {
		a.printf("%s asks for Touch ID at every use again.\n", name)
		return nil
	}
	d, _ := unlock.ParseEvery(every)
	a.printf("%s asks for Touch ID once per %s for each terminal or AI agent conversation, and again when the screen locks. Close it sooner: ocluso lock\n", name, unlock.Spoken(d))
	return nil
}

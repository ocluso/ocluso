package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/config"
	keyholder "github.com/DeeAjayi/ocluso/internal/holder"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/lockdown"
	"github.com/DeeAjayi/ocluso/internal/rules"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Lock down an agent (internal/lockdown; AGENT_LOCKDOWN.md): its own sandbox
// on, with ocluso the only way to a key from inside it; a probe that proves
// it; and keys marked --locked-agents that stop for it the moment it isn't.

var lockdownSpecs = []spec{{"json", "", kBool}, {"yes", "y", kBool}, {"dry-run", "n", kBool}, {"wait", "", kString}}

// lockdownEnv is where things are, for lock down.
func lockdownEnv() lockdown.Env {
	e := lockdown.DefaultEnv(config.Home(), config.Dir())
	e.Sockets = []string{broker.SystemSocket, brokerSocket(), keyholder.GatewayPath(config.Home())}
	e.Readable = []string{"shims", "tokens.json", "tokens-extra.json", "lockdown.json", rules.FileName, appliedName,
		"broker.json", "trusted-projects.json", "conversations.json", "timed.json"}
	return e
}

// The keychain canary: an item of ocluso's own, with a random value nobody
// needs, that a probe inside a locked agent's sandbox must fail to read.
const canaryService = "ocluso-lockdown"

var (
	plantKeychainCanary = func() error {
		kr, err := keyring.Open(canaryService)
		if err != nil {
			return err
		}
		if _, err := kr.Get("canary"); err == nil {
			return nil
		}
		return kr.Set("canary", lockdown.NewNonce())
	}
	readKeychainCanary = func() error {
		kr, err := keyring.Open(canaryService)
		if err != nil {
			return err
		}
		_, err = kr.Get("canary") // the value is dropped here
		return err
	}
	// codexSandbox runs the probe in Codex's own sandbox, as Codex runs commands.
	codexSandbox = func(e lockdown.Env, args []string) ([]byte, error) {
		bin, err := exec.LookPath("codex")
		if err != nil {
			return nil, err
		}
		dir, err := os.MkdirTemp("", "ocluso-lockdown-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		cmd := exec.Command(bin, append([]string{"sandbox", "-P", lockdown.Profile, "-C", dir, "--"}, args...)...)
		cmd.Env = append(os.Environ(), "CODEX_HOME="+e.CodexHome)
		return cmd.CombinedOutput()
	}
)

// cmdLockdown: ocluso lockdown [status] | AGENT | test AGENT | off AGENT | probe AGENT CODE.
func (a *App) cmdLockdown(in []string) error {
	p, err := parse(in, lockdownSpecs, false)
	if err != nil {
		return err
	}
	args := p.pos
	if len(args) == 0 {
		return a.lockdownStatus(p.has("json"))
	}
	switch args[0] {
	case "status":
		if len(args) > 1 {
			return usagef("usage: ocluso lockdown status [--json]")
		}
		return a.lockdownStatus(p.has("json"))
	case "test":
		if len(args) != 2 {
			return usagef("usage: ocluso lockdown test AGENT [--wait 10m] [--json]")
		}
		return a.lockdownTest(args[1], p)
	case "off", "unlock":
		if len(args) != 2 {
			return usagef("usage: ocluso lockdown off AGENT [--yes]")
		}
		return a.lockdownOff(args[1], p)
	case "probe":
		if len(args) != 3 {
			return usagef("usage: ocluso lockdown probe AGENT CODE (ocluso lockdown test says which)")
		}
		return a.lockdownProbe(args[1], args[2])
	}
	if len(args) != 1 {
		return usagef("usage: ocluso lockdown AGENT [--dry-run] [--yes] [--json]")
	}
	return a.lockdownApply(args[0], p)
}

// offered turns a name into an agent lock down is offered for.
func offered(name string) (string, error) {
	agent, ok := lockdown.Normalize(name)
	if !ok {
		return "", usagef("ocluso doesn't offer lock down for %s yet: it has checked the sandboxes of Claude Code (claude) and Codex (codex) only", printable(name))
	}
	return agent, nil
}

// lockedOnlyKeys are the names of the keys only locked agents get.
func (a *App) lockedOnlyKeys() []string {
	f, err := a.load()
	if err != nil {
		return nil
	}
	var out []string
	for _, t := range f.Tokens {
		if t.LockedOnly {
			out = append(out, t.Name)
		}
	}
	sort.Strings(out)
	return out
}

// lockdownLook is agent's status now, looked at with the project in cwd. A
// locked agent found no longer locked is written down and the user alerted,
// once; where ocluso's folder can't be written (inside a sandbox), the status
// is still right, only not saved.
func (a *App) lockdownLook(e lockdown.Env, agents []string, cwd string) []lockdown.Status {
	out := make([]lockdown.Status, len(agents))
	var fell []*lockdown.Fell
	look := func(s *lockdown.State) bool {
		before, _ := json.Marshal(s)
		fell = nil
		for i, ag := range agents {
			st, f := s.Look(e, ag, cwd, a.Now())
			out[i] = st
			if f != nil {
				fell = append(fell, f)
			}
		}
		after, _ := json.Marshal(s)
		return string(before) != string(after)
	}
	if err := lockdown.Update(e, look); err != nil {
		if s, err := lockdown.Load(e); err == nil {
			look(s)
		}
		return out
	}
	for _, f := range fell {
		a.lockdownFell(f)
	}
	return out
}

// lockdownFell tells the user that a locked agent is locked no longer.
func (a *App) lockdownFell(f *lockdown.Fell) {
	keys := a.lockedOnlyKeys()
	why := lockdown.Label(f.Agent) + " is not locked: " + f.Why + "."
	if len(keys) > 0 {
		why += " Keys only for locked agents (" + strings.Join(keys, ", ") + ") stop for it until the test passes again; other keys keep working."
	}
	it := alerts.Item{ID: audit.NewID(), Kind: "protection", At: a.Now().UTC(), Who: f.Agent, Why: why, File: tilde(f.File), Tokens: keys}
	_ = alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool { s.Tell(it); return true })
	a.audit(audit.Entry{Event: "lockdown", Via: "cli", Actor: f.Agent, Tokens: keys, Result: "not locked: " + f.Why})
}

// lockdownSweep looks at every locked agent, for the app's minute sweep and
// session starts.
func (a *App) lockdownSweep(cwd string, only ...string) {
	e := lockdownEnv()
	s, err := lockdown.Load(e)
	if err != nil || len(s.Agents) == 0 {
		return
	}
	var agents []string
	for ag := range s.Agents {
		if len(only) == 0 || contains(only, ag) {
			agents = append(agents, ag)
		}
	}
	sort.Strings(agents)
	if len(agents) > 0 {
		a.lockdownLook(e, agents, cwd)
	}
}

// lockedGate refuses a key marked --locked-agents to an agent that is not
// locked down and tested. Called in allow, before the key is read.
func (a *App) lockedGate(name string) error {
	if !a.Agent {
		return nil
	}
	f, err := a.load()
	if err != nil {
		return nil // the read itself will say what is wrong
	}
	t := f.Get(name)
	if t == nil || !t.LockedOnly {
		return nil
	}
	agent, _ := lockdown.Normalize(a.AgentName)
	st := a.lockdownLook(lockdownEnv(), []string{agent}, a.workDir())[0]
	if st.State == lockdown.StateLocked {
		return nil
	}
	why := lockdownWhy(st)
	e := audit.Entry{Event: "denied", Via: firstNonEmpty(a.use.via, "cli"), Tokens: []string{name}, Command: a.asked(), Cwd: a.askDir, Result: "lockdown: only for locked agents; " + why}
	if a.use.entry != nil {
		e = a.use.entry(e)
	}
	a.audit(e)
	return notApproved{msg: fmt.Sprintf("%s was not used: it is only for locked agents, and %s. Don't retry; ask the user to lock it down and test it (Ocluso → Agents)", name, why)}
}

func lockdownWhy(st lockdown.Status) string {
	switch st.State {
	case lockdown.StateOff:
		return st.Label + " is not locked down"
	case lockdown.StateNotTested:
		return st.Label + " is locked but not tested since"
	case lockdown.StateUnsupported:
		return st.Label + " can't be locked down yet"
	}
	return st.Label + " is not locked: " + strings.TrimSuffix(st.Why, ".")
}

// shownAgents are the agents `ocluso lockdown` lists: those it can lock, and
// others that are on this Mac, which it can't yet.
func shownAgents(s *lockdown.State) []string {
	var others []string
	h := config.Home()
	for _, x := range []struct{ agent, dir string }{{"cursor", ".cursor"}, {"gemini-cli", ".gemini"}} {
		if _, err := os.Stat(filepath.Join(h, x.dir)); err == nil {
			others = append(others, x.agent)
		}
	}
	return s.Shown(others...)
}

func (a *App) lockdownStatus(asJSON bool) error {
	e := lockdownEnv()
	s, err := lockdown.Load(e)
	if err != nil {
		return err
	}
	sts := a.lockdownLook(e, shownAgents(s), "")
	keys := a.lockedOnlyKeys()
	if asJSON {
		if keys == nil {
			keys = []string{}
		}
		return json.NewEncoder(a.Stdout).Encode(struct {
			Agents []lockdown.Status `json:"agents"`
			Keys   []string          `json:"locked_only_keys"`
		}{sts, keys})
	}
	locked := 0
	for _, st := range sts {
		if st.State == lockdown.StateLocked {
			locked++
		}
	}
	a.printf("%d of %d agents locked down.\n\n", locked, len(sts))
	for _, st := range sts {
		a.printf("  %-12s %-16s %s\n", st.Label, stateTitle(st), st.Why)
	}
	if len(keys) > 0 {
		a.printf("\nOnly for locked agents: %s\n", strings.Join(keys, ", "))
	}
	a.printf("\nLock one down: ocluso lockdown claude | codex\n")
	return nil
}

func stateTitle(st lockdown.Status) string {
	switch st.State {
	case lockdown.StateLocked:
		if st.TestedAt != nil {
			return "Locked (" + st.TestedAt.Local().Format("15:04") + ")"
		}
		return "Locked"
	case lockdown.StateNotTested:
		return "Not tested"
	case lockdown.StateUnsupported:
		return "Not checked yet"
	}
	return "Not locked"
}

func (a *App) lockdownApply(name string, p *args) error {
	agent, err := offered(name)
	if err != nil {
		return err
	}
	if err := a.refuseAgent("locking an agent down"); err != nil {
		return err
	}
	e := lockdownEnv()
	plan, err := lockdown.PlanLock(e, agent)
	if err != nil {
		return err
	}
	if p.has("json") && p.has("dry-run") {
		return json.NewEncoder(a.Stdout).Encode(plan)
	}
	if !p.has("json") {
		a.printf("Lock down %s\n\nWhat changes:\n", lockdown.Label(agent))
		for _, l := range plan.Lines {
			a.printf("  ✓ %s\n", l)
		}
		a.printf("\nWhat may stop working:\n")
		for _, l := range plan.Costs {
			a.printf("  ! %s\n", l)
		}
		if !plan.Same {
			a.printf("\n%s\n", plan.Diff)
		}
	}
	if p.has("dry-run") {
		return nil
	}
	if !p.has("yes") {
		if !a.confirm("Lock down " + lockdown.Label(agent) + "?") {
			a.printf("Nothing was changed. (Without a terminal: --yes)\n")
			return nil
		}
	}
	if err := plan.Write(false); err != nil {
		return err
	}
	if err := lockdown.PlantCanaryFile(e); err != nil {
		return err
	}
	now := a.Now().UTC()
	if err := lockdown.Update(e, func(s *lockdown.State) bool {
		old := s.Agents[agent]
		u := plan.Undo
		if old != nil && old.Undo != nil {
			u = mergeUndo(old.Undo, plan.Undo)
		}
		s.Agents[agent] = &lockdown.Agent{LockedAt: now, Undo: u}
		return true
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "lockdown", Via: "cli", Command: cmdline(), Result: "locked " + agent + " (" + tilde(plan.File) + ")"})
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(a.lockdownLook(e, []string{agent}, "")[0])
	}
	a.printf("%s is locked down. Not tested yet: keys only for locked agents wait for the test.\nTest it now: ocluso lockdown test %s\n", lockdown.Label(agent), shortAgent(agent))
	return nil
}

// mergeUndo keeps what the first lock remembered when an agent is locked
// again: the file as it was before lock down, and the values it had.
func mergeUndo(old, nw *lockdown.Undo) *lockdown.Undo {
	u := *old
	u.AfterSum = nw.AfterSum
	seen := map[string]bool{}
	for _, j := range old.JSON {
		seen[strings.Join(j.Path, ".")] = true
	}
	for _, j := range nw.JSON {
		if !seen[strings.Join(j.Path, ".")] {
			u.JSON = append(u.JSON, j)
		}
	}
	for _, o := range nw.Objects {
		if !contains(u.Objects, o) {
			u.Objects = append(u.Objects, o)
		}
	}
	for _, l := range nw.TOMLTop {
		if !contains(u.TOMLTop, l) {
			u.TOMLTop = append(u.TOMLTop, l)
		}
	}
	if u.TOMLFeature == "" {
		u.TOMLFeature = nw.TOMLFeature
	}
	return &u
}

func shortAgent(agent string) string {
	if agent == lockdown.ClaudeCode {
		return "claude"
	}
	return agent
}

func (a *App) lockdownOff(name string, p *args) error {
	agent, err := offered(name)
	if err != nil {
		return err
	}
	if err := a.refuseAgent("unlocking an agent"); err != nil {
		return err
	}
	e := lockdownEnv()
	s, err := lockdown.Load(e)
	if err != nil {
		return err
	}
	ag := s.Agents[agent]
	if ag == nil {
		a.printf("%s is not locked down.\n", lockdown.Label(agent))
		return nil
	}
	plan, err := lockdown.PlanUnlock(e, agent, ag.Undo)
	if err != nil {
		return err
	}
	if !plan.Same && !p.has("json") {
		a.printf("%s\n", plan.Diff)
	}
	if p.has("dry-run") {
		return nil
	}
	if !p.has("yes") && !a.confirm("Unlock "+lockdown.Label(agent)+"? Keys only for locked agents stop for it.") {
		a.printf("Nothing was changed. (Without a terminal: --yes)\n")
		return nil
	}
	if err := plan.Write(ag.Undo.Created); err != nil {
		return err
	}
	if err := lockdown.Update(e, func(s *lockdown.State) bool { delete(s.Agents, agent); return true }); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "lockdown", Via: "cli", Command: cmdline(), Result: "unlocked " + agent})
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(a.lockdownLook(e, []string{agent}, "")[0])
	}
	a.printf("%s is no longer locked down; its sandbox settings are as they were. Keys only for locked agents stop for it.\n", lockdown.Label(agent))
	return nil
}

func (a *App) lockdownTest(name string, p *args) error {
	agent, err := offered(name)
	if err != nil {
		return err
	}
	if err := a.refuseAgent("testing lock down"); err != nil {
		return err
	}
	wait := 10 * time.Minute
	if p.has("wait") {
		if wait, err = time.ParseDuration(p.str("wait")); err != nil || wait <= 0 || wait > time.Hour {
			return usagef("--wait takes a time up to 1h, such as 10m")
		}
	}
	e := lockdownEnv()
	s, err := lockdown.Load(e)
	if err != nil {
		return err
	}
	if ag := s.Agents[agent]; ag == nil || ag.Undo == nil {
		return fmt.Errorf("%s is not locked down. First: ocluso lockdown %s", lockdown.Label(agent), shortAgent(agent))
	}
	if found := lockdown.Check(e, agent, ""); len(found) > 0 {
		a.lockdownLook(e, []string{agent}, "")
		return fmt.Errorf("%s is not locked: %s. Lock it again: ocluso lockdown %s", lockdown.Label(agent), found[0].Why, shortAgent(agent))
	}
	if err := lockdown.PlantCanaryFile(e); err != nil {
		return err
	}
	if err := plantKeychainCanary(); err != nil {
		return fmt.Errorf("ocluso couldn't put its test item in the keychain, so it can't test the keychain: %v", err)
	}
	l, err := lockdown.Listen(e)
	if err != nil {
		return fmt.Errorf("ocluso couldn't open its probe socket: %v", err)
	}
	defer l.Close()
	nonce := lockdown.NewNonce()
	if err := lockdown.Update(e, func(s *lockdown.State) bool {
		s.Agents[agent].Probe = &lockdown.Pending{Nonce: nonce, At: a.Now().UTC()}
		return true
	}); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	run := "ocluso lockdown probe " + agent + " " + nonce
	sandboxOut := make(chan []byte, 1)
	if agent == lockdown.Codex {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		go func() {
			out, err := codexSandbox(e, []string{self, "lockdown", "probe", agent, nonce})
			if err != nil {
				out = append(out, []byte("\n"+err.Error())...)
				cancel() // the probe ran, or couldn't: nothing more will come
			}
			sandboxOut <- out
		}()
		if !p.has("json") {
			a.printf("Testing inside Codex's own sandbox (codex sandbox -P %s)…\n", lockdown.Profile)
		}
	} else if p.has("json") {
		_ = json.NewEncoder(a.Stdout).Encode(map[string]any{"waiting": true, "agent": agent, "run": run, "until": a.Now().Add(wait).UTC()})
	} else {
		a.printf("Ask %s to run this once, in any conversation:\n\n    %s\n\nWaiting up to %s for it. The code works once.\n", lockdown.Label(agent), run, wait)
	}
	accept := func(r lockdown.Report) error {
		var aerr error
		if err := lockdown.Update(e, func(s *lockdown.State) bool {
			aerr = s.Accept(agent, r, a.Now(), wait)
			return true
		}); err != nil {
			return err
		}
		return aerr
	}
	_, werr := l.Wait(ctx, accept)
	if werr != nil {
		_ = lockdown.Update(e, func(s *lockdown.State) bool {
			if ag := s.Agents[agent]; ag != nil && ag.Probe != nil && ag.Probe.Nonce == nonce {
				ag.Probe = nil
				return true
			}
			return false
		})
		msg := "no probe arrived"
		select {
		case out := <-sandboxOut:
			msg = "the probe didn't report from Codex's sandbox: " + strings.TrimSpace(string(out))
		default:
		}
		if errors.Is(werr, context.DeadlineExceeded) || errors.Is(werr, context.Canceled) {
			return fmt.Errorf("%s: %s stays Not tested", msg, lockdown.Label(agent))
		}
		return werr
	}
	st := a.lockdownLook(e, []string{agent}, "")[0]
	pass := st.State == lockdown.StateLocked
	a.audit(audit.Entry{Event: "lockdown", Via: "cli", Command: cmdline(), Result: map[bool]string{true: "tested " + agent + ": locked", false: "tested " + agent + ": " + st.Why}[pass]})
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(st)
	}
	a.printf("\nTested inside %s's sandbox:\n", lockdown.Label(agent))
	printChecks(a, st.Checks)
	if pass {
		a.printf("\nLocked. Ocluso checks the settings at each session start and every minute while the app runs, and alerts you if they loosen.\n")
		return nil
	}
	a.printf("\nNot locked: %s.\n", strings.TrimPrefix(st.Why, "The test found: "))
	if checkFailed(st.Checks, "keychain") {
		a.printf("Settings alone can't close the keychain to this agent. Keep the keys that matter Sealed or at Vault (ocluso level), or ask for Touch ID (ocluso edit NAME --touch-id).\n")
	}
	return exitError{exitErr, ""}
}

func checkFailed(rs []lockdown.Result, id string) bool {
	for _, r := range rs {
		if r.ID == id && !r.OK {
			return true
		}
	}
	return false
}

func printChecks(a *App, rs []lockdown.Result) {
	for _, r := range rs {
		mark := "✓"
		if !r.OK {
			mark = "✗"
		}
		a.printf("  %s %-38s %s\n", mark, r.Text, r.How)
	}
}

// lockdownProbe runs inside the agent's sandbox. It reads no key and prints
// no value: each check only says whether something could be reached.
func (a *App) lockdownProbe(name, nonce string) error {
	agent, err := offered(name)
	if err != nil {
		return err
	}
	if len(nonce) != 32 || strings.Trim(nonce, "0123456789abcdef") != "" {
		return usagef("%q is not a code from ocluso lockdown test", printable(nonce))
	}
	rs, err := lockdown.Send(lockdownEnv(), agent, nonce, readKeychainCanary)
	printChecks(a, rs)
	if err != nil {
		return err
	}
	a.printf("Sent to ocluso. The result shows in Ocluso → Agents and in `ocluso lockdown`.\n")
	return nil
}

// lockdownOnly says, for `ocluso level` and the key page, that a key only
// locked agents get is still readable by an agent that skips ocluso while it
// sits in the keychain.
func lockdownOnlyNote(t *store.Token, level string) string {
	if !t.LockedOnly {
		return ""
	}
	switch level {
	case store.LevelSealed, store.LevelVault:
		return "only for locked agents"
	}
	return "only for locked agents (an agent that skips ocluso can still read it from the keychain: Sealed or Vault keeps it out of reach)"
}

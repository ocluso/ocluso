package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/rules"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Rules: what a key may do (internal/rules). `gh pr list` goes through,
// `gh secret set` asks for Touch ID, an AI agent may read but not push.
//
// Every use of a key that has rules is sorted into a class and decided. With
// watch = true, what would have happened only goes to the log, so that
// `ocluso rules report` can say how many prompts the rules would cost before
// anyone feels them. Without it, ocluso acts on the decision
// (rules_enforce.go).

func rulesPath() string { return filepath.Join(config.Dir(), rules.FileName) }

// ruleSets reads the rules once per process.
func (a *App) ruleSets() ([]*rules.Set, error) {
	if a.rulesRead {
		return a.rulesSets, a.rulesErr
	}
	a.rulesRead = true
	a.rulesSets, a.rulesState, a.rulesNote, a.rulesErr = loadRules()
	return a.rulesSets, a.rulesErr
}

// ruleWho says who is asking: a person or which agent, whether over SSH, and
// whether a person started it at all.
func (a *App) ruleWho() rules.Who {
	w := rules.Who{Remote: overSSH(), Nobody: !agent.Attended()}
	if a.Agent {
		w.Agent = a.AgentName
	}
	if a.parent != nil {
		w.Tree = a.parent.Agent
	}
	return w
}

// overSSH reports whether this command came in over SSH. The variables can be
// unset, so the processes behind it count too.
func overSSH() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_CLIENT") != "" {
		return true
	}
	for _, n := range chainNames(chainFrom(os.Getppid())) {
		if n == "sshd" || strings.HasPrefix(n, "sshd-") {
			return true
		}
	}
	return false
}

// ruleWords splits a shell command for the rules. Anything a shell would do
// more with than split at spaces (quotes, pipes, variables, several commands)
// stays a shell script, which no pack knows: unknown, the strict default.
func ruleWords(cmd string) []string {
	if strings.TrimSpace(cmd) == "" {
		return nil
	}
	f := strings.Fields(cmd)
	// VAR=value before the program changes what it does (GH_HOST=…).
	if strings.ContainsAny(cmd, ";|&$`()<>*?[]{}~\"'\\\n#") || strings.Contains(f[0], "=") {
		return []string{"sh", "-c", cmd}
	}
	return f
}

// ruleGates are asked before a key is handed to a command: the conversation's
// project, then the rules.
func (a *App) ruleGates(f *store.File, t *store.Token) error {
	if err := a.keepToProject(f, t); err != nil {
		return err
	}
	return a.checkRules(t)
}

// checkRules decides the use of t by the command that is about to run. In
// watch mode it only records what would happen; otherwise it acts on the
// decision (rules_enforce.go). nil: the key may be used.
func (a *App) checkRules(t *store.Token) error {
	if len(a.ruleCmd) == 0 || t == nil || a.checking {
		return nil
	}
	sets, err := a.ruleSets()
	if err != nil {
		// A rule that is skipped silently is worse than none: keys stop until the file is fixed.
		e := audit.Entry{Event: "denied", Via: firstNonEmpty(a.use.via, "cli"), Tokens: []string{t.Name}, Command: a.asked(), Cwd: a.askDir, Result: "rules: the rules can't be read: " + err.Error()}
		a.audit(e)
		return notApproved{msg: fmt.Sprintf("%s was not used: the rules can't be read (%v). Fix %s, or ask the user to", t.Name, err, tilde(rulesPath()))}
	}
	if len(sets) == 0 && a.githubRules(t) == nil {
		return nil
	}
	if a.rulesState == rulesUnchecked && !a.rulesWarned {
		a.rulesWarned = true
		a.eprintf("ocluso: warning: %s\n", a.rulesNote)
	}
	u := a.ruleUse(t)
	r, from, user := a.decide(t, sets, u)
	quiet := func(r rules.Result) bool {
		return !r.Ruled || r.Decision.Kind == rules.Allow && !r.RemoteRefused && len(r.Then) == 0
	}
	if user.Watch && !quiet(user) { // what the user's own rules would do, also next to ocluso's
		a.audit(audit.Entry{Event: "rules", Via: a.use.via, Tokens: []string{t.Name}, Command: cmdline(), Result: ruleLine(u.Action, user), Extra: true})
	}
	if quiet(r) || r.Watch {
		return nil
	}
	return a.enforce(t, from, u, r)
}

// ruleLine is the log's Result for a decision: "would touch-id each: admin,
// gh secret set (rules.toml: key.GITHUB_TOKEN.admin)". ruleOf reads it back.
func ruleLine(act rules.Action, r rules.Result) string {
	d := r.Decision.String()
	if r.RemoteRefused {
		d = "refuse (" + d + ", over SSH)"
	}
	return fmt.Sprintf("would %s: %s, %s (%s)", d, act.Class, act.Label, strings.Join(r.Because, "; "))
}

func ruleOf(result string) (decision, class, label string, ok bool) {
	rest, ok := strings.CutPrefix(result, "would ")
	if !ok {
		return "", "", "", false
	}
	decision, rest, ok = strings.Cut(rest, ": ")
	if !ok {
		return "", "", "", false
	}
	class, rest, ok = strings.Cut(rest, ", ")
	if !ok {
		return "", "", "", false
	}
	label, _, _ = strings.Cut(rest, " (")
	return decision, class, label, true
}

var rulesSpecs = []spec{{"key", "t", kString}, {"agent", "", kString}, {"ssh", "", kBool}, {"nobody", "", kBool}, {"days", "", kString}, {"json", "", kBool}, {"force", "", kBool}, {"off", "", kBool},
	{"why", "", kString}, {"replaces", "", kString}, {"remove", "", kString}}

func (a *App) cmdRules(in []string) error {
	sub := ""
	if len(in) > 0 && !strings.HasPrefix(in[0], "-") {
		sub, in = in[0], in[1:]
	}
	p, err := parse(in, rulesSpecs, false)
	if err != nil {
		return err
	}
	switch sub {
	case "", "explain":
		if p.has("json") {
			return a.rulesList(p)
		}
		return a.rulesExplain(p)
	case "init":
		return a.rulesInit(p)
	case "test":
		return a.rulesTest(p)
	case "report":
		return a.rulesReport(p)
	case "apply":
		return a.rulesApply()
	case "lock":
		return a.rulesLock(p.has("off"))
	case "suggest":
		return a.rulesSuggest(p)
	case "propose":
		return a.rulesPropose(p)
	case "proposals":
		return a.rulesProposals(p)
	case "accept":
		return a.rulesAccept(p)
	case "decline":
		return a.rulesDecline(p)
	case "undo":
		return a.rulesUndo(p)
	}
	return usagef("unknown: ocluso rules %s. Try: ocluso rules explain | init | test -- COMMAND | report | suggest | propose | proposals", sub)
}

// rulesInit writes the example file, if there is none.
func (a *App) rulesInit(p *args) error {
	if a.Agent {
		return a.refuseAgent("ocluso rules init")
	}
	path := rulesPath()
	if _, err := os.Stat(path); err == nil && !p.has("force") {
		return fmt.Errorf("%s exists; edit it, or --force to start again from the example", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(rules.Example), 0o600); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "rules: wrote the example", Extra: true})
	a.printf("Wrote %s, in watch mode: it records what would happen and changes nothing.\n", path)
	a.printf("Edit it, try it with ocluso rules test -- gh secret set X, then sign it with ocluso rules apply (Touch ID).\n")
	return nil
}

// rulesExplain shows the file and the rules in force, for one key or all.
func (a *App) rulesExplain(p *args) error {
	path := rulesPath()
	sets, err := a.ruleSets()
	switch {
	case err != nil:
		a.printf("%s can't be used: %v\nUntil it is fixed, keys behave as if there were no rules.\n", path, err)
		return exitError{exitErr, ""}
	case len(sets) == 0 && a.rulesNote != "":
		a.printf("No rules count: %s.\n", a.rulesNote)
		a.explainGitHubRules(p)
		return nil
	case len(sets) == 0:
		a.printf("No rules of yours yet. Start with: ocluso rules init\n")
		if a.explainGitHubRules(p) == 0 {
			a.printf("Every command that gets a key gets it as before.\n")
		}
		return nil
	}
	a.printf("Rules: %s\n", path)
	if a.rulesNote != "" {
		a.printf("Note: %s.\n", a.rulesNote)
	}
	if watching(sets) {
		a.printf("Watch mode: it records what would happen (ocluso rules report) and asks nothing. To act on the rules: watch = false, then ocluso rules apply.\n\n")
	} else {
		a.printf("The rules are in force: what they deny is refused, and what asks, asks.\n\n")
	}
	want := ""
	if len(p.pos) > 0 {
		want = p.pos[0]
	}
	f, _ := a.load()
	shown := 0
	for _, n := range a.ruledKeys(f, sets) {
		if want != "" && n.name != want {
			continue
		}
		lines := rules.Explain(sets, n.name, n.provider)
		if f != nil && a.githubRules(f.Get(n.name)) != nil {
			lines = append(lines, githubRulesLine(n.name))
		}
		a.printf("%s\n", n.name)
		for _, l := range lines {
			a.printf("  %s\n", l)
		}
		shown++
	}
	if shown == 0 {
		if want != "" {
			a.printf("No rule covers %s, so it behaves as before.\n", want)
		} else {
			a.printf("No stored key is covered by these rules yet.\n")
		}
	}
	return nil
}

type ruledKey struct{ name, provider string }

// ruledKeys lists the stored keys some rule covers, by name.
func (a *App) ruledKeys(f *store.File, sets []*rules.Set) (out []ruledKey) {
	if f == nil {
		return nil
	}
	for _, t := range f.Tokens {
		covered := a.githubRules(t) != nil
		for _, s := range sets {
			covered = covered || s.Covers(t.Name, t.Provider)
		}
		if covered {
			out = append(out, ruledKey{t.Name, t.Provider})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// rulesTest says what the rules would do with a command, and runs nothing.
func (a *App) rulesTest(p *args) error {
	cmd := p.after
	if len(cmd) == 0 {
		return usagef("usage: ocluso rules test [-t NAME] [--agent NAME] [--ssh] [--nobody] -- COMMAND [ARGS...]")
	}
	sets, err := a.ruleSets()
	if err != nil {
		return err
	}
	act := rules.Classify(cmd[0], cmd[1:])
	who := rules.Who{Agent: p.str("agent"), Remote: p.has("ssh"), Nobody: p.has("nobody")}
	if who.Agent == "" && a.Agent {
		who.Agent = a.AgentName
	}
	dir, _ := os.Getwd()
	now := a.ruleNow()
	var zone *rules.Zone
	if z, err := a.ruleZone(); err == nil {
		zone = &z
	}
	f, _ := a.load()
	var keys []ruledKey
	if n := p.str("key"); n != "" {
		k := ruledKey{name: n}
		if f != nil {
			if t := f.Get(n); t != nil {
				k.provider = t.Provider
			}
		}
		keys = []ruledKey{k}
	} else {
		keys = a.ruledKeys(f, sets)
	}
	type row struct {
		Key      string   `json:"key"`
		Decision string   `json:"decision"`
		Because  []string `json:"because,omitempty"`
	}
	var rows []row
	for _, k := range keys {
		u := rules.Use{Key: k.name, Provider: k.provider, Action: act, Who: who, Folder: dir, Now: now, Zone: zone}
		var t *store.Token
		if f != nil {
			t = f.Get(k.name)
		}
		r, _, _ := a.decide(t, sets, u)
		d := r.Decision.String()
		if at, ok := rules.OpensAt(sets, u); ok {
			z := ruleZoneOf(r, u)
			d += fmt.Sprintf(" (it opens again %s, %s)", rules.Spoken(at, now, z), z.Name)
		}
		if r.RemoteRefused {
			d = "refuse (" + d + ": nobody can be asked over SSH)"
		}
		if !r.Ruled {
			d = "as before (no rules for this key)"
			for _, s := range sets {
				if s.Covers(k.name, k.provider) {
					d = "as before (the rules for this key are off)"
				}
			}
		}
		rows = append(rows, row{k.name, d, r.Because})
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"class": act.Class.String(), "label": act.Label, "why": act.Why, "who": who.String(), "keys": rows, "watch": watching(sets)})
	}
	a.printf("%s is %s", act.Label, act.Class)
	if act.Why != "" {
		a.printf(" (%s)", act.Why)
	}
	a.printf(", by %s.\n", who)
	if len(rows) == 0 {
		a.printf("No stored key has rules, so nothing would change. Name one with -t NAME.\n")
		return nil
	}
	for _, r := range rows {
		a.printf("  %s: %s\n", r.Key, r.Decision)
		for _, b := range r.Because {
			a.printf("      %s\n", b)
		}
	}
	if len(sets) > 0 && watching(sets) {
		a.printf("Watch mode: your rules ask and refuse nothing yet. %s still count.\n", upperFirst(githubRulesSource))
	}
	return nil
}

func watching(sets []*rules.Set) bool {
	for _, s := range sets {
		if s != nil && !s.Watch {
			return false
		}
	}
	return true
}

// rulesReport totals what the rules would have done, from the log.
func (a *App) rulesReport(p *args) error {
	days := 7
	if v := p.str("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 90 {
			return usagef("--days takes 1 to 90")
		}
		days = n
	}
	since := a.Now().Add(-time.Duration(days) * 24 * time.Hour)
	es, err := audit.Read(audit.Filter{Since: since, Event: "rules", Old: days > 7})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	type count struct {
		Decision string `json:"decision"`
		Command  string `json:"command"`
		Class    string `json:"class"`
		Key      string `json:"key"`
		Times    int    `json:"times"`
	}
	byKey := map[string]*count{}
	asks, refusals := 0, 0
	for _, e := range es {
		d, c, l, ok := ruleOf(e.Result)
		if !ok {
			continue
		}
		key := strings.Join(e.Tokens, ",")
		id := d + "|" + l + "|" + key
		if byKey[id] == nil {
			byKey[id] = &count{Decision: d, Command: l, Class: c, Key: key}
		}
		byKey[id].Times++
		switch {
		case strings.HasPrefix(d, "touch-id"), d == "approve":
			asks++
		case strings.HasPrefix(d, "deny"), strings.HasPrefix(d, "refuse"):
			refusals++
		}
	}
	var out []*count
	for _, c := range byKey {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Times != out[j].Times {
			return out[i].Times > out[j].Times
		}
		return out[i].Command < out[j].Command
	})
	off := a.rulesOff()
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"days": days, "asks": asks, "refusals": refusals, "uses": out, "off": off})
	}
	if len(off) > 0 {
		defer a.printf("\nOff now, so not counted while off:\n  %s\n", strings.Join(off, "\n  "))
	}
	if len(out) == 0 {
		a.printf("In the last %d days the rules would have changed nothing.\n", days)
		return nil
	}
	a.printf("In the last %d days the rules would have asked %d times (%.1f a day) and refused %d times.\n\n", days, asks, float64(asks)/float64(days), refusals)
	for _, c := range out {
		a.printf("  %4d× %-16s %-6s %s  (%s)\n", c.Times, c.Decision, c.Class, c.Command, c.Key)
	}
	return nil
}

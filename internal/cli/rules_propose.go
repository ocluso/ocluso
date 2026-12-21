package cli

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/rules"
)

// Rules drafted by an agent. People say what they want to the agent they
// already use; the agent drafts, ocluso decides what the draft means, and the
// person approves. The agent writing the rule is the thing the rule restrains,
// so it never gets the last word.
//
//   - `ocluso rules propose` (a [[rule]] on standard input) and the MCP tool
//     propose_rule are the only ways an agent touches rules.
//   - ocluso writes the rule again in its own form, and the sentence, the
//     change and what it would have done over 7 days come from ocluso's code.
//     The agent's explanation is kept apart, labelled as its words.
//   - A new rule only adds strictness (the strictest rule wins). One that holds
//     only for agents and names keys or a folder is added at once, unsigned,
//     in a block of rules.toml tagged as added by an agent, and counts where it
//     is stricter, as unsigned rules do. The user gets an alert with Undo, which
//     needs no Touch ID: it only goes back to what they had signed.
//   - Everything else waits for the user: a rule that holds for people too, a
//     rule over every key, changing or removing a rule. `ocluso rules accept`
//     shows what gets less strict first, in red, and signs with Touch ID.
//   - At most 3 proposals per conversation an hour, one waiting at a time; a
//     waiting proposal expires after 24 hours.

const (
	proposalLimit = 3
	proposalTTL   = 24 * time.Hour
	agentBegin    = "# >>> Added by AI agents (ocluso rules propose). They count where they are stricter until ocluso rules apply."
	agentEnd      = "# <<< Added by AI agents"
)

func proposalsFile() string { return filepath.Join(config.Dir(), "rules-proposals.json") }

type proposal struct {
	ID      string    `json:"id"`
	At      time.Time `json:"at"`
	Agent   string    `json:"agent,omitempty"` // "" for a person
	Session string    `json:"session,omitempty"`
	// Kind: add, replace (Target with Rule) or remove (Target).
	Kind       string `json:"kind"`
	Rule       string `json:"rule,omitempty"` // the [[rule]], as ocluso wrote it
	Target     int    `json:"target,omitempty"`
	TargetRule string `json:"target_rule,omitempty"` // the rule replaced or removed, as it was in rules.toml
	// Sentence is ocluso's own reading of the rule; Less says what gets less
	// strict, first.
	Sentence string   `json:"sentence"`
	Less     string   `json:"less,omitempty"`
	Why      string   `json:"why,omitempty"` // the agent's own words
	Warnings []string `json:"warnings,omitempty"`
	Replay   string   `json:"replay,omitempty"`
	// State: applied (added at once, unsigned), waiting, accepted, declined,
	// undone, expired.
	State string    `json:"state"`
	Done  time.Time `json:"done,omitzero"`
}

func (p *proposal) conversation() string {
	return firstNonEmpty(p.Session, firstNonEmpty(p.Agent, "person"))
}

func updateProposals(fn func(*[]proposal) error) error {
	if err := config.EnsureDir(); err != nil {
		return err
	}
	lf, err := os.OpenFile(proposalsFile()+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	for try := 0; syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; try++ {
		if try == 200 {
			return errors.New("the proposals are busy; try again")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ps := readProposals()
	if err := fn(&ps); err != nil {
		return err
	}
	if len(ps) > 200 {
		ps = ps[len(ps)-200:]
	}
	b, _ := json.MarshalIndent(ps, "", "  ")
	tmp := proposalsFile() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, proposalsFile())
}

func readProposals() []proposal {
	var ps []proposal
	if b, err := os.ReadFile(proposalsFile()); err == nil {
		_ = json.Unmarshal(b, &ps)
	}
	now := time.Now()
	for i := range ps {
		if ps[i].State == "waiting" && now.Sub(ps[i].At) > proposalTTL {
			ps[i].State, ps[i].Done = "expired", ps[i].At.Add(proposalTTL)
		}
	}
	return ps
}

func newProposalID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "p" + hex.EncodeToString(b)
}

// proposeInput is what an agent proposes.
type proposeInput struct {
	Text     string // a [[rule]], for add and replace
	Why      string
	Replaces int
	Remove   int
}

// propose turns a draft into a proposal, and adds it at once or keeps it for
// the user. msg is what the agent hears.
func (a *App) propose(in proposeInput) (msg string, p *proposal, _ error) {
	if in.Replaces > 0 && in.Remove > 0 {
		return "", nil, usagef("give --replaces or --remove, not both")
	}
	home := config.Home()
	p = &proposal{ID: newProposalID(), At: a.Now().UTC(), Session: a.sessionID(), Kind: "add", State: "waiting", Why: strings.TrimSpace(in.Why)}
	if a.Agent {
		p.Agent = a.AgentName
	}
	if len([]rune(p.Why)) > 500 {
		p.Why = string([]rune(p.Why)[:500]) + "…"
	}
	var r *rules.Rule
	if in.Remove == 0 {
		var err error
		if r, err = draftRule(in.Text, home); err != nil {
			return "", nil, err
		}
		if r.Do.Kind == rules.Allow {
			return "", nil, errors.New("a rule that allows changes nothing: the strictest rule wins. To make something less strict, propose removing or replacing the rule that holds it (rules explain shows their numbers)")
		}
		if r.Off && in.Replaces == 0 {
			return "", nil, errors.New("a new rule that is off changes nothing. To turn a rule off, propose the same rule with enabled = false in its place (--replaces N; rules explain shows their numbers)")
		}
		p.Rule, p.Sentence = r.TOML(home), r.Describe()
	} else if strings.TrimSpace(in.Text) != "" {
		return "", nil, usagef("--remove takes no rule on standard input")
	}
	if n := max(in.Replaces, in.Remove); n > 0 {
		cur, err := os.ReadFile(rulesPath())
		if err != nil {
			return "", nil, fmt.Errorf("there is no %s to change", tilde(rulesPath()))
		}
		old, text, err := ruleAt(string(cur), n, home)
		if err != nil {
			return "", nil, err
		}
		p.Target, p.TargetRule = n, text
		if in.Remove > 0 {
			p.Kind, p.Sentence, p.Less = "remove", "Removes rule "+strconv.Itoa(n)+".", "No longer: "+old.Describe()
		} else {
			p.Kind, p.Less = "replace", "Instead of: "+old.Describe()
		}
	}
	if r != nil {
		p.Warnings = a.proposalWarnings(r)
		p.Replay = a.replayRule(r, 7)
	}
	now := a.Now()
	at := p.Kind == "add" && r.AgentsOnly() && (len(r.Keys) > 0 || r.Folder != "")
	err := updateProposals(func(ps *[]proposal) error {
		recent, waiting := 0, ""
		for _, o := range *ps {
			if o.conversation() != p.conversation() {
				continue
			}
			if now.Sub(o.At) < time.Hour {
				recent++
			}
			if o.State == "waiting" {
				waiting = o.ID
			}
		}
		if recent >= proposalLimit {
			return fmt.Errorf("not proposed: at most %d proposals per conversation an hour. Wait, or ask the user to change the rules themselves", proposalLimit)
		}
		if !at && waiting != "" {
			return fmt.Errorf("not proposed: proposal %s is waiting for the user already, and one can wait at a time", waiting)
		}
		if at {
			if err := addAgentRule(p, home); err != nil {
				return err
			}
			p.State, p.Done = "applied", now.UTC()
		}
		*ps = append(*ps, *p)
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	who := firstNonEmpty(agentNames[p.Agent], firstNonEmpty(p.Agent, "Someone"))
	if p.State == "applied" {
		a.audit(audit.Entry{Event: "edit", Via: firstNonEmpty(a.use.via, "cli"), Command: cmdline(), Result: "rules: added at once, stricter (proposal " + p.ID + "): " + p.Sentence})
		a.proposalAlert(p, who+" added a rule: "+p.Sentence+" Undo: ocluso rules undo "+p.ID)
		msg = "Added: " + strings.TrimSuffix(startLower(p.Sentence), ".") + " (stricter, applied). The user can undo it."
		if sets, err := a.ruleSets(); err == nil && watching(sets) {
			msg += " The rules are in watch mode, so for now it is only recorded."
		}
		return msg, p, nil
	}
	a.audit(audit.Entry{Event: "edit", Via: firstNonEmpty(a.use.via, "cli"), Command: cmdline(), Result: "rules: proposed, waits for the user (proposal " + p.ID + "): " + p.Sentence})
	a.proposalAlert(p, who+" proposed a rule change: "+p.Sentence+" To see it: ocluso rules proposals")
	why := "it makes things less strict"
	switch {
	case p.Kind == "replace":
		why = "it changes a rule that is there"
	case p.Kind == "add" && r.Who == "nobody":
		why = "it would hold for the user's own background jobs too"
	case p.Kind == "add" && !r.AgentsOnly():
		why = "it would hold for the user too"
	case p.Kind == "add":
		why = "it covers every key"
	}
	return "Proposed. " + upperFirst(why) + ", so it waits for the user's Touch ID in Ocluso. It expires in 24 hours.", p, nil
}

// startLower lowers a sentence's first letter for the middle of another, but
// keeps names: "AI agents …" and "Codex …" stay.
func startLower(s string) string {
	if s == "" || strings.HasPrefix(s, "AI ") {
		return s
	}
	for _, n := range agentNames {
		if strings.HasPrefix(s, n+" ") {
			return s
		}
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// draftRule reads one [[rule]] and nothing else.
func draftRule(text, home string) (*rules.Rule, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, usagef("give the rule on standard input, as a [[rule]] table: keys, class, who, when, decision …")
	}
	if len(text) > 8<<10 {
		return nil, errors.New("the rule is longer than 8 KB")
	}
	headers := 0
	for _, raw := range strings.Split(text, "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "[") {
			if l != "[[rule]]" {
				return nil, fmt.Errorf("only a [[rule]] can be proposed, not %s", l)
			}
			headers++
			continue
		}
		if headers == 0 { // a setting before the table: watch, project …
			text = "[[rule]]\n" + text
			headers = 1
		}
	}
	if headers != 1 {
		return nil, errors.New("propose one [[rule]] at a time")
	}
	s, err := rules.Parse(text, "the proposed rule", home)
	if err != nil {
		return nil, err
	}
	if len(s.Rules) != 1 || len(s.Keys) != 0 || s.Project != "" {
		return nil, errors.New("propose one [[rule]] at a time, and nothing else")
	}
	r := s.Rules[0]
	return &r, nil
}

// ruleAt finds [[rule]] number n of rules.toml.
func ruleAt(src string, n int, home string) (*rules.Rule, string, error) {
	lines := strings.Split(src, "\n")
	for _, sp := range rules.RuleSpans(src) {
		if sp.Index != n {
			continue
		}
		text := strings.TrimRight(strings.Join(lines[sp.Start:sp.End], "\n"), "\n ")
		s, err := rules.Parse(text, "rule "+strconv.Itoa(n), home)
		if err != nil || len(s.Rules) != 1 {
			return nil, "", fmt.Errorf("rule %d can't be read on its own", n)
		}
		return &s.Rules[0], text, nil
	}
	return nil, "", fmt.Errorf("rules.toml has no [[rule]] number %d; ocluso rules explain shows them", n)
}

// proposalWarnings are the warnings ocluso adds to a proposal.
func (a *App) proposalWarnings(r *rules.Rule) []string {
	var out []string
	if f, err := a.load(); err == nil {
		for _, k := range r.Keys {
			hit := false
			for _, t := range f.Tokens {
				if ok, _ := filepath.Match(strings.ToLower(k), strings.ToLower(t.Name)); ok {
					hit = true
				}
			}
			if !hit {
				out = append(out, fmt.Sprintf("No stored key is called %s, so this holds for nothing yet.", k))
			}
		}
	}
	if r.Folder != "" {
		if _, err := os.Stat(r.Folder); err != nil {
			out = append(out, fmt.Sprintf("The folder %s doesn't exist.", tilde(r.Folder)))
		}
	}
	if r.TZ != nil {
		if z, err := a.ruleZone(); err == nil && z.Name != r.TZ.Name {
			out = append(out, fmt.Sprintf("Its times are in %s, not this Mac's zone (%s).", r.TZ.Name, z.Name))
		}
	}
	switch {
	case r.Who == "nobody":
		out = append(out, "It would also hold for your own background jobs.")
	case !r.AgentsOnly():
		out = append(out, "It would also hold for you.")
	}
	return out
}

// replayRule says what r alone would have done with the uses in the log of
// the last days. Rates aren't counted again.
func (a *App) replayRule(r *rules.Rule, days int) string {
	if r.Who == "nobody" {
		return "The log doesn't say which uses had nobody at the Mac, so what it would have done can't be told."
	}
	es, err := audit.Read(audit.Filter{Since: a.Now().Add(-time.Duration(days) * 24 * time.Hour), Event: "access", Old: days > 7})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ""
	}
	set := &rules.Set{Source: "the proposed rule", Rules: []rules.Rule{*r}}
	f, _ := a.load()
	var zone *rules.Zone
	if z, err := a.ruleZone(); err == nil {
		zone = &z
	}
	count := map[string]int{}
	byCmd := map[string]int{}
	for _, e := range es {
		if e.Via != "run" && e.Via != "shim" && e.Via != "mcp" || e.Command == "" {
			continue
		}
		w := ruleWords(e.Command)
		if len(w) == 0 {
			continue
		}
		act := rules.Classify(w[0], w[1:])
		who := rules.Who{}
		if e.Actor != "" && e.Actor != "human" {
			who.Agent = e.Actor
		}
		for _, k := range e.Tokens {
			prov := ""
			if f != nil {
				if t := f.Get(k); t != nil {
					prov = t.Provider
				}
			}
			res := rules.Decide([]*rules.Set{set}, rules.Use{Key: k, Provider: prov, Action: act, Who: who, Folder: e.Cwd, Now: e.Time, Zone: zone})
			if !res.Ruled || res.Decision.Kind == rules.Allow {
				continue
			}
			kind := "asked"
			switch res.Decision.Kind {
			case rules.Deny, rules.Approve:
				kind = "refused"
			case rules.Notify:
				kind = "told you about"
			}
			count[kind]++
			byCmd[act.Label]++
		}
	}
	if len(count) == 0 {
		return fmt.Sprintf("Over the last %d days it would have changed nothing.", days)
	}
	var parts []string
	for _, k := range []string{"refused", "asked", "told you about"} {
		if n := count[k]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %s", k, plural(n, "use")))
		}
	}
	var cmds []string
	for c := range byCmd {
		cmds = append(cmds, c)
	}
	sort.Slice(cmds, func(i, j int) bool {
		return byCmd[cmds[i]] > byCmd[cmds[j]] || byCmd[cmds[i]] == byCmd[cmds[j]] && cmds[i] < cmds[j]
	})
	if len(cmds) > 3 {
		cmds = cmds[:3]
	}
	return fmt.Sprintf("Over the last %d days it would have %s (%s).", days, strings.Join(parts, " and "), strings.Join(cmds, ", "))
}

// proposalAlert tells the user about a proposal: kind "proposal", with its id.
func (a *App) proposalAlert(p *proposal, why string) {
	it := alerts.Item{ID: audit.NewID(), Kind: "proposal", At: a.Now().UTC(), Who: p.Agent, Why: why, Session: p.Session, Proposal: p.ID}
	_ = alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool { s.Tell(it); return true })
}

// entryFor is how a rule an agent added is written in rules.toml.
func entryFor(p *proposal) string {
	who := firstNonEmpty(p.Agent, "a person")
	conv := ""
	if p.Session != "" {
		conv = " · conversation " + shortID(p.Session)
	}
	return fmt.Sprintf("# proposal %s · added by %s%s · %s · undo: ocluso rules undo %s\n# rule: %s\n%s",
		p.ID, who, conv, p.At.Format("2006-01-02 15:04 UTC"), p.ID, strings.ReplaceAll(p.Sentence, "\n", " "), p.Rule)
}

// addAgentRule writes p's rule into the block of rules.toml for rules agents
// added. The file must still read afterwards.
func addAgentRule(p *proposal, home string) error {
	cur, err := os.ReadFile(rulesPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	src := string(cur)
	entry := entryFor(p)
	if i := strings.Index(src, "\n"+agentEnd); i >= 0 || strings.HasPrefix(src, agentEnd) {
		if i < 0 {
			i = 0
		} else {
			i++
		}
		src = src[:i] + entry + src[i:]
	} else {
		if src != "" && !strings.HasSuffix(src, "\n") {
			src += "\n"
		}
		src += "\n" + agentBegin + "\n" + entry + agentEnd + "\n"
	}
	return writeRules(src, home)
}

// writeRules writes rules.toml, if it still reads.
func writeRules(src, home string) error {
	if _, err := rules.Parse(src, rules.FileName, home); err != nil {
		return fmt.Errorf("not changed: the rules would no longer read: %w", err)
	}
	if err := config.EnsureDir(); err != nil {
		return err
	}
	tmp := rulesPath() + ".new"
	if err := os.WriteFile(tmp, []byte(src), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, rulesPath())
}

// removeAgentRule takes p's entry out of the block, and the block if it is
// then empty.
func removeAgentRule(id, home string) error {
	cur, err := os.ReadFile(rulesPath())
	if err != nil {
		return err
	}
	lines := strings.Split(string(cur), "\n")
	start, end := -1, -1
	for i, l := range lines {
		switch {
		case start < 0 && strings.HasPrefix(l, "# proposal "+id+" "):
			start = i
		case start >= 0 && (strings.HasPrefix(l, "# proposal ") || l == agentEnd):
			end = i
		}
		if end >= 0 {
			break
		}
	}
	if start < 0 || end < 0 {
		return fmt.Errorf("proposal %s is no longer in %s", id, rules.FileName)
	}
	lines = append(lines[:start], lines[end:]...)
	src := strings.Join(lines, "\n")
	src = strings.Replace(src, "\n"+agentBegin+"\n"+agentEnd+"\n", "\n", 1)
	return writeRules(src, home)
}

// --- the commands ------------------------------------------------------------

func (a *App) rulesPropose(p *args) error {
	in := proposeInput{Why: p.str("why")}
	for name, dst := range map[string]*int{"replaces": &in.Replaces, "remove": &in.Remove} {
		if v := p.str(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return usagef("--%s takes a rule's number, as ocluso rules explain shows it", name)
			}
			*dst = n
		}
	}
	if in.Remove == 0 {
		b, err := io.ReadAll(io.LimitReader(a.Stdin, 16<<10))
		if err != nil {
			return err
		}
		in.Text = string(b)
	}
	msg, pr, err := a.propose(in)
	if err != nil {
		return err
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"message": msg, "id": pr.ID, "state": pr.State})
	}
	a.printf("%s\n", msg)
	if !a.Agent {
		a.printf("\n%s", a.confirmation(pr, false))
	}
	return nil
}

// confirmation is ocluso's own account of a proposal. What gets less strict
// comes first, in red on a terminal. The agent's words are labelled as such.
func (a *App) confirmation(p *proposal, color bool) string {
	var b strings.Builder
	who := "you"
	if p.Agent != "" {
		who = firstNonEmpty(agentNames[p.Agent], p.Agent)
		if p.Session != "" {
			who += " (conversation " + shortID(p.Session) + ")"
		}
	}
	fmt.Fprintf(&b, "Proposal %s from %s, %s. %s\n", p.ID, who, a.inZone(p.At).Format("2 Jan 15:04"), stateWords(p))
	if p.Less != "" {
		line := "  Less strict: " + p.Less
		if color {
			line = "\x1b[31m" + line + "\x1b[0m"
		}
		b.WriteString(line + "\n")
	}
	if p.Kind == "remove" {
		fmt.Fprintf(&b, "  Removes rule %d:\n%s\n", p.Target, indent(p.TargetRule, "    "))
	} else {
		fmt.Fprintf(&b, "  %s\n", p.Sentence)
		fmt.Fprintf(&b, "  As ocluso would write it:\n%s", indent(p.Rule, "    "))
		if p.Kind == "replace" {
			fmt.Fprintf(&b, "  In place of rule %d:\n%s\n", p.Target, indent(p.TargetRule, "    "))
		}
	}
	if p.Replay != "" {
		fmt.Fprintf(&b, "  %s\n", p.Replay)
	}
	for _, w := range p.Warnings {
		fmt.Fprintf(&b, "  Warning: %s\n", w)
	}
	if p.Why != "" {
		fmt.Fprintf(&b, "  It says (its own words, not checked): %q\n", printable(p.Why))
	}
	return b.String()
}

func stateWords(p *proposal) string {
	switch p.State {
	case "applied":
		return "Added at once (stricter, for agents only); signed in at the next ocluso rules apply. Undo: ocluso rules undo " + p.ID
	case "waiting":
		return "Waiting for you: ocluso rules accept " + p.ID + " (Touch ID) or ocluso rules decline " + p.ID
	}
	return upperFirst(p.State) + "."
}

func indent(s, pre string) string {
	var out []string
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		out = append(out, pre+l)
	}
	return strings.Join(out, "\n") + "\n"
}

func (a *App) rulesProposals(p *args) error {
	ps := readProposals()
	sort.SliceStable(ps, func(i, j int) bool { return ps[i].At.After(ps[j].At) })
	if p.has("json") {
		if ps == nil {
			ps = []proposal{}
		}
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"proposals": ps})
	}
	if len(ps) == 0 {
		a.printf("No proposals. AI agents can propose rules with ocluso rules propose, or the MCP tool propose_rule.\n")
		return nil
	}
	color := a.atTerminal()
	shown := 0
	for i := range ps {
		if ps[i].State != "waiting" && ps[i].State != "applied" && a.Now().Sub(ps[i].At) > 7*24*time.Hour {
			continue
		}
		a.printf("%s\n", a.confirmation(&ps[i], color))
		shown++
	}
	if shown == 0 {
		a.printf("No proposals in the last 7 days.\n")
	}
	return nil
}

func (a *App) findProposal(id string) (*proposal, error) {
	for _, p := range readProposals() {
		if p.ID == id {
			return &p, nil
		}
	}
	return nil, fmt.Errorf("no proposal %s; ocluso rules proposals lists them", id)
}

func (a *App) setProposal(id, state string) error {
	return updateProposals(func(ps *[]proposal) error {
		for i := range *ps {
			if (*ps)[i].ID == id {
				(*ps)[i].State, (*ps)[i].Done = state, a.Now().UTC()
			}
		}
		return nil
	})
}

// rulesAccept applies a waiting proposal, signed with Touch ID.
func (a *App) rulesAccept(p *args) error {
	if err := a.refuseAgent("accepting a rule proposal"); err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return usagef("usage: ocluso rules accept ID")
	}
	pr, err := a.findProposal(p.pos[0])
	if err != nil {
		return err
	}
	if pr.State != "waiting" {
		return fmt.Errorf("proposal %s is %s, not waiting", pr.ID, pr.State)
	}
	a.printf("%s\n", a.confirmation(pr, a.atTerminal()))
	home := config.Home()
	before, rerr := os.ReadFile(rulesPath())
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return rerr
	}
	switch pr.Kind {
	case "add":
		err = addAgentRule(pr, home)
	default:
		_, text, e := ruleAt(string(before), pr.Target, home)
		if e != nil || text != pr.TargetRule {
			return fmt.Errorf("rule %d changed since it was proposed, so the proposal can't be applied; decline it: ocluso rules decline %s", pr.Target, pr.ID)
		}
		err = replaceRule(string(before), pr, home)
	}
	if err != nil {
		return err
	}
	reason := "apply a rule change an AI agent proposed: " + firstNonEmpty(pr.Less, pr.Sentence)
	if err := a.rulesApplyWith(reason); err != nil {
		if rerr == nil {
			_ = os.WriteFile(rulesPath(), before, 0o600)
		} else {
			_ = os.Remove(rulesPath())
		}
		return fmt.Errorf("not accepted: %w", err)
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "rules: accepted proposal " + pr.ID + ": " + firstNonEmpty(pr.Less, pr.Sentence)})
	return a.setProposal(pr.ID, "accepted")
}

// replaceRule puts p's rule in place of its target, or removes the target.
func replaceRule(src string, p *proposal, home string) error {
	lines := strings.Split(src, "\n")
	for _, sp := range rules.RuleSpans(src) {
		if sp.Index != p.Target {
			continue
		}
		end := sp.End
		for end > sp.Start && strings.TrimSpace(lines[end-1]) == "" {
			end--
		}
		var mid []string
		if p.Kind == "replace" {
			mid = strings.Split(strings.TrimRight(entryFor(p), "\n"), "\n")
		}
		out := append(append(append([]string{}, lines[:sp.Start]...), mid...), lines[end:]...)
		return writeRules(strings.Join(out, "\n"), home)
	}
	return fmt.Errorf("rule %d is gone", p.Target)
}

func (a *App) rulesDecline(p *args) error {
	if err := a.refuseAgent("declining a rule proposal"); err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return usagef("usage: ocluso rules decline ID")
	}
	pr, err := a.findProposal(p.pos[0])
	if err != nil {
		return err
	}
	if pr.State != "waiting" {
		return fmt.Errorf("proposal %s is %s, not waiting", pr.ID, pr.State)
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "rules: declined proposal " + pr.ID})
	a.printf("Declined %s. Nothing changed.\n", pr.ID)
	return a.setProposal(pr.ID, "declined")
}

// rulesUndo takes out a rule an agent added at once. No Touch ID: it only
// goes back to what the user had.
func (a *App) rulesUndo(p *args) error {
	if err := a.refuseAgent("undoing a rule"); err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return usagef("usage: ocluso rules undo ID")
	}
	pr, err := a.findProposal(p.pos[0])
	if err != nil {
		return err
	}
	if pr.State != "applied" {
		return fmt.Errorf("proposal %s is %s; only rules agents added at once can be undone. To change a rule: edit rules.toml and ocluso rules apply", pr.ID, pr.State)
	}
	if err := removeAgentRule(pr.ID, config.Home()); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "rules: undid proposal " + pr.ID + ": " + pr.Sentence})
	a.printf("Undone: %s\n", pr.Sentence)
	return a.setProposal(pr.ID, "undone")
}

// proposeFromMCP builds the [[rule]] from the tool's fields.
func proposeFromMCP(args map[string]any) (proposeInput, error) {
	in := proposeInput{}
	var b strings.Builder
	b.WriteString("[[rule]]\n")
	switch on := args["enabled"].(type) {
	case nil:
	case bool:
		fmt.Fprintf(&b, "enabled = %v\n", on)
	default:
		return in, errors.New("enabled: true or false")
	}
	for _, k := range []string{"keys", "provider", "class", "command", "action", "who", "folder", "when", "tz", "rate", "decision", "then"} {
		v, ok := args[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			if x != "" {
				fmt.Fprintf(&b, "%s = %s\n", k, strconv.Quote(x))
			}
		case []any:
			var q []string
			for _, e := range x {
				s, ok := e.(string)
				if !ok {
					return in, fmt.Errorf("%s: a list of strings", k)
				}
				q = append(q, strconv.Quote(s))
			}
			if len(q) > 0 {
				fmt.Fprintf(&b, "%s = [%s]\n", k, strings.Join(q, ", "))
			}
		default:
			return in, fmt.Errorf("%s: a string or a list of strings", k)
		}
	}
	num := func(k string) (int, error) {
		v, ok := args[k]
		if !ok || v == nil {
			return 0, nil
		}
		f, ok := v.(float64)
		if !ok || f < 1 || f != float64(int(f)) {
			return 0, fmt.Errorf("%s: a rule's number", k)
		}
		return int(f), nil
	}
	var err error
	if in.Replaces, err = num("replaces"); err != nil {
		return in, err
	}
	if in.Remove, err = num("remove"); err != nil {
		return in, err
	}
	if in.Remove == 0 {
		in.Text = b.String()
	}
	in.Why, _ = args["why"].(string)
	return in, nil
}

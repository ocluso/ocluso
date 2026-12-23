package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/rules"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// Replay: run rules over the activity log already kept, and say what they
// would have done. A new rule otherwise only counts from now on; with a replay
// the "Just tell me for a week" suggestion and a rule an agent drafted can show
// what they would have caught before a person turns them on.
//
//	ocluso rules test --replay 7d                 rules.toml as it counts now
//	ocluso rules test --replay 7d --file draft.toml
//	ocluso rules test --replay 7d --file - < rule.toml
//	ocluso rules test --replay 7d --proposal ID
//
// It only reads: no rule, key, rate count, Touch ID window or alert changes.
// Every use of a key the log kept (event access, and denied for what was
// refused before it ran) is classified again by today's packs and decided by
// the rules given, as if they were in force (watch mode is ignored) and the
// person had said yes to every Touch ID. Approximations, said in the output:
// rates and Touch ID windows are counted per conversation (an agent's) or per
// parent process (a person's terminal); a pause holds until the end; "nobody at
// the Mac" and a conversation's project aren't in the log, so they aren't
// replayed.

// replaySpec is what to replay.
type replaySpec struct {
	window time.Duration
	words  string // "7d", as given
	sets   []*rules.Set
	own    bool   // add ocluso's own rules for GitHub keys that can push, as using a key does
	key    string // only this key
	source string // what is replayed, in words
}

// replayGroup is one command, key and outcome, with how often.
type replayGroup struct {
	// Outcome: refuse, ask (Touch ID), pause (the conversation's keys), notify.
	Outcome  string    `json:"outcome"`
	Decision string    `json:"decision"` // deny, touch-id each, touch-id 1h, approve, notify, paused…
	Command  string    `json:"command"`  // the label: "gh secret set"
	Class    string    `json:"class"`
	Key      string    `json:"key"`
	Who      []string  `json:"who"` // "you" or agents' names
	Times    int       `json:"times"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Because  []string  `json:"because,omitempty"`
}

// replayReport is the whole answer, for --json.
type replayReport struct {
	Window string    `json:"window"`
	Since  time.Time `json:"since"`
	Rules  string    `json:"rules"`
	// Uses is how many uses of a key were looked at (one command with two keys is two).
	Uses     int `json:"uses"`
	Refused  int `json:"refused"`
	Asked    int `json:"asked"`
	Covered  int `json:"covered"` // would have gone through on an earlier Touch ID's window
	Paused   int `json:"paused"`  // conversations whose keys a rule would have paused
	Notified int `json:"notified"`
	// Groups: refuse first, then ask, pause, notify; most often first.
	Groups []replayGroup `json:"groups"`
	Notes  []string      `json:"notes,omitempty"`
	// Watch: the rules replayed are in watch mode, so today they only record.
	Watch bool `json:"watch"`
}

var outcomeOrder = map[string]int{"refuse": 0, "ask": 1, "pause": 2, "notify": 3}

// parseReplay reads "7d", "36h" or "7" (days), from 1 hour to 90 days.
func parseReplay(s string) (time.Duration, error) {
	bad := usagef("--replay takes how far back: 7d, 36h or 30 (days), from 1h to 90d")
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, bad
	}
	var d time.Duration
	if n, err := strconv.Atoi(strings.TrimSuffix(s, "d")); err == nil {
		d = time.Duration(n) * 24 * time.Hour
	} else if v, err := time.ParseDuration(s); err == nil {
		d = v
	} else {
		return 0, bad
	}
	if d < time.Hour || d > 90*24*time.Hour {
		return 0, bad
	}
	return d, nil
}

// rulesReplay is `ocluso rules test --replay`.
func (a *App) rulesReplay(p *args) error {
	if len(p.after) > 0 {
		return usagef("give --replay or a command after --, not both")
	}
	if p.has("file") && p.has("proposal") {
		return usagef("give --file or --proposal, not both")
	}
	w, err := parseReplay(p.str("replay"))
	if err != nil {
		return err
	}
	sp := replaySpec{window: w, words: p.str("replay"), key: p.str("key")}
	home := config.Home()
	switch {
	case p.has("file"):
		name := p.str("file")
		var src []byte
		if name == "-" || name == "" {
			if a.Stdin == nil {
				return usagef("--file - reads the rules from standard input, and there is none")
			}
			src, err = io.ReadAll(io.LimitReader(a.Stdin, 1<<20))
			name = "the rules on standard input"
		} else {
			src, err = os.ReadFile(name)
		}
		if err != nil {
			return err
		}
		s, err := rules.Parse(string(src), name, home)
		if err != nil {
			return err
		}
		sp.sets, sp.source = []*rules.Set{s}, tilde(name)
	case p.has("proposal"):
		id := p.str("proposal")
		var found *proposal
		for _, o := range readProposals() {
			if o.ID == id {
				o := o
				found = &o
			}
		}
		switch {
		case found == nil:
			return fmt.Errorf("no proposal %s (ocluso rules proposals lists them)", id)
		case found.Rule == "":
			return fmt.Errorf("proposal %s removes rule %d; replay the file without it with --file", id, found.Target)
		}
		r, err := draftRule(found.Rule, home)
		if err != nil {
			return err
		}
		sp.sets, sp.source = []*rules.Set{{Source: "proposal " + id, Rules: []rules.Rule{*r}}}, "proposal "+id
	default:
		sets, err := a.ruleSets()
		if err != nil {
			return err
		}
		sp.sets, sp.own, sp.source = sets, true, rules.FileName
	}
	rep, err := a.replay(sp)
	if err != nil {
		return err
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(rep)
	}
	a.printReplay(rep)
	return nil
}

// replayAsker is who a rate, a Touch ID window and a pause are counted for:
// the conversation for an agent that names one, else the parent process.
func replayAsker(e audit.Entry) string {
	if e.Actor != "" && e.Actor != "human" && e.Session != "" {
		return "session:" + e.Session
	}
	return firstNonEmpty(e.Actor, "human") + ":" + firstNonEmpty(e.Parent, "?")
}

// replayed reports whether a log entry is a use of a key by a command: what
// a replay looks at.
func replayed(e audit.Entry) bool {
	if e.Event != "access" && e.Event != "denied" || e.Command == "" || len(e.Tokens) == 0 {
		return false
	}
	return e.Via == "run" || e.Via == "shim" || e.Via == "mcp"
}

// replay decides every use the log kept since the window by sp's rules.
func (a *App) replay(sp replaySpec) (*replayReport, error) {
	now := a.Now()
	since := now.Add(-sp.window)
	rep := &replayReport{Window: sp.words, Since: since.UTC(), Rules: sp.source, Groups: []replayGroup{}, Watch: len(sp.sets) > 0 && watching(sp.sets)}
	es, err := audit.Read(audit.Filter{Since: since, Old: sp.window > 7*24*time.Hour})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// As if in force: watch mode is what is being decided about.
	sets := make([]*rules.Set, 0, len(sp.sets))
	for _, s := range sp.sets {
		if s == nil {
			continue
		}
		c := *s
		c.Watch = false
		sets = append(sets, &c)
	}
	f, _ := a.load()
	var zone *rules.Zone
	if z, err := a.ruleZone(); err == nil {
		zone = &z
	}
	sort.SliceStable(es, func(i, j int) bool { return es[i].Time.Before(es[j].Time) })

	rates := map[string][]rules.Count{}
	windows := map[string]time.Time{} // asker|key|class → until
	paused := map[string]string{}     // asker → why
	remotes := map[string]string{}
	groups := map[string]*replayGroup{}
	add := func(outcome, decision string, act rules.Action, key, who string, at time.Time, because []string) {
		id := outcome + "|" + decision + "|" + act.Label + "|" + key
		g := groups[id]
		if g == nil {
			g = &replayGroup{Outcome: outcome, Decision: decision, Command: act.Label, Class: act.Class.String(), Key: key, First: at.UTC(), Because: because}
			groups[id] = g
		}
		g.Times++
		g.Last = at.UTC()
		if !containsStr(g.Who, who) {
			g.Who = append(g.Who, who)
		}
	}
	nobody := false
	for _, s := range sets {
		for _, x := range s.Rules {
			nobody = nobody || x.Who == "nobody"
		}
		for _, k := range s.Keys {
			nobody = nobody || k.Table("nobody") != nil
			for _, x := range k.Rules {
				nobody = nobody || x.Who == "nobody"
			}
		}
	}

	for _, e := range es {
		if !replayed(e) {
			continue
		}
		w := ruleWords(e.Command)
		if len(w) == 0 {
			continue
		}
		act := rules.Classify(w[0], w[1:])
		who := rules.Who{Remote: e.Remote != ""}
		whoName := "you"
		if e.Actor != "" && e.Actor != "human" {
			who.Agent, whoName = e.Actor, e.Actor
		}
		asker := replayAsker(e)
		counted := map[string]bool{} // a command with several keys counts once for a rate
		rate := func(x *rules.Rule) bool {
			id := x.ID("") + "|" + asker
			if v, ok := counted[id]; ok {
				return v
			}
			repo := ""
			if x.Rate.Repos {
				repo = rules.RepoOf(act, func(name string) string {
					k := e.Cwd + "\x00" + name
					if v, ok := remotes[k]; ok {
						return v
					}
					v := remoteOnDisk(e.Cwd, name)
					remotes[k] = v
					return v
				})
			}
			var hit bool
			hit, rates[id] = x.Rate.Reached(rates[id], e.Time, repo)
			counted[id] = hit
			return hit
		}
		for _, key := range e.Tokens {
			if sp.key != "" && key != sp.key {
				continue
			}
			rep.Uses++
			if why, ok := paused[asker]; ok {
				rep.Refused++
				add("refuse", "paused", act, key, whoName, e.Time, []string{why})
				continue
			}
			var t *store.Token
			prov := ""
			if f != nil {
				if t = f.Get(key); t != nil {
					prov = t.Provider
				}
			}
			u := rules.Use{Key: key, Provider: prov, Action: act, Who: who, Folder: e.Cwd, Now: e.Time, Zone: zone, Rate: rate}
			var r rules.Result
			if sp.own {
				r, _, _ = a.decide(t, sets, u)
			} else {
				r = rules.Decide(sets, u)
			}
			if !r.Ruled {
				continue
			}
			d := r.Decision.String()
			switch {
			case r.RemoteRefused:
				rep.Refused++
				add("refuse", "refuse ("+d+", over SSH)", act, key, whoName, e.Time, r.Because)
			case r.Decision.Kind == rules.Deny, r.Decision.Kind == rules.Approve:
				rep.Refused++
				add("refuse", d, act, key, whoName, e.Time, r.Because)
			case r.Decision.Asks():
				scope := asker + "|" + key + "|" + act.Class.String()
				if until, ok := windows[scope]; ok && r.Decision.Kind == rules.TouchID && e.Time.Before(until) {
					rep.Covered++
					break
				}
				rep.Asked++
				add("ask", d, act, key, whoName, e.Time, r.Because)
				if r.Decision.Kind == rules.TouchID && r.Decision.Window > 0 {
					windows[scope] = e.Time.Add(r.Decision.Window)
				}
			case r.Decision.Kind == rules.Notify:
				rep.Notified++
				add("notify", d, act, key, whoName, e.Time, r.Because)
			}
			for _, then := range r.Then {
				switch then {
				case "notify":
					if r.Decision.Kind != rules.Notify {
						rep.Notified++
						add("notify", "then notify", act, key, whoName, e.Time, r.Because)
					}
				case "pause":
					// As using a key does: only an agent's conversation that names itself.
					if who.Agent != "" && e.Session != "" {
						if _, ok := paused[asker]; !ok {
							paused[asker] = "the conversation was paused by " + strings.Join(r.Because, "; ")
							rep.Paused++
							add("pause", "pause", act, key, whoName, e.Time, r.Because)
						}
					}
				}
			}
		}
	}
	for _, g := range groups {
		rep.Groups = append(rep.Groups, *g)
	}
	sort.Slice(rep.Groups, func(i, j int) bool {
		x, y := rep.Groups[i], rep.Groups[j]
		if outcomeOrder[x.Outcome] != outcomeOrder[y.Outcome] {
			return outcomeOrder[x.Outcome] < outcomeOrder[y.Outcome]
		}
		if x.Times != y.Times {
			return x.Times > y.Times
		}
		if x.Command != y.Command {
			return x.Command < y.Command
		}
		return x.Key < y.Key
	})
	if nobody {
		rep.Notes = append(rep.Notes, "The log doesn't say which uses had nobody at the Mac, so rules for nobody are counted as not holding.")
	}
	for _, s := range sets {
		if s.Project != "" {
			rep.Notes = append(rep.Notes, "A conversation keeping to its project (project = \""+s.Project+"\") isn't replayed.")
			break
		}
	}
	if rep.Paused > 0 {
		rep.Notes = append(rep.Notes, "After a pause, the rest of that conversation is counted as refused, as if you never resumed it.")
	}
	if rep.Covered > 0 || rep.Asked > 0 {
		rep.Notes = append(rep.Notes, "Touch ID is counted as if you said yes each time; a window like touch-id 1h covers the same conversation or terminal, key and class.")
	}
	return rep, nil
}

// remoteOnDisk reads a remote's address from the repository at or above
// dir, from its config file. Not through git: on a Mac with ocluso, git on
// the PATH is ocluso's shim, and a replay must not use a key or log.
func remoteOnDisk(dir, name string) string {
	for d := filepath.Clean(dir); d != "" && filepath.IsAbs(d); d = filepath.Dir(d) {
		g := filepath.Join(d, ".git")
		st, err := os.Stat(g)
		if err == nil {
			if !st.IsDir() { // a worktree: gitdir: PATH, whose commondir has the config
				b, err := os.ReadFile(g)
				if err != nil {
					return ""
				}
				p, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
				if !ok {
					return ""
				}
				if !filepath.IsAbs(p) {
					p = filepath.Join(d, p)
				}
				g = p
				if c, err := os.ReadFile(filepath.Join(g, "commondir")); err == nil {
					cd := strings.TrimSpace(string(c))
					if !filepath.IsAbs(cd) {
						cd = filepath.Join(g, cd)
					}
					g = cd
				}
			}
			return remoteInConfig(filepath.Join(g, "config"), name)
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	return ""
}

// remoteInConfig finds url = in [remote "name"] of a git config file.
func remoteInConfig(path, name string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	in := false
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[") {
			in = strings.EqualFold(strings.Join(strings.Fields(l), " "), "[remote \""+name+"\"]")
			continue
		}
		if k, v, ok := strings.Cut(l, "="); in && ok && strings.EqualFold(strings.TrimSpace(k), "url") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

var outcomeTitles = map[string]string{
	"refuse": "Refused",
	"ask":    "Asked for Touch ID",
	"pause":  "Paused the conversation's keys",
	"notify": "Told you",
}

// printReplay says a replay in words.
func (a *App) printReplay(rep *replayReport) {
	span := rep.Window
	if n, err := strconv.Atoi(strings.TrimSuffix(span, "d")); err == nil {
		span = plural(n, "day")
	}
	a.printf("Replaying %s over the last %s (since %s), %s of keys in the log.\n", rep.Rules, span, rep.Since.Local().Format("Mon 2 Jan 15:04"), plural(rep.Uses, "use"))
	if rep.Watch {
		a.printf("These rules are in watch mode, so today they only record. This is what they would do in force.\n")
	}
	if len(rep.Groups) == 0 {
		a.printf("\nThey would have changed nothing.\n")
	} else {
		var parts []string
		if rep.Refused > 0 {
			parts = append(parts, "refused "+plural(rep.Refused, "use"))
		}
		if rep.Asked > 0 {
			s := "asked for Touch ID " + plural(rep.Asked, "time")
			if rep.Covered > 0 {
				s += fmt.Sprintf(" (%d more within an earlier Touch ID's window)", rep.Covered)
			}
			parts = append(parts, s)
		}
		if rep.Paused > 0 {
			parts = append(parts, "paused "+plural(rep.Paused, "conversation"))
		}
		if rep.Notified > 0 {
			parts = append(parts, "told you about "+plural(rep.Notified, "use"))
		}
		a.printf("\nThey would have %s.\n", strings.Join(parts, ", "))
		last := ""
		for _, g := range rep.Groups {
			if g.Outcome != last {
				a.printf("\n%s\n", outcomeTitles[g.Outcome])
				last = g.Outcome
			}
			a.printf("  %4d× %-24s %-7s %-20s %s  by %s\n", g.Times, g.Command, g.Class, g.Key, g.Decision, strings.Join(g.Who, ", "))
		}
	}
	for _, n := range rep.Notes {
		a.printf("\nNote: %s", n)
	}
	if len(rep.Notes) > 0 {
		a.printf("\n")
	}
	a.printf("\nNothing was changed.\n")
}

// replayRule says in one sentence what r alone would have done with the uses
// in the log of the last days, for a proposal.
func (a *App) replayRule(r *rules.Rule, days int) string {
	if r.Who == "nobody" {
		return "The log doesn't say which uses had nobody at the Mac, so what it would have done can't be told."
	}
	rep, err := a.replay(replaySpec{window: time.Duration(days) * 24 * time.Hour, words: strconv.Itoa(days) + "d",
		sets: []*rules.Set{{Source: "the proposed rule", Rules: []rules.Rule{*r}}}, source: "the proposed rule"})
	if err != nil {
		return ""
	}
	if len(rep.Groups) == 0 {
		return fmt.Sprintf("Over the last %d days it would have changed nothing.", days)
	}
	var parts []string
	if rep.Refused > 0 {
		parts = append(parts, "refused "+plural(rep.Refused, "use"))
	}
	if rep.Asked > 0 {
		parts = append(parts, "asked "+plural(rep.Asked, "use"))
	}
	if rep.Paused > 0 {
		parts = append(parts, "paused "+plural(rep.Paused, "conversation"))
	}
	if rep.Notified > 0 {
		parts = append(parts, "told you about "+plural(rep.Notified, "use"))
	}
	byCmd := map[string]int{}
	for _, g := range rep.Groups {
		byCmd[g.Command] += g.Times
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

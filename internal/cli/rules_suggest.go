package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/rules"
)

// `ocluso rules suggest` drafts rules from what the log says keys were used
// for: most keys only ever read, and that shows. It writes nothing; the person
// reads the draft, puts it in rules.toml and applies it.

type suggestUse struct {
	Key     string         `json:"key"`
	People  map[string]int `json:"people"` // class -> uses
	Agents  map[string]int `json:"agents"`
	Unknown int            `json:"unsorted"` // uses whose command ocluso can't sort
}

func (k *suggestUse) total() int {
	n := k.Unknown
	for _, m := range []map[string]int{k.People, k.Agents} {
		for _, v := range m {
			n += v
		}
	}
	return n
}

func (a *App) rulesSuggest(p *args) error {
	days := 30
	if v := p.str("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 90 {
			return usagef("--days takes 1 to 90")
		}
		days = n
	}
	since := a.Now().Add(-time.Duration(days) * 24 * time.Hour)
	es, err := audit.Read(audit.Filter{Since: since, Event: "access", Old: days > 7})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	byKey := map[string]*suggestUse{}
	for _, e := range es {
		if e.Via != "run" && e.Via != "shim" && e.Via != "mcp" || e.Command == "" {
			continue
		}
		w := ruleWords(e.Command)
		if len(w) == 0 {
			continue
		}
		c := rules.Classify(w[0], w[1:]).Class
		for _, t := range e.Tokens {
			k := byKey[t]
			if k == nil {
				k = &suggestUse{Key: t, People: map[string]int{}, Agents: map[string]int{}}
				byKey[t] = k
			}
			switch {
			case c == rules.None:
			case c == rules.Unknown:
				k.Unknown++
			case e.Actor != "" && e.Actor != "human":
				k.Agents[c.String()]++
			default:
				k.People[c.String()]++
			}
		}
	}
	var keys []*suggestUse
	for _, k := range byKey {
		if k.total() > 0 {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Key < keys[j].Key })
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"days": days, "keys": keys, "draft": suggestDraft(keys, days)})
	}
	if len(keys) == 0 {
		a.printf("In the last %d days no key was used through ocluso by a command it could sort, so there is nothing to draft from.\n", days)
		return nil
	}
	a.printf("%s", suggestDraft(keys, days))
	return nil
}

// suggestDraft writes rules from the uses: reads go through; a class that
// was never used asks every time, so that it can't start unseen; agents get
// no class they never used.
func suggestDraft(keys []*suggestUse, days int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Drafted by ocluso rules suggest from the last %d days of the log. Nothing was changed.\n", days)
	b.WriteString("# Check it, put it in ~/.config/ocluso/rules.toml, try it (ocluso rules test -- …), then: ocluso rules apply\n\n")
	b.WriteString("watch = true   # first watch for a week; then false\n")
	for _, k := range keys {
		sorted := k.total() - k.Unknown
		if sorted == 0 {
			fmt.Fprintf(&b, "\n# %s: %d uses, none by a command ocluso can sort (it knows gh and git). No rule drafted.\n", k.Key, k.Unknown)
			continue
		}
		n := func(c string) int { return k.People[c] + k.Agents[c] }
		fmt.Fprintf(&b, "\n[key.%s]   # %d reads, %d writes, %d admin", tomlKey(k.Key), n("read"), n("write"), n("admin"))
		if k.Unknown > 0 {
			fmt.Fprintf(&b, ", %d it can't sort", k.Unknown)
		}
		b.WriteString("\n")
		b.WriteString("read    = \"allow\"\n")
		if n("write") > 0 {
			b.WriteString("write   = \"touch-id 15m\"\n")
		} else {
			b.WriteString("write   = \"touch-id each\"   # never used for writing\n")
		}
		b.WriteString("admin   = \"touch-id each\"\n")
		b.WriteString("unknown = \"touch-id each\"\n")
		var agents []string
		used := 0
		for _, v := range k.Agents {
			used += v
		}
		if used > 0 {
			for _, c := range []string{"write", "admin"} {
				if k.Agents[c] == 0 {
					agents = append(agents, fmt.Sprintf("%s = \"deny\"   # AI agents never did this with it", c))
				}
			}
		} else {
			agents = append(agents, "write = \"deny\"   # no AI agent used this key", "admin = \"deny\"")
		}
		if len(agents) > 0 {
			fmt.Fprintf(&b, "\n[key.%s.agents]\n%s\n", tomlKey(k.Key), strings.Join(agents, "\n"))
		}
	}
	return b.String()
}

func tomlKey(s string) string {
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return strconv.Quote(s)
		}
	}
	return s
}

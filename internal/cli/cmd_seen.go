package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/checks"
	"github.com/ocluso/ocluso/internal/commitcheck"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/rcscan"
	"github.com/ocluso/ocluso/internal/redact"
	"github.com/ocluso/ocluso/internal/seen"
)

// cmdSeen answers "has an AI agent already seen this key?" from the
// conversations agents save on this machine.
func (a *App) cmdSeen(in []string) error {
	if err := a.refuseAgent("searching saved conversations"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	for _, n := range p.pos {
		if f.Get(n) == nil {
			return noToken(f, n)
		}
	}
	plan := &cleanupPlan{Skipped: []string{}}
	if !a.stdinTTY() {
		defer a.background()()
	}
	stored, err := a.storedValues(f, plan, func(n string) bool { return contains(p.pos, n) && a.stdinTTY() })
	if err != nil {
		return err
	}
	var secrets []redact.Secret
	names := []string{}
	for _, n := range sortedTokens(stored) {
		if len(p.pos) > 0 && !contains(p.pos, n) {
			continue
		}
		if !rcscan.Searchable(stored[n]) {
			plan.Skipped = append(plan.Skipped, n+": its value is too short or too ordinary to search for")
			continue
		}
		secrets = append(secrets, redact.Secret{Name: n, Value: stored[n]})
		names = append(names, n)
	}
	files, missed := seen.Files(config.Home())
	var size int64
	agents := map[string]bool{}
	for _, x := range files {
		size += x.Size
		agents[x.Agent] = true
	}
	if len(names) > 0 && len(files) > 0 {
		a.eprintf("Searching %.1f GB saved by %s. This only reads, on this machine.\n", float64(size)/1e9, strings.Join(keys(agents), ", "))
	}
	hits, unread := seen.Search(files, secrets)
	// Paths and folders come from other programs' files and can hold a key.
	// Every stored key is hidden, not only those searched for.
	all := []redact.Secret{}
	for n, v := range stored {
		if rcscan.Searchable(v) {
			all = append(all, redact.Secret{Name: n, Value: v})
		}
	}
	hide := commitcheck.NewFinder(all).Mask
	for i := range hits {
		hits[i].Path, hits[i].Folder = hide(hits[i].Path), hide(hits[i].Folder)
	}
	for _, u := range append(missed, unread...) {
		plan.Skipped = append(plan.Skipped, printable(hide(tilde(u)))+" could not be read")
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"searched": names, "agents": keys(agents), "hits": append([]seen.Hit{}, hits...), "skipped": plan.Skipped})
	}
	if len(files) == 0 && len(missed) == 0 {
		a.printf("No saved agent conversations found on this machine.\n")
		return nil
	}
	a.printf("\n")
	found := 0
	for _, n := range names {
		byAgent := map[string][]seen.Hit{}
		for _, h := range hits {
			if h.Token == n {
				byAgent[h.Agent] = append(byAgent[h.Agent], h)
			}
		}
		if len(byAgent) == 0 {
			a.printf("%-24s not found\n", n)
			continue
		}
		found++
		who := map[string]bool{}
		for g := range byAgent {
			who[g] = true
		}
		for i, g := range keys(who) {
			label := n
			if i > 0 {
				label = ""
			}
			a.printf("%-24s SEEN by %s\n", label, describeHits(g, byAgent[g]))
		}
		page := ""
		for _, x := range checks.All() {
			if t := f.Get(n); x.Name == t.Provider && t.APIURL == "" && x.Page != "" {
				page = " at " + x.Page
			}
		}
		a.printf("%-24s replace it%s, then: ocluso rotate %s --check\n", "", page, n)
	}
	for _, s := range plan.Skipped {
		a.printf("Not searched: %s\n", s)
	}
	if found > 0 {
		a.printf("\nA key in a conversation was most likely sent to the AI provider too.\n")
	}
	a.printf("\"Not found\" is no proof: deleted conversations, other machines and scrambled values can't be checked,\nand Cursor's database can split a value so that it is missed.\n")
	return nil
}

func describeHits(agent string, hs []seen.Hit) string {
	if agent == "Cursor" {
		return "Cursor, in its saved data"
	}
	var last time.Time
	folder := ""
	for _, h := range hs {
		if h.Last != nil && h.Last.After(last) {
			last, folder = *h.Last, h.Folder
		}
	}
	out := fmt.Sprintf("%s in %s, last on %s", agent, plural(len(hs), "conversation"), last.Local().Format("2 Jan 2006"))
	if folder != "" {
		out += " in " + printable(tilde(folder))
	}
	return out
}

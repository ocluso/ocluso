package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// alertView is an alert with what can be said now about the host in it.
type alertView struct {
	alerts.Item
	Place *checks.Place `json:"place,omitempty"`
	Cloud string        `json:"cloud,omitempty"` // "Azure": `alerts cloud` can look there
	// Group: host alerts of one program with one key at one company share it.
	// One answer can take them all: `alerts ok --group ID`.
	Group string      `json:"group,omitempty"`
	Owner *alertOwner `json:"owner,omitempty"`
}

// alertOwner is who runs an alert's host.
type alertOwner struct {
	Label string `json:"label"` // "AWS", or "tailscale.com"
	// Covers: an answer for the whole group also covers this company's other
	// services from now on, as it is a company Ocluso knows.
	Covers bool `json:"covers"`
	// Picked: a name a customer of it picked, such as a bucket. An answer for the company doesn't cover those.
	Picked bool `json:"picked,omitempty"`
}

// alertGroup is the group of a host alert, "" for any other.
func alertGroup(it *alerts.Item) (string, checks.Owner) {
	if it.Kind != "host" || len(it.Tokens) != 1 {
		return "", checks.Owner{}
	}
	o := checks.HostOwner(it.Host)
	return it.Tokens[0] + "|" + it.From + "|" + o.Name, o
}

// cmdAlerts shows what was new or refused, and takes the user's answer.
func (a *App) cmdAlerts(in []string) error {
	if err := a.refuseAgent("alerts"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"json", "", kBool}, {"all", "a", kBool}, {"show", "", kBool}, {"group", "", kBool}, {"remove", "", kString}}, false)
	if err != nil {
		return err
	}
	verb := ""
	if len(p.pos) > 0 {
		verb = p.pos[0]
	}
	asks, looks := verb == "ask", verb == "cloud"
	if verb != "" && verb != "ok" && verb != "allowed" && !asks && !looks || p.has("show") && !asks || p.has("group") && verb != "ok" && !asks || p.has("remove") && verb != "allowed" {
		return usagef("usage: ocluso alerts [--all] [--json], or: ocluso alerts ok [ID...], or: ocluso alerts ok --group ID, or: ocluso alerts ask [ID] [--group] [--show], or: ocluso alerts cloud [ID], or: ocluso alerts allowed [--remove ID]")
	}
	if verb == "ok" {
		// What is ok is told no more: a program that can't be traced to you
		// must not quiet what it does.
		if err := a.loosen("marking alerts as fine"); err != nil {
			return err
		}
	}
	if verb == "allowed" {
		return a.cmdAlertsAllowed(p)
	}
	if verb == "ok" && p.has("group") {
		return a.cmdAlertsOKGroup(p)
	}
	if verb == "" && !p.has("json") { // the app sweeps on its own, every minute
		a.sweep(true)
	}
	s, err := alerts.Load(alertsFile())
	if err != nil {
		return errors.New("the alerts can't be read; they start again with the next use of a key")
	}
	if s == nil {
		s = &alerts.State{}
	}
	if len(p.pos) == 0 || asks {
		fillAlerts(s.Items)
	}
	if asks {
		return a.cmdAlertsAsk(s, p)
	}
	if looks {
		return a.cmdAlertsCloud(s, p)
	}
	if len(p.pos) > 0 {
		n := 0
		if err := alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool {
			for i := range s.Items {
				if it := &s.Items[i]; it.Open && (len(p.pos) == 1 || contains(p.pos[1:], it.ID)) {
					it.Open = false
					n++
				}
			}
			return n > 0
		}); err != nil {
			return err
		}
		a.printf("%s marked as seen.\n", plural(n, "alert"))
		return nil
	}
	f, err := a.load()
	if err != nil {
		f = &store.File{} // then there is less to say about a host
	}
	items := []alertView{}
	for i := len(s.Items) - 1; i >= 0; i-- { // newest first
		if s.Items[i].Open || p.has("all") {
			v := alertView{Item: s.Items[i]}
			if v.Kind == "host" && len(v.Tokens) == 1 {
				v.Place = checks.PlaceOf(f.Get(v.Tokens[0]), v.Host)
				var o checks.Owner
				v.Group, o = alertGroup(&v.Item)
				v.Owner = &alertOwner{Label: o.Label, Covers: o.Known && v.From != "", Picked: o.Known && o.Resource}
			}
			if c, ok := cloudOf(&v.Item); ok && c.bin() != "" {
				v.Cloud = c.cloud
			}
			items = append(items, v)
		}
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"alerts": items, "allowed": allowedList(s)})
	}
	if len(items) == 0 {
		a.printf("Nothing new has used your keys, and nothing was refused.\n")
		return nil
	}
	shown := map[string]bool{}
	for _, it := range items {
		if it.Group != "" && it.Open && !shown[it.Group] {
			var same []alertView
			for _, x := range items {
				if x.Group == it.Group && x.Open {
					same = append(same, x)
				}
			}
			if len(same) > 1 {
				shown[it.Group] = true
				a.printAlertGroup(same)
				continue
			}
		}
		if it.Open && shown[it.Group] {
			continue
		}
		a.printf("%s  %s\n", it.At.Local().Format("2 Jan 15:04"), alertLine(it.Item))
		if it.Place != nil {
			a.printf("              %s\n", it.Place.Text)
		}
		if it.Kind == "new" && it.Why != "" {
			a.printf("              Look at this one: %s\n", it.Why)
		}

		if c := it.Cluster; c != nil {
			name, login := "", "the cluster this login was saved for"
			if len(c.Contexts) > 0 {
				name = shortenText(printable(strings.Join(c.Contexts, ", ")), 60) + ", "
			}
			if c.Unchecked {
				login = "the address this login was saved for, but the cluster's certificate is not checked"
			}
			a.printf("              to %s%s\n              %s\n", name, login, shortenText(printable(c.Server), 100))
			if it.Cloud != "" && it.Open {
				a.printf("              Is it yours? ocluso alerts cloud %s\n", it.ID)
			}
		} else if it.Command != "" {
			a.printf("              %s\n", shortenText(printable(it.Command), 100))
		}
		if where := firstNonEmpty(it.Path, it.Folder); where != "" {
			a.printf("              in %s\n", where)
		}
		if len(it.Chain) > 1 {
			a.printf("              started by %s\n", strings.Join(it.Chain, " < "))
		}
		if it.Kind == "remote" && it.Open {
			a.printf("              %s\n", remoteHelp(it.Item))
		}
	}
	a.printf("\nAll fine: ocluso alerts ok   Not you: ocluso hacked\n")
	return nil
}

// printAlertGroup shows the host alerts of one program with one key at one
// company as one, newest first.
func (a *App) printAlertGroup(l []alertView) {
	it := l[0]
	by := firstNonEmpty(it.From, "a command")
	if it.Who != "human" && it.Who != "" {
		by = actorName(audit.Entry{Actor: it.Who, Client: it.Client}) + "'s " + by
	}
	a.printf("%s  New hosts: %s connected to %d %s addresses while it had %s\n", it.At.Local().Format("2 Jan 15:04"), by, len(l), printable(it.Owner.Label), strings.Join(it.Tokens, ", "))
	place := func(x alertView) string {
		if x.Place == nil {
			return ""
		}
		return x.Place.Text
	}
	same := true // then it is said once, under the list
	for _, x := range l {
		same = same && place(x) == place(l[0])
	}
	for _, x := range l {
		note := ""
		if x.Owner.Picked {
			note = "  (a name a customer picked)"
		}
		if p := place(x); p != "" && !same {
			note += "  " + p
		}
		a.printf("              %s%s\n", printable(x.Host), note)
	}
	if p := place(l[0]); p != "" && same {
		a.printf("              %s\n", p)
	}
	if it.Command != "" {
		a.printf("              %s\n", shortenText(printable(it.Command), 100))
	}
	if where := firstNonEmpty(it.Path, it.Folder); where != "" {
		a.printf("              in %s\n", where)
	}
	if it.Owner.Covers {
		a.printf("              All fine, and %s from now on: ocluso alerts ok --group %s\n", printable(it.Owner.Label), it.ID)
	} else {
		a.printf("              All fine: ocluso alerts ok --group %s\n", it.ID)
	}
}

// cmdAlertsOKGroup answers `alerts ok --group ID`: every open host alert of
// that program with that key at that company is answered. For a company Ocluso
// knows, its services are allowed from now on.
func (a *App) cmdAlertsOKGroup(p *args) error {
	if len(p.pos) != 2 {
		return usagef("usage: ocluso alerts ok --group ID")
	}
	n, found, rule := 0, false, (*alerts.Allow)(nil)
	if err := alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool {
		var group string
		var o checks.Owner
		for i := range s.Items {
			if it := &s.Items[i]; it.ID == p.pos[1] {
				group, o = alertGroup(it)
				if group != "" && o.Known && it.From != "" {
					rule = &alerts.Allow{ID: audit.NewID(), Token: it.Tokens[0], Program: it.From, Owner: o.Name, Label: o.Label, At: a.Now().UTC()}
				}
			}
		}
		if group == "" {
			return false
		}
		found = true
		for i := range s.Items {
			if it := &s.Items[i]; it.Open {
				if g, _ := alertGroup(it); g == group {
					it.Open = false
					n++
				}
			}
		}
		if rule != nil && !s.Allow(*rule) {
			rule = nil // said before
		}
		return true
	}); err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("there is no alert %s about a host", printable(p.pos[1]))
	}
	a.printf("%s marked as seen.\n", plural(n, "alert"))
	if rule != nil {
		a.printf("From now on, %s with %s may reach %s's own services without an alert. Names %s's customers pick, such as buckets, still get one.\nUndo: ocluso alerts allowed --remove %s\n",
			printable(rule.Program), rule.Token, rule.Label, rule.Label, rule.ID)
	}
	return nil
}

func allowedList(s *alerts.State) []alerts.Allow {
	if s == nil || s.Allowed == nil {
		return []alerts.Allow{}
	}
	return s.Allowed
}

// cmdAlertsAllowed lists what the user allowed for a whole company, and takes
// one back.
func (a *App) cmdAlertsAllowed(p *args) error {
	if len(p.pos) != 1 {
		return usagef("usage: ocluso alerts allowed [--json], or: ocluso alerts allowed --remove ID")
	}
	if id := p.str("remove"); id != "" {
		gone := false
		if err := alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool {
			s.Allowed = slices.DeleteFunc(s.Allowed, func(x alerts.Allow) bool {
				gone = gone || x.ID == id
				return x.ID == id
			})
			return gone
		}); err != nil {
			return err
		}
		if !gone {
			return fmt.Errorf("nothing allowed has the id %s; see ocluso alerts allowed", printable(id))
		}
		a.printf("Removed. A new host there gets an alert again.\n")
		return nil
	}
	s, err := alerts.Load(alertsFile())
	if err != nil {
		return err
	}
	l := allowedList(s)
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"allowed": l})
	}
	if len(l) == 0 {
		a.printf("Nothing is allowed for a whole company. Every new host gets an alert.\n")
		return nil
	}
	for _, x := range l {
		a.printf("%s  %s with %s may reach %s's services  (since %s)\n", x.ID, printable(x.Program), x.Token, printable(x.Label), x.At.Local().Format("2 Jan 2006"))
	}
	a.printf("\nTake one back: ocluso alerts allowed --remove ID\n")
	return nil
}

func alertLine(it alerts.Item) string {
	who := it.From
	if it.Who != "human" && it.Who != "" {
		who = agentLabel(it.Who, it.Client)
	}
	keys := strings.Join(it.Tokens, ", ")
	if it.Kind == "host" {
		by := firstNonEmpty(it.From, "a command")
		if it.Who != "human" && it.Who != "" {
			by = actorName(audit.Entry{Actor: it.Who, Client: it.Client}) + "'s " + by
		}
		// The recorder sees connections, not what was sent over them.
		return "New host: " + by + " connected to " + printable(it.Host) + " while it had " + keys
	}
	if it.Kind == "touch-id" || it.Kind == "protection" {
		return protectionLine(it)
	}
	if it.Kind == "remote" {
		return remoteLine(it)
	}
	if it.Kind == "keychain" {
		return keychainLine(it)
	}
	if it.Kind == "refused" {
		s := who + " was refused " + firstNonEmpty(keys, "something") + ": " + printable(it.Why)
		if it.Count > 1 {
			s += ", " + times(it.Count)
		}
		return s
	}
	return who + " used " + keys + " for the first time"
}

func agentLabel(who, client string) string {
	if client != "" {
		return printable(client)
	}
	return printable(who)
}

// openAlerts counts uses by something new that the user has not answered.
func openAlerts() (n int) {
	s, err := alerts.Load(alertsFile())
	if err != nil || s == nil {
		return 0
	}
	for _, it := range s.Items {
		if it.Open && it.Kind == "new" {
			n++
		}
	}
	return n
}

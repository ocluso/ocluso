package cli

import (
	"encoding/json"
	"errors"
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
}

// cmdAlerts shows what was new or refused, and takes the user's answer.
func (a *App) cmdAlerts(in []string) error {
	if err := a.refuseAgent("alerts"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"json", "", kBool}, {"all", "a", kBool}, {"show", "", kBool}}, false)
	if err != nil {
		return err
	}
	asks := len(p.pos) > 0 && p.pos[0] == "ask"
	looks := len(p.pos) > 0 && p.pos[0] == "cloud"
	if len(p.pos) > 0 && p.pos[0] != "ok" && !asks && !looks || p.has("show") && !asks {
		return usagef("usage: ocluso alerts [--all] [--json], or: ocluso alerts ok [ID...], or: ocluso alerts ask [ID] [--show], or: ocluso alerts cloud [ID]")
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
			}
			if c, ok := cloudOf(&v.Item); ok && c.bin() != "" {
				v.Cloud = c.cloud
			}
			items = append(items, v)
		}
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"alerts": items})
	}
	if len(items) == 0 {
		a.printf("Nothing new has used your keys, and nothing was refused.\n")
		return nil
	}
	for _, it := range items {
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
	}
	a.printf("\nAll fine: ocluso alerts ok   Not you: ocluso hacked\n")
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

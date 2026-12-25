package cli

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/ocluso/ocluso/internal/checks"
)

// providerInfo is one line of `ocluso providers`. The app reads name, label
// and page.
type providerInfo struct {
	Name     string            `json:"name"`
	Label    string            `json:"label"`
	Page     string            `json:"page,omitempty"`
	Check    bool              `json:"check"`
	Identity bool              `json:"identity"`
	Scopes   bool              `json:"scopes"`
	Expiry   bool              `json:"expiry"`
	Rotate   bool              `json:"rotate"`
	Cancel   bool              `json:"cancel"`
	Notes    map[string]string `json:"notes,omitempty"` // by capability: when it works
}

// capNames are the capabilities in the order they are shown.
var capNames = []string{"check", "identity", "scopes", "expiry", "rotate", "cancel"}

func providerInfos() []providerInfo {
	var out []providerInfo
	for _, p := range checks.All() {
		c := checks.Capabilities(p.Name)
		rotate, note := rotatesItself(p.Name)
		x := providerInfo{Name: p.Name, Label: p.Label, Page: p.Page, Check: c.Check, Identity: c.Identity, Scopes: c.Scopes,
			Expiry: c.Expiry, Rotate: rotate, Cancel: c.Cancel, Notes: c.Notes}
		if note != "" {
			if x.Notes == nil {
				x.Notes = map[string]string{}
			}
			x.Notes["rotate"] = note
		}
		out = append(out, x)
	}
	return out
}

func (x providerInfo) can() []bool {
	return []bool{x.Check, x.Identity, x.Scopes, x.Expiry, x.Rotate, x.Cancel}
}

// providerTable is what `ocluso providers` prints, and the README shows.
func providerTable() [][]string {
	rows := [][]string{append([]string{"PROVIDER"}, append(upper(capNames), "NOTES")...)}
	xs := providerInfos()
	sort.Slice(xs, func(i, j int) bool { return xs[i].Name < xs[j].Name })
	for _, x := range xs {
		row := []string{x.Name}
		var notes []string
		for i, ok := range x.can() {
			cell := "-"
			if ok {
				cell = "yes"
			}
			if n := x.Notes[capNames[i]]; n != "" && ok {
				cell += "*"
				notes = append(notes, capNames[i]+": "+n)
			}
			row = append(row, cell)
		}
		rows = append(rows, append(row, strings.Join(notes, "; ")))
	}
	return rows
}

const providersLegend = "identity: whose key it is · scopes: what it may do · expiry: when it ends, from the provider · rotate: ocluso rotate --auto · cancel: ocluso hacked --cancel · *: see notes"

func upper(s []string) []string {
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = strings.ToUpper(x)
	}
	return out
}

func (a *App) cmdProviders(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"providers": providerInfos()})
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, row := range providerTable() {
		fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	tw.Flush()
	for _, l := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
		a.printf("%s\n", strings.TrimRight(l, " "))
	}
	a.printf("\n%s\n", providersLegend)
	return nil
}

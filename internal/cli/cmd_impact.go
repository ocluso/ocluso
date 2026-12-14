package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// impactView is what replacing one key touches, as far as ocluso knows.
type impactView struct {
	Name      string     `json:"name"`
	ID        string     `json:"id,omitempty"`
	Version   int        `json:"version"`
	Provider  string     `json:"provider,omitempty"`
	Identity  string     `json:"identity,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Places    []*place   `json:"places"`
	Copies    []copyView `json:"copies"`
	Idle      []string   `json:"idle_commands"` // commands it goes to that never used it
	Steps     []string   `json:"steps"`
	Coverage  string     `json:"coverage"`
}

const impactCoverage = "Only what ocluso saw or was told about: a program that reads the key some other way is not in this list."

// cmdImpact shows what replacing a key touches, before it is replaced. Like
// `where`, agents may run it: it holds names, never values.
func (a *App) cmdImpact(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return usagef("usage: ocluso impact NAME [--json]")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(p.pos[0])
	if t == nil {
		return noToken(f, p.pos[0])
	}
	u, logErr := a.findUses(f)
	v := a.impactOf(t, u)
	if p.has("json") {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			return err
		}
		return logErr
	}
	head := v.Name
	var about []string
	if v.Provider != "" {
		about = append(about, v.Provider)
	}
	if v.Identity != "" {
		about = append(about, "as "+printable(v.Identity))
	}
	if v.ExpiresAt != nil {
		about = append(about, expiryWords(*v.ExpiresAt, a.Now()))
	}
	if len(about) > 0 {
		head += " (" + strings.Join(about, ", ") + ")"
	}
	a.printf("%s\n", head)
	if len(v.Places) > 0 {
		a.printf("\nUsed in\n")
		tw := tabwriter.NewWriter(a.Stdout, 0, 0, 3, ' ', 0)
		for _, x := range v.Places {
			last := "never used"
			if x.Last != nil {
				last = "last used " + day(*x.Last, a.Now())
			}
			if x.Stale {
				last += ", may not need it any more"
			}
			if x.Folder != "" && !x.Exists {
				last += ", folder moved or deleted"
			}
			how := strings.Join(x.Evidence, " and ") // declared and seen
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", x.label(), firstNonEmpty(strings.Join(x.Commands, ", "), "-"), how, last)
		}
		tw.Flush()
	}
	if len(v.Copies) > 0 {
		a.printf("\nCopies\n")
		tw := tabwriter.NewWriter(a.Stdout, 0, 0, 3, ' ', 0)
		for _, c := range v.Copies {
			how := "ocluso updates it when you rotate"
			if c.ByHand {
				how = "yours to change"
			}
			if c.Behind {
				how += "; has an OLDER value now"
			}
			fmt.Fprintf(tw, "  %s\t%s\n", c.Place, how)
		}
		tw.Flush()
	}
	if len(v.Idle) > 0 {
		a.printf("\nAlso goes to %s, not used yet.\n", strings.Join(v.Idle, ", "))
	}
	if len(v.Places) == 0 && len(v.Copies) == 0 {
		a.printf("\nNo use of %s is known.\n", v.Name)
	}
	a.printf("\nTo replace it\n")
	for i, s := range v.Steps {
		a.printf("  %d. %s\n", i+1, s)
	}
	a.printf("\n%s\n", impactCoverage)
	return logErr
}

func expiryWords(t, now time.Time) string {
	d := int(t.Sub(now).Hours() / 24)
	switch {
	case t.Before(now):
		return "expired " + day(t, now)
	case d == 0:
		return "expires today"
	case d == 1:
		return "expires tomorrow"
	}
	return fmt.Sprintf("expires in %d days", d)
}

func (a *App) impactOf(t *store.Token, u *uses) impactView {
	v := impactView{Name: t.Name, ID: t.ID, Version: t.Ver(), Provider: t.Provider, ExpiresAt: t.ExpiresAt, Places: u.of(t.Name), Copies: copiesView(t), Idle: []string{}, Coverage: impactCoverage}
	if t.LastCheck != nil {
		v.Identity = t.LastCheck.Identity
	}
	used := map[string]bool{}
	for _, x := range v.Places {
		for _, c := range x.Commands {
			used[c] = true
		}
	}
	for _, c := range t.Commands {
		if !used[c] {
			v.Idle = append(v.Idle, c)
		}
	}
	v.Steps = impactSteps(t, v)
	return v
}

// impactSteps follows cmdRotate: the same kinds of key take the same paths.
func impactSteps(t *store.Token, v impactView) []string {
	name := shellQuoteIf(t.Name)
	var steps []string
	page := ""
	for _, x := range checks.All() {
		if x.Name == t.Provider && t.APIURL == "" && x.Page != "" {
			page = x.Page
		}
	}
	switch {
	case t.AWSProfile != "":
		return []string{"Nothing is stored to replace: sign in again with: ocluso login " + name}
	case t.From != "":
		steps = append(steps, fmt.Sprintf("Replace the value in %s (%s)", storeLabel(t.Store), printable(t.From)),
			"Then: ocluso rotate "+name+" --check")
	case t.Kube.Whole():
		steps = append(steps, "Put the new login in kubeconfig the way you got the first", "Then: ocluso kube move")
	case t.KeyFile != nil:
		steps = append(steps, "Get a new key file", "Then: ocluso keep FILE --replace "+name)
	case t.Provider == "gitlab":
		// Only access tokens (glpat-) replace themselves, and only while they
		// still work; ocluso doesn't read the value here to tell.
		steps = append(steps, "A GitLab access token that still works can replace itself: ocluso rotate "+name+" --auto (GitLab stops the old one at once, so you are done with this step)")
		steps = append(steps, "Otherwise make a new one: "+firstNonEmpty(page, "where you made this one")+", then: ocluso rotate "+name+" --check")
	default:
		if page != "" {
			steps = append(steps, "Make the new key: "+page)
		} else {
			steps = append(steps, "Make the new key where you made this one")
		}
		steps = append(steps, "ocluso rotate "+name+" --check (it is tested before it replaces the old one)")
	}
	auto, hand := 0, 0
	for _, c := range v.Copies {
		if c.ByHand {
			hand++
		} else {
			auto++
		}
	}
	switch {
	case auto > 0 && sendable(t) == nil:
		steps = append(steps, fmt.Sprintf("ocluso then updates %s itself", plural(auto, "copy")))
	case auto > 0:
		steps = append(steps, fmt.Sprintf("Update %s: ocluso send %s", plural(auto, "copy"), name))
	}
	if hand > 0 {
		steps = append(steps, fmt.Sprintf("Change %s by hand, then: ocluso send %s --by-hand PLACE", plural(hand, "copy"), name))
	}
	var live []string
	for _, x := range v.Places {
		if x.Exists && !x.Stale && x.Folder != "/" {
			live = append(live, x.label())
		}
	}
	switch n := len(live); {
	case n > 3:
		steps = append(steps, fmt.Sprintf("Restart anything still running in the %d folders that use it", n))
	case n > 0:
		steps = append(steps, "Restart anything still running in "+strings.Join(live, ", "))
	}
	if t.AWSProfile == "" && t.KeyFile == nil && t.Kube == nil {
		revoke := "If the old key still works, revoke it: " + firstNonEmpty(page, "where it was made")
		if t.Provider == "gitlab" {
			revoke = "If you made the new one by hand and the old one still works, revoke it: " + firstNonEmpty(page, "where it was made")
		}
		steps = append(steps, revoke)
	}
	return steps
}

// impactBrief is one line before a rotation: what the new value must reach.
func (a *App) impactBrief(f *store.File, t *store.Token) {
	u, err := a.findUses(f)
	if err != nil {
		return
	}
	v := a.impactOf(t, u)
	var parts []string
	live := 0
	for _, x := range v.Places {
		if x.Exists && !x.Stale && x.Folder != "/" {
			live++
		}
	}
	if live > 0 {
		parts = append(parts, "used in "+plural(live, "folder"))
	}
	hand := 0
	for _, c := range v.Copies {
		if c.ByHand {
			hand++
		}
	}
	if n := len(v.Copies); n > 0 {
		s := plural(n, "copy") + " elsewhere"
		if hand > 0 {
			s += fmt.Sprintf(" (%d yours to change)", hand)
		}
		parts = append(parts, s)
	}
	if len(parts) > 0 {
		a.printf("%s: %s. Details: ocluso impact %s\n", t.Name, strings.Join(parts, "; "), shellQuoteIf(t.Name))
	}
}

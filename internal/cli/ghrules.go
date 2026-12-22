package cli

import (
	"fmt"

	"github.com/DeeAjayi/ocluso/internal/rules"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// ocluso's own rules for a GitHub key that can push (Token.AskToPush). Reads
// go through; a push, a new pull request or a change to a workflow, and what
// ocluso can't sort (tofu, scripts), ask for Touch ID once per hour for each
// terminal or AI agent conversation; admin actions (secrets, releases, force
// pushes, deletes) ask every time. The key stays where it is: no Touch ID at
// setup, and nothing changes for `gh pr list` or `git fetch`.
//
// The same shape is there for AWS keys (the aws pack) and Kubernetes logins
// (the kubectl pack), but only when asked for, key by key: ocluso edit NAME
// --ask-to-change. Nothing turns them on by itself, for keys already stored
// or new ones.
//
// They count where the user's own rules say nothing about the key. Rules the
// user signed with `ocluso rules apply`, in force (not watch mode) and naming
// the key or its provider, take their place. Any other file of rules (never
// applied, changed since, or watching) is added to them: the strictest
// decision wins, so what anything running as the user can write can only
// make them stricter. Watch mode is about the user's own rules, so it doesn't
// switch these off. For one key: ocluso edit NAME --no-ask-to-change, or
// --read-only.

const githubRulesSource = "ocluso's rules for GitHub keys that can push"

// ownRulesKind says which of ocluso's own rules can be asked for t: github,
// aws or kubernetes, or "" for none.
func ownRulesKind(t *store.Token) string {
	switch {
	case t == nil:
		return ""
	case t.Kube != nil:
		return "kubernetes"
	case t.Provider == "aws":
		return "aws"
	case t.Provider == "" || t.Provider == "github":
		return "github"
	}
	return ""
}

// ownRulesSource names ocluso's own rules for t, for messages.
func ownRulesSource(t *store.Token) string {
	switch ownRulesKind(t) {
	case "aws":
		return "ocluso's rules for AWS keys"
	case "kubernetes":
		return "ocluso's rules for Kubernetes logins"
	}
	return githubRulesSource
}

// githubRuleText is the same rules as a rules.toml would say them.
func githubRuleText(name string) string {
	return fmt.Sprintf("watch = false\n[key.%q]\nread = \"allow\"\nwrite = \"touch-id 1h\"\nadmin = \"touch-id each\"\nunknown = \"touch-id 1h\"\n", name)
}

// githubRules is the set of ocluso's own rules for t (GitHub, AWS or
// Kubernetes), or nil when it doesn't count for t.
func (a *App) githubRules(t *store.Token) *rules.Set {
	if t == nil || !t.AskToPush || t.ReadOnly || ownRulesKind(t) == "" {
		return nil
	}
	if s := a.signedRules(); s != nil && !s.Watch && s.Names(t.Name, t.Provider) {
		return nil
	}
	s, err := rules.Parse(githubRuleText(t.Name), ownRulesSource(t), "")
	if err != nil { // a name the rules can't say: ask at every use rather than never
		s = failClosed("the rules for " + t.Name + " can't be written")
	}
	return s
}

// signedRules is the set the user signed with `ocluso rules apply`, if it is
// the one in force.
func (a *App) signedRules() *rules.Set {
	sets, err := a.ruleSets()
	if err != nil || len(sets) == 0 {
		return nil
	}
	switch a.rulesState {
	case rulesSigned, rulesMissing, rulesChanged: // the applied copy comes first
		return sets[0]
	}
	return nil
}

// decide is rules.Decide with ocluso's own rules for t. It returns the
// decision to act on and the sets it came from, and what the user's rules
// alone say, for the log in watch mode.
func (a *App) decide(t *store.Token, sets []*rules.Set, u rules.Use) (r rules.Result, from []*rules.Set, user rules.Result) {
	user = rules.Decide(sets, u)
	own := a.githubRules(t)
	if own == nil {
		return user, sets, user
	}
	d := rules.Decide([]*rules.Set{own}, u)
	if user.Ruled && !user.Watch {
		if !d.Decision.Stricter(user.Decision) {
			return user, sets, user
		}
		d.Then = append(d.Then, user.Then...)
	}
	return d, []*rules.Set{own}, user
}

// githubRulesLine says them for `ocluso rules explain`.
func githubRulesLine(t *store.Token) string {
	off := "--no-ask-to-push"
	if ownRulesKind(t) != "github" {
		off = "--no-ask-to-change"
	}
	return ownRulesSource(t) + ", where yours say nothing about it: read allow, write touch-id 1h, admin touch-id each, unknown touch-id 1h. Off: ocluso edit " + t.Name + " " + off
}

// explainGitHubRules lists the keys that only ocluso's own rules cover, and
// says how many.
func (a *App) explainGitHubRules(p *args) (n int) {
	f, err := a.load()
	if err != nil {
		return 0
	}
	for _, t := range f.Tokens {
		if a.githubRules(t) != nil && (len(p.pos) == 0 || p.pos[0] == t.Name) {
			a.printf("%s\n  %s\n", t.Name, githubRulesLine(t))
			n++
		}
	}
	return n
}

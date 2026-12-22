package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/rules"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
	"github.com/DeeAjayi/ocluso/internal/unlock"
)

// Keys that can do real damage should not be handed to whatever asks. When one
// is typed into `ocluso add`, the best protection this machine has is switched
// on by itself; for keys that came another way, `ocluso protect` does it.

var sensitiveName = regexp.MustCompile(`(?i)(?:^|[_.-])(PROD|PRODUCTION|LIVE|ADMIN|ROOT)(?:[_.-]|$)`)

var sensitiveValue = []struct{ prefix, what string }{
	{"sk_live_", "a live Stripe key"}, {"rk_live_", "a live Stripe key"}, {"sk-ant-admin", "an Anthropic admin key"}, {"sk-admin-", "an OpenAI admin key"},
}

// sensitive says why t deserves more protection, or "". value may be "".
func sensitive(t *store.Token, value string) string {
	return firstNonEmpty(strict(t, value), githubPush(t, value))
}

// strict says why t should ask for Touch ID at every use, or "".
func strict(t *store.Token, value string) string {
	for _, s := range sensitiveValue {
		if strings.HasPrefix(value, s.prefix) {
			return s.what
		}
	}
	if m := sensitiveName.FindStringSubmatch(t.Name); m != nil {
		return "called " + strings.ToUpper(m[1])
	}
	if t.LastCheck == nil {
		return ""
	}
	for _, s := range t.LastCheck.Scopes { // also from before a rotation: the new one likely has the same
		if strings.HasPrefix(s, "admin:org") || strings.HasPrefix(s, "admin:enterprise") || s == "delete_repo" {
			return "it has " + printable(s) + " rights"
		}
	}
	return ""
}

// A GitHub key that can push is what an attacker who got onto the Mac wants
// most: with it they change a workflow and the workflow prints the secrets.
// gh uses it all day, so it asks once per window, not at every use.
const githubWindow = time.Hour

// githubUserKeys are the kinds of GitHub key that act for a person. ghs_, an
// App's installation token, ends within the hour by itself.
var githubUserKeys = []string{"ghp_", "gho_", "github_pat_", "ghu_", "ghr_"}

// githubPush says why t, a GitHub key that can push code, change workflows or
// publish packages, should ask for Touch ID, or "". value may be "": then
// only what ocluso noted about t counts. What can't be known counts as able
// to push, unless the user said it is read-only.
func githubPush(t *store.Token, value string) string {
	if t.ReadOnly || fresh(t) || strings.HasPrefix(value, "ghs_") {
		return ""
	}
	known := slices.ContainsFunc(githubUserKeys, func(p string) bool { return strings.HasPrefix(value, p) })
	if !known && t.Provider != "github" && t.Login != loginGH {
		return ""
	}
	if c := t.LastCheck; c != nil && c.Message == checks.GitHubAppAccepted {
		return ""
	}
	if s := checkedScopes(t); len(s) > 0 {
		return pushScopes(s)
	}
	switch {
	case strings.HasPrefix(value, "github_pat_") || value == "" && t.Login == "" && t.LastCheck.Worked():
		return "it may push code: GitHub doesn't say what a fine-grained key may do"
	case t.Login == loginGH:
		return "gh's login can push code"
	}
	return "it may push code: its rights haven't been checked yet"
}

// checkedScopes are the scopes GitHub named at the last check of t's current
// value.
func checkedScopes(t *store.Token) []string {
	if c := t.LastCheck; c != nil && !c.At.Before(t.LastRotated()) {
		return c.Scopes
	}
	return nil
}

// pushScopes says what a GitHub key with these scopes can change, or "".
func pushScopes(scopes []string) string {
	code, workflow, packages, admin := false, false, false, ""
	for _, s := range scopes {
		switch {
		case s == "repo" || s == "public_repo":
			code = true
		case s == "workflow":
			workflow = true
		case s == "write:packages" || s == "delete:packages":
			packages = true
		case strings.HasPrefix(s, "admin:") || s == "delete_repo":
			admin = s
		}
	}
	switch {
	case code && workflow:
		return "it can push code and change workflows"
	case code:
		return "it can push code"
	case workflow:
		return "it can change workflows"
	case admin != "":
		return "it has " + printable(admin) + " rights"
	case packages:
		return "it can publish packages"
	}
	return ""
}

// autoEvery is how long one Touch ID approval lasts when ocluso puts t behind
// Touch ID by itself: 0 for keys that ask at every use. Only gh's login goes
// there for pushing; other GitHub keys get rules instead (askToPush).
func autoEvery(t *store.Token, value string) time.Duration {
	if t.Login == loginGH && strict(t, value) == "" && githubPush(t, value) != "" {
		return githubWindow
	}
	return 0
}

// askToPush reports whether t, a GitHub key that can push, should be
// protected by ocluso's own rules (ghrules.go) rather than moved behind Touch
// ID: it stays where it is, and only what changes something asks. gh's login
// is the one gh uses all day, and goes behind Touch ID.
func askToPush(t *store.Token, value string) bool {
	return t.Login != loginGH && strict(t, value) == "" && githubPush(t, value) != "" && touchExists() == nil
}

// touchExists says why this computer can't ask for Touch ID at all, or nil;
// whether someone can answer right now doesn't matter here. Tests replace it.
var touchExists = touchHere

// unsorted are the programs t is linked to whose actions ocluso can't sort,
// so that each of their uses asks under ocluso's GitHub rules.
func unsorted(t *store.Token) (out []string) {
	for _, c := range t.Commands {
		if !slices.Contains(rules.Packs(), c) {
			out = append(out, c)
		}
	}
	return out
}

// means says what protection how does, with Touch ID once per every.
func means(how string, every time.Duration) string {
	if how == "ask-to-push" {
		return "reads go through; a push, another change or a program ocluso can't sort asks for Touch ID once per hour for each terminal or AI agent, admin actions every time"
	}
	if how == "touch-id" && every > 0 {
		per := unlock.Spoken(every)
		if every == time.Hour {
			per = "hour"
		}
		return "asks for Touch ID once per " + per + " for each terminal or AI agent, and again after the screen locks"
	}
	return protectionMeans[how]
}

// githubNote is what the user can do instead, for a GitHub key that was
// protected because it can push.
func githubNote(t *store.Token, value, undo string) string {
	if githubPush(t, value) == "" || strict(t, value) != "" || t.Login == loginGH { // gh's login can always push, and is a person's
		return ""
	}
	s := "  Only for scripts or CI? A GitHub App's keys end within the hour: github-app:// in ocluso sources\n"
	if len(checkedScopes(t)) == 0 { // assumed, not seen
		s = fmt.Sprintf("  It can't push? ocluso edit %s --read-only %s\n", t.Name, undo) + s
	}
	if c := unsorted(t); len(c) > 0 && t.AskToPush {
		verb := "do"
		if len(c) == 1 {
			verb = "does"
		}
		s = fmt.Sprintf("  ocluso can't tell what %s %s with it, so it asks for Touch ID once per hour for each terminal or AI agent there too.\n", strings.Join(c, " and "), verb) + s
	}
	return s
}

// guarded reports whether using t already takes more than asking for it.
func guarded(t *store.Token) bool {
	return isTouch(t) || t.StandIn || t.AgentDenied || t.KeyFile != nil || t.Kube != nil || t.AskToPush && !t.ReadOnly
}

// protection picks the strongest one that works here: touch-id, stand-in or
// no-agents. What the user keeps in 1Password stays there.
func protection(t *store.Token, storeName string) string {
	switch {
	case t.AWSProfile != "":
		return "no-agents"
	case t.From == "" && storeName != keyring.OnePasswordName && touchid.Ready() == nil: // what is kept elsewhere can't be put behind Touch ID
		return "touch-id"
	case standInProblem(t) == "":
		return "stand-in"
	}
	return "no-agents"
}

// undoFlag turns each protection off again.
var undoFlag = map[string]string{"touch-id": "--no-touch-id", "stand-in": "--no-stand-in", "no-agents": "--agents", "ask-to-push": "--no-ask-to-push"}

var protectionMeans = map[string]string{
	"ask-to-push": "asks for Touch ID before it pushes or changes anything",
	"touch-id":    "asks for Touch ID or your password at every use",
	"stand-in":    "programs get a stand-in, never the real key",
	"no-agents":   "off-limits to AI agents",
}

// protectNew protects a key that is being added, before it is stored. It
// returns the store to use ("" = the usual one) and what to tell the user.
// Whatever goes wrong here, the key is stored: it was typed and may be shown
// only once by its provider.
func (a *App) protectNew(f *store.File, t *store.Token, value, why string) (storeName, note string) {
	probe := *t
	probe.Provider = firstNonEmpty(t.Provider, checks.Detect(value, t.Env...))
	how := protection(&probe, f.Settings.Backend)
	if askToPush(&probe, value) { // stays where it is; nothing to ask now
		t.AskToPush = true
		return "", fmt.Sprintf("  This key is sensitive (%s), so ocluso's rules for GitHub keys apply: %s. Don't want that? ocluso edit %s --no-ask-to-push\n", why, means("ask-to-push", 0), t.Name) + githubNote(t, value, "--no-ask-to-push")
	}
	failed := ""
	if how == "touch-id" {
		b, err := a.touch()
		if err == nil {
			var has bool
			if has, err = keyring.Has(b.Inner, t.Name, 5*time.Second); err == nil && has {
				err = errors.New("the keychain already has a locked copy of that name")
			}
		}
		if err == nil {
			asks := "it will ask for Touch ID"
			if every := autoEvery(&probe, value); every > 0 {
				asks = "it " + strings.Replace(means(how, every), "asks", "will ask", 1)
			}
			a.printf("This key is sensitive (%s), so %s. Once now, to prove that you can open it.\n", why, asks)
			err = a.prepareTouch(t.Name)
		}
		if err == nil {
			return touchid.StoreName, fmt.Sprintf("  Don't want that? ocluso edit %s --no-touch-id\n", t.Name) + githubNote(&probe, value, "--no-touch-id")
		}
		failed = fmt.Sprintf("  Touch ID was not set up (%v). To try again: ocluso edit %s --touch-id\n", strings.TrimPrefix(err.Error(), "nothing was changed: "), t.Name)
		if how = "no-agents"; standInProblem(&probe) == "" {
			how = "stand-in"
		}
	}
	undo := "--agents"
	if how == "stand-in" {
		t.StandIn, undo = true, "--no-stand-in"
	} else {
		t.AgentDenied = true
	}
	return "", fmt.Sprintf("  This key is sensitive (%s), so: %s. Don't want that? ocluso edit %s %s\n", why, protectionMeans[how], t.Name, undo) + githubNote(&probe, value, undo) + failed
}

// protectLogin protects a login that was just taken over, as add does for a
// key that is typed in, but only with Touch ID: gh's login off-limits to AI
// agents would stop more work than it saves, so that is left to `ocluso
// protect`. From a pipe nobody can answer, so there is only a hint. A
// declined prompt leaves the login as it is.
func (a *App) protectLogin(name, value string) {
	f, err := a.load()
	if err != nil {
		return
	}
	t := f.Get(name)
	if t == nil || guarded(t) || a.Agent {
		return
	}
	why := sensitive(t, value)
	if why == "" {
		return
	}
	how := protection(t, t.Store)
	if !a.stdinTTY() || how != "touch-id" {
		a.printf("%s is sensitive (%s), and any program that asks can use it. Protect it: ocluso protect %s\n", name, why, name)
		return
	}
	edit, every := []string{name, "--touch-id"}, autoEvery(t, value)
	if every > 0 {
		edit = append(edit, "--every", every.String())
	}
	a.printf("%s is sensitive (%s), so it goes behind Touch ID.\n", name, why) // edit says how often it asks
	if err := a.cmdEdit(edit); err != nil {
		a.eprintf("ocluso: %s was left as it is (%v). To protect it later: ocluso protect %s\n", name, err, name)
		return
	}
	a.printf("  Don't want that? ocluso edit %s --no-touch-id\n%s", name, githubNote(t, value, "--no-touch-id"))
}

// openSensitive lists sensitive keys that anything may use.
func openSensitive(f *store.File) (out []*store.Token) {
	for _, t := range f.Tokens {
		if o := awsOther(f, t); o != nil && strings.HasPrefix(t.Name, "AWS_ACCESS_KEY_ID") {
			continue // only a name; the other half is the secret
		}
		if !guarded(t) && sensitive(t, "") != "" {
			out = append(out, t)
		}
	}
	return out
}

// hintProtect points at `ocluso protect` after keys came in by themselves.
func (a *App) hintProtect() {
	if f, err := a.load(); err == nil && !a.Agent {
		if n := len(openSensitive(f)); n > 0 {
			a.printf("%s for production, admin use or pushing to GitHub can be used by any program that asks. Protect: ocluso protect\n", plural(n, "key"))
		}
	}
}

func (a *App) cmdProtect(in []string) error {
	if err := a.refuseAgent("protecting keys"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"dry-run", "n", kBool}, {"yes", "y", kBool}, {"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	list := openSensitive(f)
	if len(p.pos) > 0 {
		list = nil
		for _, n := range p.pos {
			t := f.Get(n)
			if t == nil {
				return noToken(f, n)
			}
			if guarded(t) {
				a.printf("%s is protected already: %s.\n", n, protectedHow(t))
				continue
			}
			list = append(list, t)
		}
	}
	if p.has("json") {
		type item struct {
			Name  string `json:"name"`
			How   string `json:"how"` // touch-id | stand-in | no-agents
			Every string `json:"every,omitempty"`
			Why   string `json:"why"`
		}
		items := []item{}
		for _, t := range list {
			how, every := protectHow(f, t), ""
			if d := protectEvery(t, how); d > 0 {
				every = d.String()
			}
			items = append(items, item{t.Name, how, every, sensitive(t, "")})
		}
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"keys": items})
	}
	if len(list) == 0 {
		if len(p.pos) == 0 {
			a.printf("No production or admin key, and no GitHub key that can push, is open to every program. To protect another one: ocluso protect NAME\n")
		}
		return nil
	}
	how := make([]string, len(list))
	for i, t := range list {
		how[i] = protectHow(f, t)
		a.printf("  %-28s %s (%s)\n", t.Name, means(how[i], protectEvery(t, how[i])), firstNonEmpty(sensitive(t, ""), "you chose it"))
	}
	if p.has("dry-run") {
		return nil
	}
	if contains(how, "touch-id") {
		a.printf("Keys that ask for Touch ID don't work in jobs that run while you are away.\n")
	}
	if contains(how, "ask-to-push") {
		a.printf("GitHub keys that ask before a change can't push from jobs that run while you are away, nor over SSH.\n")
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("nothing changed: run it again with --yes")
		}
		if !a.confirm("Protect " + plural(len(list), "key") + "?") {
			return errors.New("nothing changed")
		}
	}
	for i, t := range list {
		edit := []string{t.Name, "--" + how[i]}
		if d := protectEvery(t, how[i]); d > 0 {
			edit = append(edit, "--every", d.String())
		}
		if err := a.cmdEdit(edit); err != nil {
			return fmt.Errorf("%s: %w", t.Name, err)
		}
		after := *t
		after.AskToPush = after.AskToPush || how[i] == "ask-to-push"
		a.printf("%s", githubNote(&after, "", undoFlag[how[i]]))
	}
	return nil
}

// protectEvery is how long one approval of t lasts once protect puts it behind
// Touch ID: 0 at every use.
func protectEvery(t *store.Token, how string) time.Duration {
	if how != "touch-id" {
		return 0
	}
	return autoEvery(t, "")
}

// protectHow is protection for a key that is in use already.
func protectHow(f *store.File, t *store.Token) string {
	if askToPush(t, "") {
		return "ask-to-push"
	}
	how := protection(t, t.Store)
	try := *t
	try.StandIn = true
	if how == "stand-in" && checkStandIn(f, &try) != nil { // an MCP server needs the real one
		return "no-agents"
	}
	return how
}

func protectedHow(t *store.Token) string {
	switch {
	case isTouch(t):
		return protectionMeans["touch-id"]
	case t.AskToPush && !t.ReadOnly:
		return means("ask-to-push", 0)
	case t.StandIn:
		return protectionMeans["stand-in"]
	case t.AgentDenied:
		return t.AgentAccess()
	}
	return "its value is not handed out from your keychain"
}

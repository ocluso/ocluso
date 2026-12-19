package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/unlock"
)

// `ocluso review` is the monthly look at what has been left open: approvals,
// folders and keys nothing used for a month, Touch ID windows still open,
// agents that get keys in temporary folders without asking, and agents that
// could still get keys but haven't been used for a month. Each item says why
// in one sentence and names the command that tidies it; the Mac app shows them
// on the Agents screen with that action and Keep. It reads names, dates and
// the log, never a key.

const (
	reviewQuiet = 30 * 24 * time.Hour // nothing used for this long is worth a look
	reviewKeep  = 90 * 24 * time.Hour // Keep leaves an item out of the review for this long
)

// askEachTime is the command that makes agents ask each time in a folder, for
// the scratch-folder items (askeach.go). Once it is on, they go.
const askEachTime = "lock --scratch --agents"

// Item kinds.
const (
	rvApproval = "approval" // a project's approval, nothing used there for 30 days
	rvFolder   = "folder"   // an approval for a folder that is gone
	rvKey      = "key"      // a key nothing used for 30 days, or never
	rvGrant    = "grant"    // a Touch ID window still open
	rvScratch  = "scratch"  // an agent getting keys in temporary folders without asking
	rvAgent    = "agent"    // a connected agent with no conversation in 30 days
)

type reviewItem struct {
	ID       string     `json:"id"`
	Kind     string     `json:"kind"`
	What     string     `json:"what"` // a key's name, a folder, an agent
	Why      string     `json:"why"`  // one plain sentence
	LastUsed *time.Time `json:"last_used,omitempty"`
	Path     string     `json:"path,omitempty"`  // approvals: the approved file
	Who      string     `json:"who,omitempty"`   // grants: who it is open for
	Until    *time.Time `json:"until,omitempty"` // grants: when it closes by itself
	Keys     []string   `json:"keys,omitempty"`  // names, never values
	Count    int        `json:"count,omitempty"` // scratch: uses in the last 30 days
	// The command that resolves it, for people, and the same as arguments to
	// ocluso, for the app (no shell, no question). Empty: Keep is the only way.
	Command   string     `json:"command,omitempty"`
	Argv      []string   `json:"argv,omitempty"`
	Action    string     `json:"action,omitempty"` // the button: "Take back", "Delete", "Close", "Disconnect"
	KeptUntil *time.Time `json:"kept_until,omitempty"`
}

type reviewOut struct {
	Items    []reviewItem `json:"items"`
	Kept     int          `json:"kept"` // items left out because the user kept them
	LastDone *time.Time   `json:"last_done,omitempty"`
	Next     *time.Time   `json:"next_review,omitempty"` // a month after the last one finished
	Due      bool         `json:"due"`
	LogSince *time.Time   `json:"log_since,omitempty"` // how far back the log goes
}

func reviewID(kind, key string) string {
	h := sha256.Sum256([]byte(kind + "\x00" + key))
	return kind + "-" + hex.EncodeToString(h[:4])
}

func (a *App) cmdReview(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}, {"done", "", kBool}, {"keep", "", kMulti}, {"all", "a", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return usagef("usage: ocluso review [--all] [--json] | review --done | review --keep ID")
	}
	if p.has("done") && p.has("keep") {
		return usagef("choose --done or --keep")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	now := a.Now()
	switch {
	case p.has("done"):
		return a.reviewDone(now)
	case p.has("keep"):
		return a.reviewKeep(f, now, p.multi("keep"))
	}
	out := a.review(f, now, p.has("all"))
	if p.has("json") {
		enc := json.NewEncoder(a.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	a.printReview(out, now)
	return nil
}

// review finds the items; with all, also those the user kept.
func (a *App) review(f *store.File, now time.Time, all bool) reviewOut {
	items, since := a.reviewItems(f, now)
	out := reviewOut{Items: []reviewItem{}}
	if !since.IsZero() {
		out.LogSince = &since
	}
	var kept map[string]time.Time
	if r := f.Settings.Review; r != nil {
		kept, out.LastDone = r.Kept, r.Done
	}
	for _, it := range items {
		if until, ok := kept[it.ID]; ok && until.After(now) {
			out.Kept++
			if !all {
				continue
			}
			u := until
			it.KeptUntil = &u
		}
		out.Items = append(out.Items, it)
	}
	out.Next = nextReview(f)
	out.Due = out.Next != nil && !now.Before(*out.Next)
	return out
}

// nextReview is a month after the last finished review; before the first, a
// month after the first key was stored. Without keys there is nothing to review.
func nextReview(f *store.File) *time.Time {
	var from time.Time
	if r := f.Settings.Review; r != nil && r.Done != nil {
		from = *r.Done
	} else {
		for _, t := range f.Tokens {
			if !t.CreatedAt.IsZero() && (from.IsZero() || t.CreatedAt.Before(from)) {
				from = t.CreatedAt
			}
		}
	}
	if from.IsZero() {
		return nil
	}
	n := from.AddDate(0, 1, 0)
	return &n
}

// reviewLog is what the review needs from the log.
type reviewLog struct {
	since   time.Time            // the oldest entry known, in the summary or the files
	lastKey map[string]time.Time // key -> its last use
	uses    []pastUse            // every key's uses per folder, as far back as the log goes
	actor   map[string]time.Time // agent -> its last entry in the newest files
	server  map[string]time.Time // key -> its last use by an MCP server
	scratch map[string]*scratchUse
}

type scratchUse struct {
	count int
	keys  map[string]int
	last  time.Time
}

func (a *App) readReviewLog(f *store.File, now time.Time) *reviewLog {
	l := &reviewLog{lastKey: map[string]time.Time{}, actor: map[string]time.Time{}, server: map[string]time.Time{}, scratch: map[string]*scratchUse{}}
	recent, past, _ := readUses()
	for _, p := range []*pastUses{past, recent} {
		if p.Since != nil && (l.since.IsZero() || p.Since.Before(l.since)) {
			l.since = *p.Since
		}
		l.uses = append(l.uses, p.Uses...)
	}
	for _, u := range l.uses {
		if u.Last.After(l.lastKey[u.Token]) {
			l.lastKey[u.Token] = u.Last
		}
	}
	from := now.Add(-reviewQuiet)
	var oldest time.Time
	look := func(e audit.Entry) {
		if e.Time.IsZero() {
			return
		}
		if oldest.IsZero() || e.Time.Before(oldest) {
			oldest = e.Time
		}
		if e.Actor != "" && e.Actor != "human" && e.Time.After(l.actor[e.Actor]) {
			l.actor[e.Actor] = e.Time
		}
		if e.Time.Before(from) || e.Event != "access" {
			return
		}
		if e.Via == "mcp-server" {
			for _, n := range e.Tokens {
				if e.Time.After(l.server[n]) {
					l.server[n] = e.Time
				}
			}
		}
		if e.Actor == "" || e.Actor == "human" || !scratchDir(e.Cwd) {
			return
		}
		var free []string // given without asking
		for _, n := range e.Tokens {
			if t := f.Get(n); t == nil || func() bool { lv, _ := keyLevel(f, t); return rank(lv) < rankAsk }() {
				free = append(free, n)
			}
		}
		if len(free) == 0 {
			return
		}
		s := l.scratch[e.Actor]
		if s == nil {
			s = &scratchUse{keys: map[string]int{}}
			l.scratch[e.Actor] = s
		}
		s.count++
		for _, n := range free {
			s.keys[n]++
		}
		if e.Time.After(s.last) {
			s.last = e.Time
		}
	}
	_ = audit.Each(look)
	if !oldest.IsZero() && oldest.After(from) { // the newest files don't reach back 30 days
		_ = audit.EachOlder(from, oldest, look)
	}
	if !oldest.IsZero() && (l.since.IsZero() || oldest.Before(l.since)) {
		l.since = oldest
	}
	return l
}

// lastIn is the last use of any key in dir or below it.
func (l *reviewLog) lastIn(dir string) (last time.Time) {
	dirs := []string{filepath.Clean(dir)}
	if p := physical(dir); p != dirs[0] {
		dirs = append(dirs, p)
	}
	for _, u := range l.uses {
		for _, d := range dirs {
			if (u.Cwd == d || strings.HasPrefix(u.Cwd, d+"/")) && u.Last.After(last) {
				last = u.Last
			}
		}
	}
	return last
}

// covers says whether the log reaches back far enough to call something unused.
func (l *reviewLog) covers(now time.Time) bool {
	return !l.since.IsZero() && !l.since.After(now.Add(-reviewQuiet))
}

// reviewItems finds everything, kept or not, and says how far back the log goes.
func (a *App) reviewItems(f *store.File, now time.Time) ([]reviewItem, time.Time) {
	l := a.readReviewLog(f, now)
	var items []reviewItem
	items = append(items, a.reviewApprovals(l, now)...)
	items = append(items, reviewKeys(f, l, now)...)
	items = append(items, reviewGrants(now)...)
	if ts, err := readTimed(); err != nil || !ts.AgentsScratch { // on: agents ask there now
		items = append(items, reviewScratch(l)...)
	}
	items = append(items, a.reviewAgents(f, l, now)...)
	return items, l.since
}

// quietFor says how long nothing was used: "No key used there in 64 days."
func quietFor(last, now time.Time, subject string) string {
	if last.IsZero() {
		return ""
	}
	return fmt.Sprintf("%s in %d days.", subject, int(now.Sub(last).Hours()/24))
}

// monthOf is "September", or "September 2025" in another year.
func monthOf(t, now time.Time) string {
	t = t.Local()
	if t.Year() == now.Local().Year() {
		return t.Format("January")
	}
	return t.Format("January 2006")
}

func (a *App) reviewApprovals(l *reviewLog, now time.Time) []reviewItem {
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return nil
	}
	type approval struct {
		path string
		at   time.Time
		keys []string
	}
	var all []approval
	for p, g := range tr.Projects {
		all = append(all, approval{p, g.TrustedAt, g.Tokens})
	}
	for p, g := range tr.EnvFiles {
		all = append(all, approval{p, g.TrustedAt, g.Tokens})
	}
	for p, g := range tr.Files {
		if _, dup := tr.EnvFiles[p]; !dup {
			all = append(all, approval{p, g.TrustedAt, g.Names()})
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].path < all[j].path })
	var out []reviewItem
	for _, ap := range all {
		dir := filepath.Dir(ap.path)
		it := reviewItem{What: folderLabel(dir), Path: ap.path, Keys: append([]string{}, ap.keys...),
			Command: "ocluso untrust " + shellQuoteIf(tilde(ap.path)), Argv: []string{"untrust", ap.path}, Action: "Take back"}
		approved := "Approved"
		if !ap.at.IsZero() {
			approved = "Approved in " + monthOf(ap.at, now)
		}
		if _, err := os.Lstat(ap.path); err != nil {
			it.Kind, it.ID = rvFolder, reviewID(rvFolder, ap.path)
			if _, err := os.Lstat(dir); err != nil {
				it.Why = approved + ". The folder is gone."
			} else {
				it.Why = approved + ". The file it approved is gone."
			}
			out = append(out, it)
			continue
		}
		if now.Sub(ap.at) < reviewQuiet {
			continue
		}
		last := l.lastIn(dir)
		switch {
		case !last.IsZero() && now.Sub(last) < reviewQuiet:
			continue
		case !last.IsZero():
			it.Why = approved + ". " + quietFor(last, now, "No key used there")
			it.LastUsed = &last
		case l.covers(now) && !l.since.After(ap.at):
			it.Why = approved + ". No key used there since."
		case l.covers(now):
			it.Why = approved + ". No key used there since " + l.since.Local().Format("2 Jan 2006") + ", as far back as the log goes."
		default:
			continue // the log is too young to say
		}
		it.Kind, it.ID = rvApproval, reviewID(rvApproval, ap.path)
		out = append(out, it)
	}
	return out
}

func reviewKeys(f *store.File, l *reviewLog, now time.Time) []reviewItem {
	var out []reviewItem
	for _, t := range f.Tokens {
		if t.CreatedAt.IsZero() || now.Sub(t.CreatedAt) < reviewQuiet {
			continue
		}
		last := l.lastKey[t.Name]
		added := "Added in " + monthOf(t.CreatedAt, now)
		it := reviewItem{ID: reviewID(rvKey, t.Name), Kind: rvKey, What: t.Name, Keys: []string{t.Name},
			Command: "ocluso rm " + t.Name, Argv: []string{"rm", t.Name, "--yes"}, Action: "Delete"}
		switch {
		case !last.IsZero() && now.Sub(last) < reviewQuiet:
			continue
		case !last.IsZero():
			it.Why = added + ". " + quietFor(last, now, "Not used")
			it.LastUsed = &last
		case !l.since.IsZero() && !l.since.After(t.CreatedAt.Add(24*time.Hour)):
			it.Why = added + ". Never used on this Mac."
		case l.covers(now):
			it.Why = added + ". Not used since " + l.since.Local().Format("2 Jan 2006") + ", as far back as the log goes."
		default:
			continue
		}
		it.Why += " Deleting it here doesn't cancel it at " + firstNonEmpty(providerTitle(t.Provider), "its provider") + "."
		out = append(out, it)
	}
	return out
}

// providerTitle is the provider's name for a sentence, or "".
func providerTitle(p string) string {
	switch p {
	case "", "custom", "jwt":
		return ""
	case "github":
		return "GitHub"
	case "gitlab":
		return "GitLab"
	case "openai":
		return "OpenAI"
	case "aws":
		return "AWS"
	}
	return strings.ToUpper(p[:1]) + p[1:]
}

func reviewGrants(now time.Time) []reviewItem {
	open, err := unlock.List(unlockSocket())
	if err != nil {
		return nil
	}
	var out []reviewItem
	for _, w := range open {
		scope, _, _ := strings.Cut(w.Scope, "\x1f")
		where := ""
		switch {
		case strings.HasPrefix(scope, "dir:"):
			where = " in " + folderLabel(strings.TrimPrefix(scope, "dir:"))
		case strings.HasPrefix(scope, "key:"):
			where = " for " + strings.TrimPrefix(scope, "key:")
		}
		who := firstNonEmpty(agentNames[w.Label], firstNonEmpty(printable(w.Label), "a terminal"))
		until := w.Until
		it := reviewItem{ID: reviewID(rvGrant, w.Scope), Kind: rvGrant, What: who + where, Who: w.Label, Until: &until, Keys: w.Keys,
			Why:     fmt.Sprintf("Touch ID approved for %s%s, open for %s more.", who, where, unlock.Spoken(time.Until(w.Until))),
			Command: "ocluso lock", Argv: []string{"lock"}, Action: "Close"}
		if len(w.Keys) > 0 {
			it.Why = strings.TrimSuffix(it.Why, ".") + ": " + strings.Join(w.Keys, ", ") + "."
		}
		it.Why += " Closing closes every open window."
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until.Before(*out[j].Until) })
	return out
}

func reviewScratch(l *reviewLog) []reviewItem {
	var out []reviewItem
	for who, s := range l.scratch {
		name := firstNonEmpty(agentNames[who], printable(who))
		names := make([]string, 0, len(s.keys))
		for n := range s.keys {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool {
			if s.keys[names[i]] != s.keys[names[j]] {
				return s.keys[names[i]] > s.keys[names[j]]
			}
			return names[i] < names[j]
		})
		var counts []string
		for i, n := range names {
			if i == 5 && len(names) > 6 {
				counts = append(counts, fmt.Sprintf("%d more", len(names)-5))
				break
			}
			counts = append(counts, fmt.Sprintf("%s %s×", n, thousands(s.keys[n])))
		}
		last := s.last
		it := reviewItem{ID: reviewID(rvScratch, who), Kind: rvScratch, What: name, Who: who, Keys: names, Count: s.count, LastUsed: &last,
			Why: fmt.Sprintf("Got keys in temporary folders without asking, %s in the last 30 days: %s.", strings.Replace(times(s.count), strconv.Itoa(s.count), thousands(s.count), 1), strings.Join(counts, ", "))}
		if askEachTime != "" {
			it.Command, it.Argv, it.Action = "ocluso "+askEachTime, strings.Fields(askEachTime), "Ask each time"
		}
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// reviewAgents: connected agents that could still get a key, through ocluso's
// own MCP server or a server that gets keys from ocluso, with no conversation
// in 30 days. Only when the log reaches back that far.
func (a *App) reviewAgents(f *store.File, l *reviewLog, now time.Time) []reviewItem {
	if !l.covers(now) {
		return nil
	}
	apps := map[string]*agentApp{}
	get := func(name string) *agentApp {
		if apps[name] == nil {
			apps[name] = &agentApp{keys: map[string]bool{}, files: map[string]bool{}}
		}
		return apps[name]
	}
	none, _ := parse(nil, setupSpecs, false)
	if o, err := a.setupOptions(none); err == nil {
		for _, t := range setup.Tools(o) {
			if t.ID == "shell" || t.Status != "connected" && t.Status != "partial" {
				continue
			}
			for _, p := range t.Parts {
				if p.Name == "MCP server" && p.OK {
					get(t.Name).tool = t.ID
				}
			}
		}
	}
	for _, s := range a.mcpServers(f) {
		if s.Status != "protected" || len(s.Tokens) == 0 {
			continue
		}
		ap := get(s.App)
		name := s.Server
		if a.Agent || name == wholeFile {
			name = displayName(name) // a project's file names it, and this may go into an agent's context
		}
		ap.servers = append(ap.servers, name)
		ap.files[s.File] = true
		for _, k := range s.Tokens {
			ap.keys[k] = true
		}
	}
	return agentItems(apps, l, now)
}

// agentApp is one AI app that could get keys.
type agentApp struct {
	tool    string   // the id `ocluso teardown --only` takes, if setup connected ocluso's MCP server
	servers []string // its MCP servers that get keys from ocluso
	keys    map[string]bool
	files   map[string]bool // the settings files those servers are in
}

// agentItems: the apps with no conversation in 30 days, and no server using their keys.
func agentItems(apps map[string]*agentApp, l *reviewLog, now time.Time) []reviewItem {
	var out []reviewItem
	for name, ap := range apps {
		actor := actorOf(name)
		last := l.actor[actor]
		if !last.IsZero() && now.Sub(last) < reviewQuiet {
			continue
		}
		busy := false
		for k := range ap.keys {
			if t, ok := l.server[k]; ok && now.Sub(t) < reviewQuiet {
				busy = true // a server still gets this key; it may be this app's
			}
		}
		if busy {
			continue
		}
		var why []string
		if ap.tool != "" {
			why = append(why, "Ocluso's MCP server is connected, so it can run commands with your keys.")
		}
		keys := keys(ap.keys)
		if len(ap.servers) > 0 {
			sort.Strings(ap.servers)
			why = append(why, fmt.Sprintf("Its MCP %s %s can still get %s.", map[bool]string{true: "server", false: "servers"}[len(ap.servers) == 1],
				strings.Join(ap.servers, ", "), strings.Join(keys, ", ")))
		}
		if last.IsZero() {
			why = append(why, "No conversation since "+l.since.Local().Format("2 Jan 2006")+", as far back as the log goes.")
		} else {
			why = append(why, quietFor(last, now, "No conversation"))
		}
		it := reviewItem{ID: reviewID(rvAgent, name), Kind: rvAgent, What: name, Who: actor, Keys: keys, Why: strings.Join(why, " ")}
		if !last.IsZero() {
			it.LastUsed = &last
		}
		if ap.tool != "" {
			it.Command, it.Argv, it.Action = "ocluso teardown --only "+ap.tool, []string{"teardown", "--only", ap.tool, "--yes"}, "Disconnect"
			if len(ap.servers) > 0 {
				it.Why += " Disconnecting leaves its own MCP servers; remove those in " + strings.Join(folderLabels(ap.files), ", ") + "."
			}
		} else {
			it.Why += " To stop it, remove those servers in " + strings.Join(folderLabels(ap.files), ", ") + "."
		}
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].What < out[j].What })
	return out
}

func folderLabels(files map[string]bool) []string {
	var out []string
	for _, f := range keys(files) {
		out = append(out, folderLabel(f))
	}
	return out
}

// actorOf is the name the log gives an app's agent: "Claude Code" is claude-code.
func actorOf(app string) string {
	if app == "GitHub Copilot" {
		return "copilot"
	}
	for id, n := range agentNames {
		if n == app {
			return id
		}
	}
	return strings.ToLower(strings.ReplaceAll(app, " ", "-"))
}

func (a *App) reviewDone(now time.Time) error {
	if err := a.refuseAgent("finishing the review"); err != nil {
		return err
	}
	var next time.Time
	if err := a.update(func(f *store.File) error {
		r := f.Settings.Review
		if r == nil {
			r = &store.Review{}
			f.Settings.Review = r
		}
		done := now.UTC()
		r.Done = &done
		for id, until := range r.Kept {
			if !until.After(now) {
				delete(r.Kept, id)
			}
		}
		next = done.AddDate(0, 1, 0)
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "review done; next on " + next.Format("2006-01-02")})
	a.printf("Review done. The next one is on %s.\n", next.Local().Format("2 Jan 2006"))
	return nil
}

func (a *App) reviewKeep(f *store.File, now time.Time, ids []string) error {
	if err := a.refuseAgent("keeping items out of the review"); err != nil {
		return err
	}
	known := map[string]reviewItem{}
	items, _ := a.reviewItems(f, now)
	for _, it := range items {
		known[it.ID] = it
	}
	for _, id := range ids {
		if _, ok := known[id]; !ok {
			return fmt.Errorf("the review has no item %s; see them with: ocluso review --all", printable(id))
		}
	}
	until := now.Add(reviewKeep).UTC()
	if err := a.update(func(f *store.File) error {
		r := f.Settings.Review
		if r == nil {
			r = &store.Review{}
			f.Settings.Review = r
		}
		if r.Kept == nil {
			r.Kept = map[string]time.Time{}
		}
		for _, id := range ids {
			r.Kept[id] = until
		}
		return nil
	}); err != nil {
		return err
	}
	for _, id := range ids {
		it := known[id]
		a.audit(audit.Entry{Event: "edit", Via: "cli", Command: cmdline(), Result: "kept out of the review until " + until.Format("2006-01-02") + ": " + it.Kind + " " + it.What})
		a.printf("Kept: %s. It stays out of the review until %s.\n", it.What, until.Local().Format("2 Jan 2006"))
	}
	return nil
}

var reviewHeads = []struct{ kind, head string }{
	{rvApproval, "Approvals nothing used for 30 days"},
	{rvFolder, "Approvals for folders that are gone"},
	{rvKey, "Keys nothing used for 30 days"},
	{rvGrant, "Touch ID windows still open"},
	{rvScratch, "Agents getting keys in temporary folders without asking"},
	{rvAgent, "Agents not used for 30 days that can still get keys"},
}

func (a *App) printReview(out reviewOut, now time.Time) {
	when := "No review is due: there are no keys yet."
	if out.Next != nil {
		when = "Next review: " + out.Next.Local().Format("2 Jan 2006") + "."
		if out.Due {
			when = "The review is due."
		}
	}
	kept := ""
	if out.Kept > 0 {
		kept = fmt.Sprintf(" (%s kept out; see them with --all)", plural(out.Kept, "item"))
	}
	if len(out.Items) == 0 {
		a.printf("Nothing to tidy%s. %s\n", kept, when)
		if out.Due {
			a.printf("Mark it done: ocluso review --done\n")
		}
		return
	}
	a.printf("%s to look at%s. %s\n", strings.ToUpper(plural(len(out.Items), "thing")[:1])+plural(len(out.Items), "thing")[1:], kept, when)
	for _, h := range reviewHeads {
		first := true
		for _, it := range out.Items {
			if it.Kind != h.kind {
				continue
			}
			if first {
				a.printf("\n%s\n", a.paint(a.Stdout, bold, h.head))
				first = false
			}
			a.printf("  %s\n    %s\n", it.What, it.Why)
			do := ""
			if it.Command != "" {
				do = it.Command + "   or "
			}
			if it.KeptUntil != nil {
				a.printf("    %skept until %s\n", do, it.KeptUntil.Local().Format("2 Jan 2006"))
			} else {
				a.printf("    %skeep: ocluso review --keep %s\n", do, it.ID)
			}
		}
	}
	a.printf("\nWhen you're through: ocluso review --done (the next one is a month later)\n")
}

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/alerts"
	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/programs"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/record"
	"github.com/ocluso/ocluso/internal/store"
	"github.com/ocluso/ocluso/internal/touchid"
)

// ocluso's record of the settings that protect keys (package record). Each of
// the files it covers is held to it as it is read: what the file loosened
// without ocluso doesn't count, and the user is told once. What ocluso itself
// writes is recorded as it is written, so the CLI, the app (which runs the
// CLI) and `rules apply` change nothing about how they work.
//
//   - tokens.json and tokens-extra.json: who may have each key, its level,
//     stand-in, folders and commands; the floor, the app's alerts, where the
//     log goes, paused agents, protected Kubernetes contexts, approved MCP
//     servers, a repository's keys.
//   - agents.json: the AI tools you named.
//   - programs.json: which program each command name stood for.
//   - trusted-projects.json: the repositories you approved.
//
// The record is checked against its check value where that matters: before
// ocluso writes a new one (so that a forged record is never made genuine),
// before a key goes to an AI agent, and in the app's minute sweep. A record
// that doesn't check out keeps every key from AI agents until a person looks:
// ocluso changes.
//
// An ocluso older than this one writes the files without recording. What it
// makes stricter counts, as anything stricter does; what it loosens is told
// once, like any other change ocluso didn't record, and the record is made
// again when you accept it. Nothing is asked for that: one alert at most.

func recordPath() string { return filepath.Join(config.Dir(), "record.json") }

func init() {
	store.Watch.Loaded, store.Watch.Saved = tokensLoaded, tokensSaved
	programs.Watch.Loaded, programs.Watch.Saved = programsLoaded, programsSaved
	project.Watch.Loaded, project.Watch.Saved = trustLoaded, trustSaved
}

// recordMAC asks the signed helper for a check value. Tests replace it.
var recordMAC record.MACer = func(data []byte) ([]byte, error) {
	m, err := touchid.MAC(data)
	if errors.Is(err, touchid.ErrNoMAC) {
		return nil, record.ErrNoHelper
	}
	return m, err
}

// checksumOnly reports whether a record made with only a checksum can be
// ocluso's own: some copy of ocluso here has no helper that makes check
// values. Where every copy has one, it was made by someone else (or by a copy
// that has since been replaced, which is rare and costs one alert).
var checksumOnly = func() bool {
	if _, err := recordMAC([]byte("ocluso-record-probe")); errors.Is(err, record.ErrNoHelper) {
		return true
	}
	return touchid.Tieable(touchid.Copies(config.Home())) != nil
}

func samePath(a, b string) bool { return filepath.Clean(a) == filepath.Clean(b) }

// --- what each file says, as the record keeps it ------------------------------

func keySnap(t *store.Token) record.Key {
	return record.Key{Created: t.CreatedAt, NoAgents: t.AgentDenied, Agents: t.AgentsAllowed, Level: store.LevelRank(t.Level),
		StandIn: t.StandIn, ShortLived: t.ShortLived, LockedOnly: t.LockedOnly, Only: t.Only, AsksOut: t.Elsewhere != "", Commands: t.Commands,
		AskToPush: t.AskToPush, ReadOnly: t.ReadOnly, Remote: t.Remote, ShortRight: compactJSON(t.ShortPolicies), ShortAt: shortAt(t),
		AskHosts: t.AskHosts, Hosts: t.Hosts}
}

// shortAt is where a short-lived key's parent is sent to make keys, for the
// record: a hand-made change there would send it elsewhere.
func shortAt(t *store.Token) string {
	if !t.ShortLived || t.SignIn != "" || t.Provider != "vault" && t.Provider != "jfrog" && t.Provider != "cloudflare" && !tsName(t) {
		return ""
	}
	return firstNonEmpty(t.APIURL, "-")
}

func settingsSnap(s *store.Settings) record.Settings {
	r := record.Settings{Floor: store.LevelRank(s.Floor), AlertsOff: s.Notify.AlertsOff, PlainOff: s.Notify.PlainOff, ProjOff: s.Notify.ProjectsOff, Downloads: s.Notify.Downloads,
		Remote: s.Remote, PlainKeys: s.KeychainPlain, KeepAt: s.KeepAt, Optional: s.KeyOptional}
	if s.LogTo != nil {
		b, _ := json.Marshal(s.LogTo)
		r.LogTo = string(b)
	}
	if s.Paused != nil {
		if s.Paused.Agents != nil {
			r.Paused = append(r.Paused, "agents")
		}
		for id := range s.Paused.Sessions {
			r.Paused = append(r.Paused, "session:"+id)
		}
	}
	for _, c := range s.KubeProtected {
		b, _ := json.Marshal(c)
		r.Kube = append(r.Kube, string(b))
	}
	for _, m := range s.MCP {
		b, _ := json.Marshal(m)
		r.MCP = append(r.MCP, string(b))
	}
	for dir, m := range s.Repos {
		for k, v := range m {
			r.Repos = append(r.Repos, dir+"\x00"+k+"\x00"+v)
		}
	}
	for web, a := range s.SignInApps {
		r.SignIn = append(r.SignIn, signInAppSnap(web, a))
	}
	return r
}

func signInAppSnap(web string, a store.SignInApp) string {
	return web + "\x00" + a.Kind + "\x00" + a.ClientID + "\x00" + a.Name
}

func tokensSnap(f *store.File, s *record.Snapshot) {
	s.Keys = map[string]record.Key{}
	for _, t := range f.Tokens {
		s.Keys[t.Name] = keySnap(t)
	}
	s.Settings = settingsSnap(&f.Settings)
}

func programSnap(p programs.Program) string { return p.Command + "\x00" + p.Real + "\x00" + p.Sum }

func programsSnap(f *programs.File) (out []string) {
	for _, p := range f.Programs {
		out = append(out, programSnap(p))
	}
	return out
}

func trustSnap(t *project.Trust) (out []string) {
	for path, g := range t.Projects {
		b, _ := json.Marshal(g)
		out = append(out, "project\x00"+path+"\x00"+string(b))
	}
	for path, g := range t.EnvFiles {
		b, _ := json.Marshal(g)
		out = append(out, "env\x00"+path+"\x00"+string(b))
	}
	for path, g := range t.Files {
		b, _ := json.Marshal(g)
		out = append(out, "file\x00"+path+"\x00"+string(b))
	}
	return out
}

// levelAt is the level of a rank.
func levelAt(rank int) string {
	if rank <= 0 || rank >= len(store.Levels) {
		return ""
	}
	return store.Levels[rank]
}

// applyKey makes t what counts.
func applyKey(t *store.Token, k record.Key) {
	t.AgentDenied, t.AgentsAllowed = k.NoAgents, k.Agents
	if store.LevelRank(t.Level) < k.Level {
		t.Level = levelAt(k.Level)
	}
	t.StandIn, t.ShortLived, t.LockedOnly, t.Only, t.Commands = k.StandIn, k.ShortLived, k.LockedOnly, k.Only, k.Commands
	if !k.AsksOut {
		t.Elsewhere = ""
	}
	t.AskToPush, t.ReadOnly, t.Remote = k.AskToPush, k.ReadOnly, k.Remote
	t.AskHosts, t.Hosts = k.AskHosts, k.Hosts
	if k.ShortRight != "" {
		t.ShortPolicies = json.RawMessage(k.ShortRight)
	}
	if k.ShortAt != "" {
		t.APIURL = strings.TrimPrefix(k.ShortAt, "-")
	}
}

// applySettings makes s what counts: eff, with what only the record has.
func applySettings(s *store.Settings, eff record.Settings, since time.Time) {
	if store.LevelRank(s.Floor) < eff.Floor {
		s.Floor = levelAt(eff.Floor)
	}
	s.Notify.AlertsOff, s.Notify.PlainOff, s.Notify.ProjectsOff, s.Notify.Downloads = eff.AlertsOff, eff.PlainOff, eff.ProjOff, eff.Downloads
	s.Remote, s.KeychainPlain, s.KeepAt, s.KeyOptional = eff.Remote, eff.PlainKeys, eff.KeepAt, eff.Optional
	if now := settingsSnap(s); now.LogTo != eff.LogTo && eff.LogTo != "" {
		var l store.LogTo
		if json.Unmarshal([]byte(eff.LogTo), &l) == nil {
			s.LogTo = &l
		}
	}
	for _, p := range eff.Paused {
		if s.Paused == nil {
			s.Paused = &store.Paused{}
		}
		at := since
		if p == "agents" && s.Paused.Agents == nil {
			s.Paused.Agents = &at
		} else if id, ok := strings.CutPrefix(p, "session:"); ok && s.Paused.Sessions[id].IsZero() {
			if s.Paused.Sessions == nil {
				s.Paused.Sessions = map[string]time.Time{}
			}
			s.Paused.Sessions[id] = at
		}
	}
	have := map[string]bool{}
	for _, k := range settingsSnap(s).Kube {
		have[k] = true
	}
	for _, k := range eff.Kube {
		var c store.KubeCluster
		if !have[k] && json.Unmarshal([]byte(k), &c) == nil {
			s.KubeProtected = append(s.KubeProtected, c)
		}
	}
	keepMCP := s.MCP[:0]
	for _, m := range s.MCP {
		if b, _ := json.Marshal(m); contains(eff.MCP, string(b)) {
			keepMCP = append(keepMCP, m)
		}
	}
	s.MCP = keepMCP
	for web, a := range s.SignInApps {
		if !contains(eff.SignIn, signInAppSnap(web, a)) {
			delete(s.SignInApps, web)
		}
	}
	for dir, m := range s.Repos {
		for k, v := range m {
			if !contains(eff.Repos, dir+"\x00"+k+"\x00"+v) {
				delete(m, k)
			}
		}
		if len(m) == 0 {
			delete(s.Repos, dir)
		}
	}
}

// --- held to the record as they are read ----------------------------------

// recorded reads the record for a file being read. nil: there is none to hold it
// to, or it can't be read (recordState says so).
func recorded() *record.Snapshot {
	r, err := record.Read(recordPath())
	if r == nil || err != nil {
		return nil
	}
	s, err := r.Snapshot()
	if err != nil {
		return nil
	}
	return s
}

func tokensLoaded(path string, f *store.File) {
	if !samePath(path, config.TokensFile()) {
		return
	}
	s := recorded()
	if s == nil {
		firstRecord(f)
		return
	}
	var why []string
	for _, t := range f.Tokens {
		rec, ok := s.Keys[t.Name]
		ok = ok && rec.Created.Equal(t.CreatedAt)
		eff, w := record.StricterKey(rec, ok, keySnap(t))
		if len(w) > 0 {
			applyKey(t, eff)
			for _, x := range w {
				why = append(why, t.Name+": "+x)
			}
		}
	}
	if eff, w := record.StricterSettings(s.Settings, settingsSnap(&f.Settings)); len(w) > 0 {
		applySettings(&f.Settings, eff, time.Now())
		why = append(why, w...)
	}
	f.Settings.Recorded = true
	tellOutside(config.TokensFile(), why)
}

func tokensSaved(path string, f *store.File) {
	if samePath(path, config.TokensFile()) {
		updateRecord(func(s *record.Snapshot) { tokensSnap(f, s) })
	}
}

func programsFileLoaded(path string) bool { return samePath(path, programsFile()) }

func programsLoaded(path string, f *programs.File) {
	s := recorded()
	if s == nil || !programsFileLoaded(path) {
		return
	}
	keep, why := record.StricterList(s.Programs, programsSnap(f), func(x string) string {
		c, rest, _ := strings.Cut(x, "\x00")
		p, _, _ := strings.Cut(rest, "\x00")
		return fmt.Sprintf("%s counts as the program for %s", p, c)
	})
	if len(why) == 0 {
		return
	}
	out := f.Programs[:0]
	for _, p := range f.Programs {
		if keep[programSnap(p)] {
			out = append(out, p)
		}
	}
	f.Programs = out
	tellOutside(path, why)
}

func programsSaved(path string, f *programs.File) {
	if programsFileLoaded(path) {
		updateRecord(func(s *record.Snapshot) { s.Programs = programsSnap(f) })
	}
}

func trustLoaded(path string, t *project.Trust) {
	s := recorded()
	if s == nil || !samePath(path, config.TrustedProjects()) {
		return
	}
	keep, why := record.StricterList(s.Trusted, trustSnap(t), func(x string) string {
		_, rest, _ := strings.Cut(x, "\x00")
		p, _, _ := strings.Cut(rest, "\x00")
		return "approved: " + tilde(p)
	})
	if len(why) == 0 {
		return
	}
	drop := func(kind string, m any) {
		switch m := m.(type) {
		case map[string]project.Grant:
			for p, g := range m {
				if b, _ := json.Marshal(g); !keep[kind+"\x00"+p+"\x00"+string(b)] {
					delete(m, p)
				}
			}
		case map[string]project.FileGrant:
			for p, g := range m {
				if b, _ := json.Marshal(g); !keep[kind+"\x00"+p+"\x00"+string(b)] {
					delete(m, p)
				}
			}
		}
	}
	drop("project", t.Projects)
	drop("env", t.EnvFiles)
	drop("file", t.Files)
	tellOutside(path, why)
}

func trustSaved(path string, t *project.Trust) {
	if samePath(path, config.TrustedProjects()) {
		updateRecord(func(s *record.Snapshot) { s.Trusted = trustSnap(t) })
	}
}

func agentsHeld(a addedAgents) addedAgents {
	s := recorded()
	if s == nil {
		return a
	}
	eff, why := record.StricterAgents(s.Agents, a.Programs)
	if len(why) > 0 {
		a.Programs = eff
		tellOutside(agentsFile(), why)
	}
	return a
}

// --- the record itself --------------------------------------------------------

// asIs is every covered file as it is on disk.
func asIs() (*record.Snapshot, error) {
	s := &record.Snapshot{}
	f, err := store.LoadAsIs(config.TokensFile())
	if err != nil {
		return nil, err
	}
	tokensSnap(f, s)
	ag, err := readAgentsAsIs()
	if err != nil {
		return nil, err
	}
	s.Agents = ag.Programs
	pf, err := programs.LoadAsIs(programsFile())
	if err != nil {
		return nil, err
	}
	s.Programs = programsSnap(pf)
	tr, err := project.LoadTrustAsIs(config.TrustedProjects())
	if err != nil {
		return nil, err
	}
	s.Trusted = trustSnap(tr)
	return s, nil
}

// firstRecord makes the first record, from the files as they are: the first
// time this ocluso runs. A record that went, while tokens.json says there was
// one, is not made again: that is for a person (ocluso changes accept).
func firstRecord(f *store.File) {
	if f.Settings.Recorded {
		tellBroken("ocluso's record of your settings is gone")
		return
	}
	err := record.Locked(recordPath(), func() error {
		if r, err := record.Read(recordPath()); r != nil || err != nil {
			return nil // made meanwhile
		}
		s, err := asIs()
		if err != nil {
			return err
		}
		tokensSnap(f, s)
		_, err = record.Write(recordPath(), s, recordMAC, time.Now())
		return err
	})
	// Only a record that is there says so: one that couldn't be made now is
	// made the next time.
	f.Settings.Recorded = err == nil
}

// updateRecord records what ocluso itself just wrote. Nothing is recorded
// over a record that doesn't check out, or by a copy that can't vouch for its
// records over one that could: the next read tells that.
func updateRecord(fn func(*record.Snapshot)) {
	_ = record.Locked(recordPath(), func() error {
		r, err := record.Read(recordPath())
		if r == nil && err == nil {
			s, err := asIs()
			if err != nil {
				return err
			}
			fn(s)
			_, err = record.Write(recordPath(), s, recordMAC, time.Now())
			return err
		}
		s, serr := r.Snapshot()
		if err != nil || serr != nil {
			return nil
		}
		was, _ := r.Snapshot()
		if fn(s); record.Same(was, s) {
			return nil // nothing that protects changed: most writes
		}
		switch state, _ := r.Check(recordMAC); {
		case state == record.Broken:
			tellBroken("ocluso's record of your settings doesn't check out")
			return nil
		case state == record.Unprovable:
			return nil // the helper's record stays the helper's
		case r.By == record.ByChecksum && !checksumOnly():
			tellBroken("ocluso's record of your settings has no check value from the Touch ID helper, though every copy of ocluso here could make one")
			return nil
		}
		_, err = record.Write(recordPath(), s, recordMAC, time.Now())
		return err
	})
}

// recordState says how the record stands: record.Fine, Unprovable or Broken,
// and why. Looked at once a minute at most, also in an MCP server that runs
// for hours.
func (a *App) recordState() (string, string) {
	if a.recState != "" && time.Since(a.recAt) < time.Minute {
		return a.recState, a.recWhy
	}
	a.recState, a.recWhy = recordCheck()
	a.recAt = time.Now()
	return a.recState, a.recWhy
}

func recordCheck() (string, string) {
	r, err := record.Read(recordPath())
	switch {
	case err != nil:
		return record.Broken, err.Error()
	case r == nil:
		if f, err := store.LoadAsIs(config.TokensFile()); err == nil && f.Settings.Recorded {
			return record.Broken, "it is gone"
		}
		return record.Fine, ""
	}
	state, err := r.Check(recordMAC)
	why := ""
	if err != nil {
		why = err.Error()
	}
	if state == record.Fine && r.By == record.ByChecksum && !checksumOnly() {
		return record.Broken, "it has no check value from the Touch ID helper, though every copy of ocluso here could make one"
	}
	return state, why
}

// recordBars is why no key goes to an AI agent now, or "".
func (a *App) recordBars() string {
	if state, why := a.recordState(); state == record.Broken {
		tellBroken("ocluso's record of your settings doesn't check out: " + why)
		return "off-limits to AI agents until the user checks ocluso's settings (ocluso changes): ocluso's record of them doesn't check out"
	}
	return ""
}

// recordSweep is the app's minute look at the record.
func (a *App) recordSweep() {
	if state, why := a.recordState(); state == record.Broken {
		tellBroken("ocluso's record of your settings doesn't check out: " + why)
	}
}

// --- telling the user, once -------------------------------------------------

// tellOutside tells the user that file was loosened outside ocluso, once for
// each such change.
func tellOutside(file string, why []string) {
	if len(why) == 0 {
		return
	}
	sort.Strings(why)
	text := tilde(file) + " was changed outside ocluso, and that doesn't count: " + strings.Join(why, "; ") +
		". If you made it, make it with ocluso, or accept it: ocluso changes"
	// The same change after a new record (one accepted, say) is news again.
	sum := ""
	if r, _ := record.Read(recordPath()); r != nil {
		sum = r.Sum
	}
	tellOnce("outside|"+record.Sum([]byte(sum+"\n"+file+"\n"+strings.Join(why, "\n"))), 0, alerts.Item{Kind: "protection", File: tilde(file), Why: text})
}

// tellBroken tells the user that the record doesn't check out: once a day
// while it lasts.
func tellBroken(why string) {
	tellOnce("record|"+why, 24*time.Hour, alerts.Item{Kind: "protection", File: tilde(recordPath()),
		Why: why + ". Until you look, AI agents get no keys. See: ocluso changes"})
}

// tellOnce tells it, unless id was told already: ever, or within again.
func tellOnce(id string, again time.Duration, it alerts.Item) {
	a := &App{Now: time.Now}
	_ = alerts.Update(alertsFile(), a.firstAlerts, func(s *alerts.State) bool {
		if s.Known == nil {
			s.Known = map[string]time.Time{}
		}
		now := time.Now().UTC()
		if at, told := s.Known[id]; told && (again == 0 || now.Sub(at) < again) {
			return false
		}
		s.Known[id] = now
		it.ID, it.At = audit.NewID(), now
		s.Tell(it)
		return true
	})
}

// compactJSON is b without the spaces that saving with indents puts in, so
// that the record compares what it says, not how it was laid out.
func compactJSON(b []byte) string {
	var c bytes.Buffer
	if json.Compact(&c, b) != nil {
		return string(b)
	}
	return c.String()
}

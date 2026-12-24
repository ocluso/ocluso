package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/rules"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/unlock"
)

// A conversation keeps to its project. An AI agent working in one project
// shouldn't quietly pick up another project's keys by running
// `cd ~/Projects/api && …`.
//
//   - Its project is the repository of the folder the conversation started in,
//     from the session-start hooks (Claude Code, Codex); for other agents, the
//     project of its first use through ocluso. A git worktree counts as its
//     main repository. A conversation that started outside any project has none.
//   - Keys tied to a project are project-only keys (--only), keys a trusted
//     .ocluso.toml names, and `ocluso use` choices. Those are given only in the
//     conversation's own project. Keys for every project work anywhere.
//   - Leaving is decided by `project` in rules.toml: ask (the default: Touch
//     ID, once or for this conversation for an hour), refuse, or off. It holds
//     in watch mode too: watch is about the rules for keys, and with no rules
//     file at all this asks.
//
// The conversation's id is what the agent reports, and the folder is where the
// command runs: an agent that starts a new conversation elsewhere, or hides
// its id, isn't stopped by this. A clue, like every agent rule. People at the
// keyboard are never held to a project.

func conversationsFile() string { return filepath.Join(config.Dir(), "conversations.json") }

type conversation struct {
	Project string    `json:"project"` // "" for none
	At      time.Time `json:"at"`
	From    string    `json:"from"` // "hook", or "first use"
}

// gitProject is the repository dir is in, as its main checkout, "" if none.
// The home folder never counts, even when people keep it in git.
func gitProject(dir string) string {
	if dir == "" {
		return ""
	}
	d := physical(dir)
	home := physical(config.Home())
	for ; d != home && d != filepath.Dir(d); d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return firstNonEmpty(mainWorktree(d), d)
		}
	}
	return ""
}

// projectOf is the project a folder belongs to: its repository, else the
// folder itself.
func projectOf(dir string) string { return firstNonEmpty(gitProject(dir), physical(dir)) }

// updateConversations changes the record of conversations, under a lock.
func updateConversations(fn func(map[string]conversation)) error {
	if err := config.EnsureDir(); err != nil {
		return err
	}
	lf, err := os.OpenFile(conversationsFile()+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	for try := 0; syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; try++ {
		if try == 100 {
			return errors.New("busy")
		}
		time.Sleep(5 * time.Millisecond)
	}
	m := readConversations()
	fn(m)
	for id, c := range m { // conversations of over a month ago are over
		if time.Since(c.At) > 31*24*time.Hour {
			delete(m, id)
		}
	}
	b, _ := json.Marshal(m)
	tmp := conversationsFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, conversationsFile())
}

func readConversations() map[string]conversation {
	m := map[string]conversation{}
	if b, err := os.ReadFile(conversationsFile()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// conversationStarted records where a conversation started, from its
// session-start hook. The first record stands: a resumed conversation keeps
// its project.
func (a *App) conversationStarted(cwd string) {
	id := a.sessionID()
	if id == "" || cwd == "" || !filepath.IsAbs(cwd) {
		return
	}
	_ = updateConversations(func(m map[string]conversation) {
		if _, ok := m[id]; !ok {
			m[id] = conversation{Project: gitProject(cwd), At: a.Now().UTC(), From: "hook"}
		}
	})
}

// conversationProject is the project of the current agent's conversation.
// known is false if it has none recorded: then this use makes dir's project
// its own.
func (a *App) conversationProject(id, dir string) (proj string, known bool) {
	c, ok := readConversations()[id]
	if ok {
		return c.Project, true
	}
	_ = updateConversations(func(m map[string]conversation) {
		if _, ok := m[id]; !ok {
			m[id] = conversation{Project: gitProject(dir), At: a.Now().UTC(), From: "first use"}
		}
	})
	return gitProject(dir), false
}

// tiedTo is the project t belongs to when used in dir, "" if it is a key for
// every project there.
func (a *App) tiedTo(f *store.File, t *store.Token, dir string) string {
	for _, o := range t.Only {
		if inFolders([]string{o}, dir) {
			return projectOf(o)
		}
	}
	if p, err := project.Find(dir); err == nil && p != nil {
		if tr, err := project.LoadTrust(config.TrustedProjects()); err == nil && tr.State(p) == project.TrustOK {
			for _, n := range p.TokenNames() {
				if n == t.Name || f.ByEnv(n) == t {
					return projectOf(filepath.Dir(p.Path))
				}
			}
		}
	}
	best := ""
	for folder, choices := range f.Settings.Repos {
		if !inFolders([]string{folder}, dir) || len(folder) <= len(best) {
			continue
		}
		for _, to := range choices {
			if to == t.Name {
				best = folder
			}
		}
	}
	if best != "" {
		return projectOf(best)
	}
	return ""
}

// keepToProject is asked before an AI agent gets t for a command. nil: it
// may.
func (a *App) keepToProject(f *store.File, t *store.Token) error {
	if !a.Agent || a.checking || len(a.ruleCmd) == 0 {
		return nil
	}
	id := a.sessionID()
	if id == "" {
		return nil // the conversation can't be told
	}
	dir := a.workDir()
	tied := a.tiedTo(f, t, dir)
	if tied == "" {
		return nil
	}
	home, known := a.conversationProject(id, dir)
	if !known || home == tied {
		return nil
	}
	sets, err := a.ruleSets()
	if err != nil {
		return nil // checkRules refuses it
	}
	mode := rules.ProjectMode(sets)
	if mode == "off" {
		return nil
	}
	started := "outside any project"
	if home != "" {
		started = "in " + printable(tilde(home))
	}
	what := fmt.Sprintf("%s belongs to %s, and this conversation (%s) started %s", t.Name, printable(tilde(tied)), shortID(id), started)
	deny := func(msg string) error {
		e := audit.Entry{Event: "denied", Via: firstNonEmpty(a.use.via, "cli"), Tokens: []string{t.Name}, Command: a.asked(), Cwd: a.askDir, Result: "project: " + msg}
		if a.use.entry != nil {
			e = a.use.entry(e)
		}
		a.audit(e)
		return notApproved{msg: fmt.Sprintf("%s was not used: %s. A conversation keeps to its project. Don't retry; ask the user, or start a conversation in that project", t.Name, msg)}
	}
	if home == "" {
		return deny(what + ", so it gets no project's keys")
	}
	if mode == "refuse" {
		return deny(what)
	}
	return a.askVisit(t, tied, home, what, deny)
}

// askVisit asks for Touch ID to let this conversation into another project:
// once, or for an hour. The approval is for that one project, and closes like
// every window (screen lock, ocluso lock, the conversation's end).
func (a *App) askVisit(t *store.Token, tied, home, what string, deny func(string) error) error {
	scope := "visit:" + tied
	if a.timed != nil {
		if a.timed.allowed(a.stateKey(scope), t.Name) {
			return nil
		}
		if err := a.timed.refused(a.stateKey(scope)); err != nil {
			return err
		}
	}
	refuse := func(msg string) error {
		err := deny(msg)
		if a.timed != nil {
			a.timed.refuse(a.stateKey(scope), err)
		}
		return err
	}
	switch {
	case a.noWindows:
		return refuse(what + "; asking works only for the command itself, not through the broker")
	case a.kr != nil && a.kr.Background:
		return refuse(what + ", and nobody is asked in the background")
	}
	b, err := a.touch()
	if err != nil {
		return refuse(what + ": " + err.Error())
	}
	if until, held, err := unlock.Get(unlockSocket(), a.holderScope(scope)); err == nil {
		if k, ok := held[t.Name]; ok && isTouch(t) {
			b.Give(t.Name, k.Sum, k.Value)
		}
		if a.timed != nil {
			a.timed.allow(a.stateKey(scope), t.Name)
		}
		a.passedOn(passVisit, []string{t.Name}, openUntil(a, "this conversation in "+tilde(tied), until))
		return nil
	}
	q := a.windowAsk([]string{t.Name})
	q.Title = fmt.Sprintf("%s · %s started in %s and wants %s of %s", q.Who, shortID(a.sessionID()), filepath.Base(home), t.Name, filepath.Base(tied))
	offer(q, time.Hour, time.Hour)
	var touches []string
	if isTouch(t) {
		touches = []string{t.Name}
	}
	reason := fmt.Sprintf("let the AI agent %s use %s of %s. Its conversation started in %s", printable(a.AgentName), t.Name, tilde(tied), tilde(home))
	values, sums, lasts, err := b.OpenAll(touches, t.Name, reason, q)
	if err != nil {
		var no keyring.ErrNotRead
		why := err.Error()
		if errors.As(err, &no) {
			why = no.Why
		}
		return refuse(what + ", and it was not allowed: " + why)
	}
	if a.timed != nil {
		a.timed.allow(a.stateKey(scope), t.Name)
	}
	result := "project: allowed once: " + what
	if lasts > 0 {
		if lasts > time.Hour {
			lasts = time.Hour
		}
		until := a.Now().Add(lasts)
		if a.startHolder() == nil && unlock.Put(unlockSocket(), a.holderScope(scope), until, keysOf(values, sums)) == nil {
			result = fmt.Sprintf("project: this conversation may use %s's keys until %s: %s", tilde(tied), a.inZone(until).Format("15:04"), what)
		}
	}
	a.audit(audit.Entry{Event: "unlock", Via: "touch-id", Tokens: []string{t.Name}, Command: a.asked(), Cwd: a.askDir, Result: result})
	return nil
}

// addProject records, on an agent's use of a key, the project its conversation
// started in and, when it differs, the project of the folder it used the key
// in. The conversation's page lists the projects it visited from these.
func (a *App) addProject(e *audit.Entry) {
	if !a.Agent || e.Project != "" || e.Event != "access" && e.Event != "denied" && e.Event != "unlock" {
		return
	}
	id := firstNonEmpty(e.Session, a.sessionID())
	if id == "" {
		return
	}
	c, ok := readConversations()[id]
	if !ok {
		return
	}
	dir := firstNonEmpty(e.Cwd, a.workDir())
	e.Project = firstNonEmpty(c.Project, "none")
	if here := gitProject(dir); here != "" && here != c.Project {
		e.InProject = here
	}
}

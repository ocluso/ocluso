package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/health"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/store"
	"golang.org/x/term"
)

func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// width is the terminal's width, or 0 if the output goes somewhere else.
func (a *App) width() int {
	f, ok := a.Stdout.(*os.File)
	if !ok || !isTerminal(f) {
		return 0
	}
	if n, _ := strconv.Atoi(os.Getenv("COLUMNS")); n >= 20 {
		return n
	}
	if w, _, err := term.GetSize(int(f.Fd())); err == nil && w >= 20 {
		return w
	}
	return 80
}

func (a *App) cmdList(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}, {"exit-code", "", kBool}, {"all", "a", kBool}, {"quiet", "q", kBool}}, false)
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
	views := []tokenView{}
	worst := health.OK
	for _, v := range a.views(f) {
		if len(p.pos) == 0 || contains(p.pos, v.Name) {
			views = append(views, v)
			worst = health.Worst(worst, v.Health.Level)
		}
	}
	switch {
	case p.has("json"):
		a.healSSH() // the app asks every minute
		sweepKeyDirs()
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		// backend and keep_at: where new keys go, so that the app shows it as it is now, also after a
		// change made in a terminal.
		if err := enc.Encode(map[string]any{"tokens": views, "worst": worst.String(), "agent_context": a.Agent, "removed_keys": removedKeys(f), "keys_to_replace": unrepKeys(f),
			"backend": firstNonEmpty(f.Settings.Backend, keyring.PlatformDefault()), "keep_at": f.Settings.KeepAt}); err != nil {
			return err
		}
	case p.has("quiet"):
		for _, v := range views {
			a.printf("%s\n", v.Name)
		}
	case p.has("all"):
		a.printTable(views)
		a.printChanged(views)
	default:
		a.printKeys(f, views)
	}
	if p.has("exit-code") && worst != health.OK {
		return exitError{int(worst), ""}
	}
	return nil
}

// printKeys answers what people ask: does it work, when does it run out, who
// uses it?
func (a *App) printKeys(f *store.File, views []tokenView) {
	if len(views) == 0 {
		a.printf("No keys yet. Move yours in: ocluso start   Add one: ocluso add GITHUB_TOKEN --for gh,tofu\n")
		return
	}
	users := usedBy(f)
	var rows [][]cell
	for _, v := range views {
		works, runsOut := a.works(v), a.runsOut(v)
		by := append(append([]string{}, v.Commands...), users[v.Name]...)
		who := cell{shorten(by, 3), ""}
		if v.Kube != nil {
			var at []string
			for _, c := range v.Kube.Clusters {
				at = append(at, printable(c.Context))
			}
			who = cell{strings.TrimSuffix("kubectl: "+shorten(at, 3), ": "), ""}
		} else if v.SSH() {
			who = cell{"ssh, git", ""}
		} else if v.KeyFile != nil && len(by) == 0 {
			who = cell{"ocluso run, as a file", dim}
		} else if len(by) == 0 {
			who = cell{"only ocluso run", dim}
		}
		var notes []string
		if isTouch(v.Token) {
			notes = append(notes, "asks for Touch ID")
		}
		if s := v.AgentAccess(); s != "" {
			notes = append(notes, s)
		}
		if len(notes) > 0 {
			who.text += " (" + strings.Join(notes, ", ") + ")"
		}
		rows = append(rows, []cell{{v.Name, ""}, works, runsOut, who})
	}
	a.table([]string{"NAME", "WORKS", "RUNS OUT", "USED BY"}, rows)
	first := true
	for _, v := range views {
		if v.Health.Level == health.OK || len(v.Health.Reasons) == 0 {
			continue
		}
		if first {
			a.printf("\n")
			first = false
		}
		var why []string
		for _, r := range v.Health.Reasons {
			if !strings.HasPrefix(r, "never checked") {
				why = append(why, r)
			}
		}
		a.printf("%s: %s\n  %s\n", v.Name, strings.Join(why, "; "), fixFor(v))
	}
	a.printChanged(views)
	if a.width() > 0 {
		a.printf("\nMore: ocluso list --all   Ask the providers: ocluso check\n")
	}
}

func fixFor(v tokenView) string {
	switch {
	case v.AWSProfile != "":
		return "ocluso login " + v.Name
	case v.Kube.Whole():
		return "get a new login into your kubeconfig, then: ocluso kube move"
	case v.KeyFile != nil:
		if v.SSH() {
			return "make a new one (ssh-keygen), put it on your servers, then: ocluso keep FILE, and ocluso rm " + v.Name
		}
		return "get a new one, then: ocluso keep FILE --replace " + v.Name
	case v.Health.Status == "check_error":
		return "ocluso check " + v.Name
	case v.ExpirySource == "manual" && v.Health.ExpiresInDays != nil && (v.Health.Status == "expired" || v.Health.Status == "expiring"):
		return "ocluso rotate " + v.Name + " --expires 90d"
	}
	if v.Provider == "" && v.Check == nil {
		return "ocluso rotate " + v.Name
	}
	return "ocluso rotate " + v.Name + " --check"
}

func (a *App) works(v tokenView) cell {
	c := v.LastCheck
	switch {
	case v.Health.Status == "expired":
		return cell{"NO, expired", red}
	case c != nil && c.Status == "invalid":
		return cell{"NO, rejected " + ago(c.At, a.Now()), red}
	case c != nil && c.Status == "valid":
		return cell{"yes, " + ago(c.At, a.Now()), green}
	case c != nil && c.Status == "error":
		return cell{"check failed " + ago(c.At, a.Now()), yellow}
	case v.Provider == "" && v.Check == nil || c != nil && c.Status == "skipped":
		return cell{"can't check", dim}
	}
	return cell{"not checked", dim}
}

func (a *App) runsOut(v tokenView) cell {
	if d := v.Health.RotationDue; d != nil && v.ExpiresAt != nil && d.Before(*v.ExpiresAt) && v.ExpiresAt.After(a.Now()) {
		c := cell{"replace by " + fmtDate(d), ""}
		if strings.HasPrefix(v.Health.Status, "rotation") {
			c.style = yellow
		}
		return c
	}
	if v.Health.ExpiresInDays != nil {
		n, style := *v.Health.ExpiresInDays, ""
		switch v.Health.Status {
		case "expired":
			style = red
		case "expiring":
			style = yellow
		}
		switch {
		case v.ExpiresAt.Before(a.Now()):
			return cell{fmtDate(v.ExpiresAt), red}
		case n == 0:
			return cell{"today", style}
		case n < 60:
			return cell{"in " + plural(n, "day"), style}
		}
		return cell{fmtDate(v.ExpiresAt), style}
	}
	if d := v.Health.RotationDue; d != nil {
		c := cell{"replace by " + fmtDate(d), ""}
		if strings.HasPrefix(v.Health.Status, "rotation") {
			c.style = yellow
		}
		return c
	}
	if v.AWSProfile != "" {
		return cell{"signs in again", dim}
	}
	if v.LastCheck != nil && v.LastCheck.NoExpiry {
		return cell{"never", ""}
	}
	return cell{"unknown", dim}
}

// usedBy names the projects and MCP servers that get each key, from ocluso's
// own settings. `ocluso where` knows more, but has to read the log.
func usedBy(f *store.File) map[string][]string {
	out := map[string][]string{}
	add := func(token, who string) {
		if t := findToken(f, token); t != nil && !contains(out[t.Name], who) {
			out[t.Name] = append(out[t.Name], who)
		}
	}
	for _, l := range f.Settings.MCP {
		for _, n := range placeholders(l) {
			add(n, "MCP server")
		}
	}
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		return out
	}
	folders := map[string][]string{}
	for p, g := range tr.Projects {
		folders[filepath.Dir(p)] = append(folders[filepath.Dir(p)], g.Tokens...)
	}
	for p, g := range tr.EnvFiles {
		folders[filepath.Dir(p)] = append(folders[filepath.Dir(p)], g.Tokens...)
	}
	for p, g := range tr.Files {
		for _, m := range []map[string]string{g.Refs, g.Env} {
			for k, v := range m {
				folders[filepath.Dir(p)] = append(folders[filepath.Dir(p)], k, v)
			}
		}
	}
	set := map[string]bool{}
	for d := range folders {
		set[d] = true
	}
	for _, d := range keys(set) {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			for _, n := range folders[d] {
				add(n, printable(filepath.Base(d)+"/"))
			}
		}
	}
	return out
}

// printChanged mentions keys that were replaced in their own manager.
func (a *App) printChanged(views []tokenView) {
	for _, v := range views {
		if v.From != "" && v.RotatedAt != nil && a.Now().Sub(*v.RotatedAt) < 30*24*time.Hour {
			a.printf("\n%s was replaced in %s; ocluso noticed on %s and uses the new value.\n", v.Name, v.StoreLabel, v.RotatedAt.Local().Format("2 Jan"))
		}
	}
}

// noteFetched compares a value just read from another secret manager with the
// last one seen there, and records a replacement by itself. It runs while a
// command is starting, so it never waits for anything.
func (a *App) noteFetched(name, value string) {
	f, err := a.load()
	if err != nil {
		return
	}
	t := f.Get(name)
	if t == nil || t.From == "" && t.Store != keyring.OnePasswordName || fresh(t) || f.Seen(t, value) {
		return
	}
	from, where, now := t.From, t.Store, a.Now().UTC()
	changed := false
	done, err := store.TryUpdate(config.TokensFile(), func(f *store.File) error {
		t := f.Get(name)
		if t == nil || t.From != from || t.Store != where {
			return store.ErrUnchanged
		}
		if changed, _ = f.Note(t, value, now); changed {
			t.Renew(now)
			t.LastCheck, t.CancelledAt = nil, nil
			if t.ExpirySource != "manual" {
				t.ExpiresAt, t.ExpirySource = nil, ""
			}
			jwtExpiry(t, value)
		}
		return nil
	})
	if err == nil && done && changed {
		a.auditReplaced(name, storeLabel(t.Store))
	}
}

func (a *App) auditReplaced(name, where string) {
	a.audit(audit.Entry{Event: "rotate", Via: "cli", Tokens: []string{name}, Result: "the value in " + where + " changed"})
}

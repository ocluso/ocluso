package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
)

// cmdLog shows the audit trail: who used which token, when, for what.
func (a *App) cmdLog(in []string) error {
	p, err := parse(in, []spec{{"since", "", kString}, {"token", "t", kString}, {"agents", "", kBool},
		{"event", "", kString}, {"limit", "n", kString}, {"json", "", kBool}, {"follow", "f", kBool}, {"verify", "", kBool},
		{"session", "", kString}, {"id", "", kString}, {"leaked", "", kBool}, {"trace", "", kString}, {"earlier-yes", "", kBool},
		{"to", "", kOpt}, {"level", "", kString}, {"preview", "", kBool}, {"send", "", kBool}, {"stdin", "", kBool}, {"ca-file", "", kString}, {"yes", "y", kBool}}, false)
	if err != nil {
		return err
	}
	if p.has("to") {
		return a.cmdLogTo(p)
	}
	for _, o := range []string{"level", "preview", "send", "stdin", "ca-file", "yes"} {
		if p.has(o) && !(o == "stdin" && p.has("leaked")) {
			return usagef("--%s only goes with --to", o)
		}
	}
	if p.has("trace") {
		return a.logTrace(p.str("trace"), p.has("json"))
	}
	if p.has("verify") {
		return a.verifyLog(p)
	}
	if p.has("leaked") {
		return a.leakedKey(p)
	}
	if p.has("id") && len(p.str("id")) < 4 || p.has("session") && len(p.str("session")) < 4 {
		return usagef("--id and --session need at least the first 4 characters")
	}
	// One session, one use or a time further back: the older files count too.
	f := audit.Filter{Token: p.str("token"), AgentOnly: p.has("agents"), Event: p.str("event"), Session: p.str("session"), ID: p.str("id"), Earlier: p.has("earlier-yes"), Limit: 50, Old: p.has("session") || p.has("id") || p.has("since")}
	if len(p.pos) == 1 && f.Token == "" {
		f.Token = p.pos[0]
	}
	if s := p.str("since"); s != "" {
		d, err := parseSince(s)
		if err != nil {
			return usagef("%v", err)
		}
		f.Since = a.Now().Add(-d)
	}
	if l := p.str("limit"); l != "" {
		if _, err := fmt.Sscanf(l, "%d", &f.Limit); err != nil {
			return usagef("--limit must be a number")
		}
	}
	entries, err := audit.Read(f)
	if err != nil {
		return err
	}
	if p.has("json") {
		if entries == nil {
			entries = []audit.Entry{}
		}
		// Each with its ref, which --trace takes; uses have their id as ref.
		type withRef struct {
			audit.Entry
			Ref string `json:"ref"`
		}
		out := make([]withRef, len(entries))
		for i, e := range entries {
			out[i] = withRef{e, traceRef(e)}
		}
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"entries": out, "path": audit.Path()})
	}
	if len(entries) == 0 && f.Earlier && !p.has("follow") {
		a.printf("Nothing went through on an earlier yes in this time: every use of a key that asks was asked about, or none was used.\n")
		return nil
	}
	if len(entries) == 0 && !p.has("follow") {
		a.printf("No matching activity in %s\n", audit.Path())
		if s, err := a.load(); f.Token != "" && err == nil && s.Get(f.Token) == nil {
			a.printf("%s\n", upperFirst(noToken(s, f.Token).Error()))
		}
		return nil
	}
	if f.ID != "" && !p.has("follow") {
		return a.printUse(entries)
	}
	a.printEntries(entries)
	if !p.has("follow") {
		return nil
	}
	all, _ := audit.Read(audit.Filter{})
	seen := len(all)
	for {
		time.Sleep(time.Second)
		all, err := audit.Read(audit.Filter{})
		if err != nil || len(all) <= seen {
			if len(all) < seen { // rotated
				seen = 0
			}
			continue
		}
		f.Limit = 0
		var fresh []audit.Entry
		for _, e := range all[seen:] {
			if f.Match(e) {
				fresh = append(fresh, e)
			}
		}
		seen = len(all)
		a.printEntries(fresh)
	}
}

func (a *App) printEntries(es []audit.Entry) {
	if len(es) == 0 {
		return
	}
	home := config.Home()
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	for _, e := range es {
		cwd := e.Cwd
		if home != "" && strings.HasPrefix(cwd, home) {
			cwd = "~" + strings.TrimPrefix(cwd, home)
		}
		what := e.Command
		if what == "" {
			what = "-"
		}
		if len(what) > 70 {
			what = what[:69] + "…"
		}
		res := e.Result
		if e.Earlier != "" { // nobody was asked: which yes let it through
			res = strings.TrimPrefix(res+"; on your "+printable(e.Earlier), "; ")
		}
		if e.Hidden > 0 {
			res += ", value hidden from output"
		}
		if e.DurationMS > 0 {
			res += fmt.Sprintf(" (%s)", (time.Duration(e.DurationMS) * time.Millisecond).Round(time.Millisecond))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			e.Time.Local().Format("Jan 02 15:04:05"), e.Actor, eventLabel(e), firstNonEmpty(strings.Join(e.Tokens, ","), "-"),
			what, firstNonEmpty(res, "-"), firstNonEmpty(cwd, "-"), e.Parent, traceRef(e)) // what --trace takes; for a use, its id
	}
	tw.Flush()
}

// printUse shows one use of a key from its start to its end.
func (a *App) printUse(es []audit.Entry) error {
	first := es[0]
	for _, e := range es {
		if e.ID != first.ID {
			return usagef("more than one use starts with that id; give more of it")
		}
	}
	line := func(what, v string) {
		if v != "" {
			a.printf("%-10s %s\n", what, printable(v))
		}
	}
	line("id", first.ID)
	line("who", strings.TrimSpace(first.Actor+" "+first.Client))
	line("session", first.Session)
	line("via", first.Via)
	line("keys", strings.Join(first.Tokens, ", "))
	for _, k := range first.Keys {
		line("", strings.TrimSpace(k.Name+" "+k.Provider+" "+k.ID+k.Print))
	}
	line("command", first.Command)
	line("folder", tilde(first.Cwd))
	line("started by", first.Parent)
	ended := false
	for _, e := range es {
		what := e.Event
		switch e.Event {
		case "access":
			what = "key given"
		case "end":
			what, ended = "ended", true
		}
		res := e.Result
		if e.Hidden > 0 {
			res += ", value hidden from output"
		}
		if e.DurationMS > 0 {
			res += fmt.Sprintf(" after %s", (time.Duration(e.DurationMS) * time.Millisecond).Round(time.Millisecond))
		}
		a.printf("%s  %-10s %s\n", e.Time.Local().Format("Jan 02 15:04:05"), what, printable(strings.TrimSpace(res)))
	}
	if !ended {
		a.printf("No end is noted: it is still running, or ocluso was stopped.\n")
	}
	return nil
}

// leakedKey tells what a key that turned up somewhere looks like in logs, and
// who used it here. The key comes from a hidden prompt or a pipe.
func (a *App) leakedKey(p *args) error {
	if err := a.refuseAgent("looking up a leaked key"); err != nil {
		return err
	}
	if len(p.pos) > 0 || p.has("token") {
		return usagef("don't put the key on the command line, where your shell keeps it. Paste it when asked, or pipe it in: ocluso log --leaked")
	}
	v, err := a.readValue(p, "the leaked key", nil)
	if err == nil {
		v = strings.TrimSpace(v)
		err = validateValue(v)
	}
	if err != nil {
		return err
	}
	if decoyLeaked(v) {
		a.printf("That is one of ocluso's decoys, not a key of yours: it works nowhere. Where it turned up, something read it. See: ocluso decoy list, ocluso alerts\n")
		return nil
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	k := identifyKey("", v)
	name, old := "", false
	if t, _ := f.Retired(v); t != nil {
		name, old = t.Name, true
	}
	f.Printed([]byte(v), func(_, _ int, n string) { name, old = n, false })
	entries := []audit.Entry{}
	if mark := k.Print + k.ID; mark != "" {
		es, err := audit.Read(audit.Filter{Print: mark, Old: true})
		if err != nil {
			return err
		}
		entries = append(entries, es...)
		for _, e := range es {
			for _, x := range e.Keys {
				if name == "" && x.Print+x.ID == mark {
					name = x.Name
				}
			}
		}
	}
	if p.has("json") {
		return a.printJSON(map[string]any{"provider": k.Provider, "print": k.Print, "id": k.ID, "name": name, "replaced": old, "entries": entries})
	}
	switch {
	case k.ID != "":
		a.printf("AWS access key id: %s\nFind it in CloudTrail as accessKeyId, and at your log receiver in keys.id.\n", k.ID)
	case k.Print != "":
		a.printf("Fingerprint: %s\nFind it at your log receiver in keys.print (level trace).\n", k.Print)
		if k.Provider == "github" {
			a.printf("In GitHub's audit log: hashed_token:%q\n", strings.TrimPrefix(k.Print, "sha256:"))
		}
	default:
		a.printf("Ocluso makes no fingerprint of this kind of value, because it could be guessed from one. An AWS secret key is found by its access key id.\n")
	}
	if name != "" {
		a.printf("Here it is %s%s.\n", name, map[bool]string{true: ", but replaced since"}[old])
	}
	if len(entries) == 0 {
		a.printf("The log on this computer has no use of it. It knows fingerprints since ocluso 0.11.\n")
		return nil
	}
	a.printf("\n")
	a.printEntries(entries)
	return nil
}

func eventLabel(e audit.Entry) string {
	if e.Via != "" && e.Via != "cli" {
		return e.Event + "/" + e.Via
	}
	return e.Event
}

// parseSince accepts Go durations plus d/w suffixes (e.g. 30m, 24h, 7d, 2w).
func parseSince(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") || strings.HasSuffix(s, "w") {
		n, err := parseDays(s)
		return time.Duration(n) * 24 * time.Hour, err
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("bad time span %q (use e.g. 24h, 7d or 2w)", s)
	}
	return d, nil
}

// verifyLog compares the log with the copy in the system log. Every program
// running as the user can edit the file, but not the copy.
func (a *App) verifyLog(p *args) error {
	d := 24 * time.Hour
	if s := p.str("since"); s != "" {
		var err error
		if d, err = parseSince(s); err != nil {
			return usagef("%v", err)
		}
	}
	since := a.Now().Add(-d)
	sys, err := audit.System(since)
	if err != nil {
		return fmt.Errorf("can't read the system log: %w. On Linux you may need to be in the systemd-journal group", err)
	}
	gone, err := audit.Missing(sys)
	if err != nil {
		return err
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"since": since.UTC(), "system_entries": len(sys), "missing": append([]audit.Entry{}, gone...)})
	}
	switch {
	case len(sys) == 0:
		a.printf("The system log has no copy for this period, so there is nothing to compare with.\nIt keeps entries for a few days, and only since ocluso 0.4 on macOS.\n")
		return nil
	case len(gone) == 0:
		a.printf("Nothing was removed or changed: all %s in the system log are in ocluso's log too.\n", plural(len(sys), "entry"))
		a.printf("This can't show what never went through ocluso.\n")
		return nil
	}
	a.printf("%s removed from ocluso's log, or changed. From the system's copy:\n\n", plural(len(gone), "entry"))
	a.printEntries(gone)
	return exitError{exitErr, ""}
}

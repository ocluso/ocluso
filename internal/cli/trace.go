package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
)

// A trace answers, for one entry of the log: what happened, why Ocluso let it
// through or stopped it, and what came of it. Around it are the rest of its
// session and the changes you made to the same keys or folder.

// traceRef names an entry. Uses have an id; for anything else it is "t" and a
// hash of when and what, which stays the same each time the log is read.
func traceRef(e audit.Entry) string {
	if e.ID != "" {
		return e.ID
	}
	h := sha256.Sum256([]byte(strconv.FormatInt(e.Time.UnixNano(), 10) + "\x00" + e.Event + "\x00" + e.Actor + "\x00" + e.Command + "\x00" + e.Cwd + "\x00" + strings.Join(e.Tokens, ",")))
	return "t" + hex.EncodeToString(h[:6])
}

type traceItem struct {
	audit.Entry
	Ref  string `json:"ref"`
	Role string `json:"role"` // focus | session | change: something you changed about the same keys or folder
}

type traceOut struct {
	Ref     string      `json:"ref"`
	Summary string      `json:"summary"`        // the answer, in one line
	Why     string      `json:"why"`            // why Ocluso stopped it or let it through
	Then    string      `json:"then,omitempty"` // what came of it, and why
	Fix     string      `json:"fix,omitempty"`  // how to let it through, if it never was
	Flags   []traceFlag `json:"flags"`          // what in the session is worth a look; facts, not a verdict
	Who     string      `json:"who"`
	Session string      `json:"session,omitempty"`
	Folder  string      `json:"folder,omitempty"`
	// Started are the programs behind the command, nearest first. Unknown is one
	// of them that may be an AI tool ocluso took for the person.
	Started []string    `json:"started_by,omitempty"`
	Unknown string      `json:"unknown,omitempty"`
	Entries []traceItem `json:"entries"` // oldest first; "end" entries are there too, with the id of their use
}

func (a *App) logTrace(ref string, asJSON bool) error {
	if len(ref) < 4 {
		return usagef("--trace needs at least the first 4 characters of an id")
	}
	all, err := audit.Read(audit.Filter{Old: true})
	if err != nil {
		return err
	}
	var focus *audit.Entry
	for i := range all {
		if all[i].Event == "end" || !strings.HasPrefix(traceRef(all[i]), ref) {
			continue
		}
		if focus != nil && traceRef(*focus) != traceRef(all[i]) {
			return usagef("more than one entry starts with %s; give more of it", ref)
		}
		focus = &all[i]
	}
	if focus == nil {
		return fmt.Errorf("no entry in the log starts with %s (see ids with: ocluso log --json)", ref)
	}
	out := buildTrace(*focus, all)
	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	a.printf("%s\n", out.Summary)
	a.printf("  why   %s\n", out.Why)
	if out.Then != "" {
		a.printf("  then  %s\n", out.Then)
	}
	if out.Fix != "" {
		a.printf("  to let it through: %s\n", out.Fix)
	}
	for _, f := range out.Flags {
		mark := "note"
		if f.Level == "warn" {
			mark = "LOOK"
		}
		a.printf("  %-5s %s\n", mark, f.Text)
	}
	where := strings.TrimSpace(strings.Join([]string{out.Who, tilde(out.Folder)}, " in "))
	if out.Session != "" {
		where += ", session " + shortID(out.Session)
	}
	a.printf("\n%s\n", where)
	if len(out.Started) > 0 {
		a.printf("started by %s\n", strings.Join(out.Started, " < "))
	}
	if out.Unknown != "" {
		a.printf("Wasn't you? If %s is an AI tool: ocluso agents add %s\n", out.Unknown, shellQuoteIf(out.Unknown))
	}
	var es []audit.Entry
	for _, it := range out.Entries {
		if it.Event != "end" {
			es = append(es, it.Entry)
		}
	}
	a.printEntries(es)
	return nil
}

func shortID(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

// buildTrace gathers what belongs with focus and explains it.
func buildTrace(focus audit.Entry, all []audit.Entry) traceOut {
	fref := traceRef(focus)
	from, to := focus.Time.Add(-2*time.Hour), focus.Time.Add(24*time.Hour)
	inSession := func(e audit.Entry) bool {
		if focus.Session != "" {
			return e.Session == focus.Session
		}
		return e.Actor == focus.Actor && e.Cwd == focus.Cwd && e.Time.After(from) && e.Time.Before(focus.Time.Add(2*time.Hour))
	}
	keys := focus.Tokens
	touches := func(e audit.Entry) bool {
		if slices.ContainsFunc(e.Tokens, func(t string) bool { return slices.Contains(keys, t) }) {
			return true
		}
		return focus.Cwd != "" && e.Cwd != "" && (e.Cwd == focus.Cwd || strings.HasPrefix(focus.Cwd, e.Cwd+string(filepath.Separator)))
	}
	out := traceOut{Ref: fref, Who: actorName(focus), Session: focus.Session, Folder: focus.Cwd, Entries: []traceItem{}}
	for _, n := range focus.Chain {
		out.Started = append(out.Started, printable(n))
	}
	if focus.Actor == "human" {
		out.Unknown = starter(focus.Chain)
	}
	var later, earlier []audit.Entry  // after and before focus, in its session
	var changes, before []audit.Entry // your changes to the same keys or folder, after and before
	for _, e := range all {
		if e.Time.Before(from) || e.Time.After(to) {
			continue
		}
		r := traceRef(e)
		switch {
		case r == fref && e.Event != "end":
			out.Entries = append(out.Entries, traceItem{e, r, "focus"})
		case inSession(e) || e.Event == "end" && e.ID != "" && e.ID == focus.ID:
			out.Entries = append(out.Entries, traceItem{e, r, "session"})
			if e.Time.After(focus.Time) {
				later = append(later, e)
			} else {
				earlier = append(earlier, e)
			}
		case isChange(e) && touches(e):
			out.Entries = append(out.Entries, traceItem{e, r, "change"})
			if !e.Time.Before(focus.Time) {
				changes = append(changes, e)
			} else {
				before = append(before, e)
			}
		}
	}
	if len(out.Entries) > 400 { // keep the part around the focus
		at := slices.IndexFunc(out.Entries, func(it traceItem) bool { return it.Role == "focus" })
		lo, hi := max(at-150, 0), min(at+250, len(out.Entries))
		out.Entries = out.Entries[lo:hi]
	}
	var session []audit.Entry
	for _, it := range out.Entries {
		if it.Role != "change" { // "end" too: it says what was hidden
			session = append(session, it.Entry)
		}
	}
	out.Flags = traceFlags(session, all)
	switch focus.Event {
	case "denied":
		explainBlock(&out, focus, later, changes)
	case "access":
		explainUse(&out, focus, later, all)
		explainEarlierBlock(&out, focus, earlier, before)
	default:
		out.Summary = upperFirst(describeEvent(focus))
		out.Why = upperFirst(firstNonEmpty(focus.Result, "it was done "+viaWords(focus.Via)))
		if n := countUses(later, keys); n > 0 {
			out.Then = fmt.Sprintf("%s used %s %s after that", out.Who, strings.Join(keys, ", "), plural(n, "time"))
		}
	}
	return out
}

func isChange(e audit.Entry) bool {
	switch e.Event {
	case "edit", "trust", "untrust", "add", "rotate", "remove", "request":
		return true
	}
	return false
}

func actorName(e audit.Entry) string {
	switch e.Actor {
	case "human", "":
		return "You"
	case "claude-code":
		return "Claude Code"
	case "codex":
		return "Codex"
	case "cursor":
		return "Cursor"
	case "gemini-cli":
		return "Gemini CLI"
	}
	return agentLabel(e.Actor, e.Client)
}

// blockWhy is why Ocluso stopped something, in words, and what kind of stop it was.
func blockWhy(e audit.Entry) (why, kind string) {
	r := e.Result
	key := strings.Join(e.Tokens, ", ")
	if key == "" {
		key = "a key"
	}
	if rule, ok := strings.CutPrefix(r, "guard: "); ok {
		switch rule {
		case "env-dump":
			return "the command would have listed every variable, keys included", "read"
		case "keychain-file", "keyring-file":
			return "the command would have read the files keys are kept in", "read"
		case "project-trust":
			return "only you can approve a folder's request for keys", "human"
		case "audit-tamper":
			return "the command would have changed Ocluso's log", "human"
		}
		return "the command could have shown " + key + " (rule " + rule + ")", "read"
	}
	switch {
	case strings.Contains(r, "off-limits"):
		return key + " is off-limits to AI agents", "off-limits"
	case strings.Contains(r, "no command prints values"), strings.Contains(r, "clipboard"):
		return "it tried to see or copy " + key + ", and agents may only use keys in commands", "read"
	case strings.Contains(r, "not available to agents"):
		return upperFirst(r) + ": only you can do that", "human"
	case strings.Contains(r, "not trusted"):
		return "you haven't approved this folder's " + strings.TrimSpace(strings.SplitN(r, "(", 2)[0]), "untrusted"
	case strings.Contains(r, "not an approved MCP server"):
		return "this MCP server isn't one you approved", "mcp"
	case strings.HasSuffix(r, needsKeyItself):
		return r + ", and " + key + " is kept where commands can't have it", ""
	case r == "":
		return "Ocluso stopped it", ""
	}
	return r, ""
}

func explainBlock(out *traceOut, focus audit.Entry, later, changes []audit.Entry) {
	why, kind := blockWhy(focus)
	out.Why = strings.TrimSuffix(upperFirst(why), ".") + "."
	key := strings.Join(focus.Tokens, ", ")
	if len(focus.Tokens) == 0 { // not about a key: nothing later can have "let it through"
		out.Summary = "Blocked"
		switch kind {
		case "human":
			out.Then = "This needs no key: it is something only you may run. An agent can't, whatever its access."
			cmd := focus.Command
			if strings.HasSuffix(firstWord(cmd), "ocluso") { // the agent's own path to ocluso
				cmd = "ocluso " + strings.TrimSpace(strings.TrimPrefix(cmd, firstWord(cmd)))
			}
			out.Fix = "run it yourself in a terminal: " + shortCmd(cmd)
		case "read":
			out.Then = "Agents can't see keys. They can use them in a command, such as " + exampleUse(focus) + "."
		}
		return
	}
	var allowed *audit.Entry
	blocks := 0
	for i, e := range later {
		if e.Actor != focus.Actor {
			continue
		}
		if e.Event == "denied" {
			blocks++
		}
		if e.Event == "access" && slices.ContainsFunc(e.Tokens, func(t string) bool { return slices.Contains(focus.Tokens, t) }) {
			allowed = &later[i]
			break
		}
	}
	if allowed == nil {
		out.Summary = "Blocked"
		if blocks > 0 {
			out.Summary += fmt.Sprintf(", %s in all", plural(blocks+1, "time"))
		}
		if key != "" {
			out.Summary += "; " + out.Who + " never got " + key + " after that"
		}
		switch kind {
		case "off-limits":
			out.Fix = "ocluso edit " + focus.Tokens[0] + " --agents=" + focus.Actor + ", or Access in the app"
		case "untrusted":
			out.Fix = "ocluso trust " + tilde(focus.Cwd)
		case "read":
			out.Then = "Agents can't see keys. They can use them in a command, such as " + exampleUse(focus) + "."
		}
		return
	}
	out.Summary = "Blocked, then allowed " + span(allowed.Time.Sub(focus.Time)) + " later"
	use := "“" + shortCmd(allowed.Command) + "”"
	// The last thing you changed before it went through is what let it.
	var cause *audit.Entry
	for i, c := range changes {
		if c.Time.After(allowed.Time) {
			break
		}
		cause = &changes[i]
	}
	at := ""
	if cause != nil {
		at = " at " + cause.Time.Local().Format("15:04")
	}
	switch {
	case cause != nil && cause.Event == "edit":
		out.Then = "You changed " + firstNonEmpty(strings.Join(cause.Tokens, ", "), key) + at + editWords(cause.Command) + ". Then " + use + " got it."
	case cause != nil && cause.Event == "trust":
		out.Then = "You approved " + tilde(cause.Cwd) + "'s request for keys" + at + ". Then " + use + " got " + key + "."
	case cause != nil && cause.Event == "request":
		out.Then = out.Who + " asked for " + key + at + " (" + cause.Result + "). Then " + use + " got it."
	case cause != nil && (cause.Event == "add" || cause.Event == "rotate"):
		out.Then = "You stored " + key + at + ". Then " + use + " got it."
	case kind == "read":
		out.Then = "Nothing changed: the blocked command would have shown " + key + ", and " + use + " only used it, which agents may do."
	default:
		out.Then = "Nothing changed in Ocluso in between: " + use + " asked for it another way (" + viaWords(allowed.Via) + ")."
	}
}

func explainUse(out *traceOut, focus audit.Entry, later, all []audit.Entry) {
	key := strings.Join(focus.Tokens, ", ")
	if explainHandout(out, focus, key) {
		return
	}
	out.Why = strings.TrimSuffix(upperFirst(viaWhy(focus, key)), ".") + "."
	if focus.Earlier != "" {
		out.Why += " Nobody was asked this time: it went through on your " + focus.Earlier + "."
	}
	var end *audit.Entry
	for i := range all {
		if all[i].Event == "end" && all[i].ID != "" && all[i].ID == focus.ID {
			end = &all[i]
			break
		}
	}
	cmd := "“" + shortCmd(focus.Command) + "”"
	if end == nil {
		out.Summary = cmd + " got " + key + "; its end isn't in the log (still running, or stopped hard)"
		return
	}
	took := time.Duration(end.DurationMS) * time.Millisecond
	failed := end.Result != "" && end.Result != "exit 0"
	if failed {
		out.Summary = cmd + " got " + key + " and failed (" + end.Result + ") after " + span(took)
		for _, e := range later {
			if e.Event == "access" && e.Command == focus.Command && e.Actor == focus.Actor {
				out.Then = "It ran again at " + e.Time.Local().Format("15:04") + "."
				break
			}
		}
	} else {
		out.Summary = cmd + " got " + key + " and finished after " + span(took)
	}
	if len(end.Hosts) > 0 {
		out.Then = strings.TrimSpace("It connected to " + strings.Join(end.Hosts, ", ") + ". " + out.Then)
	}
	if end.Earlier != "" {
		out.Then = strings.TrimSpace(out.Then + " Nobody was asked about a new host: your " + end.Earlier + ".")
	}
	if end.Hidden > 0 {
		h := "The key showed up in its output " + plural(int(end.Hidden), "time") + " and was hidden."
		out.Then = strings.TrimSpace(out.Then + " " + h)
	}
}

func viaWhy(e audit.Entry, key string) string {
	who := actorName(e)
	agent := ""
	if e.Actor != "human" && e.Actor != "" {
		agent = " " + who + " may use " + key + ", and never sees it."
	}
	switch e.Via {
	case "shim":
		return filepath.Base(firstWord(e.Command)) + " gets " + key + " from Ocluso: you bound it to that command, or the folder's approved .ocluso.toml asks for it." + agent
	case "run":
		return "it asked for " + key + " by name, with ocluso run." + agent
	case "mcp":
		return "it ran through Ocluso's MCP tool, which named " + key + "." + agent
	}
	return "Ocluso gave it " + key + " " + viaWords(e.Via) + "." + agent
}

func viaWords(via string) string {
	switch via {
	case "shim":
		return "through a command bound to the key"
	case "run":
		return "with ocluso run"
	case "mcp":
		return "through the MCP server"
	case "gui":
		return "in the app"
	case "hook":
		return "in the agent's hook"
	case "shell":
		return "in the agent's shell"
	case "", "cli":
		return "in a terminal"
	}
	return "via " + via
}

// editWords says what `ocluso edit` changed, from its command line.
func editWords(cmd string) string {
	var out []string
	for _, f := range strings.Fields(cmd) {
		switch {
		case f == "--agents":
			out = append(out, "every agent may use it")
		case strings.HasPrefix(f, "--agents="):
			var names []string
			for _, a := range strings.Split(strings.TrimPrefix(f, "--agents="), ",") {
				names = append(names, actorName(audit.Entry{Actor: a}))
			}
			out = append(out, "only "+strings.Join(names, " and ")+" may use it")
		case f == "--no-agents":
			out = append(out, "no agent may use it")
		case f == "--no-touch-id":
			out = append(out, "no more Touch ID each time")
		case f == "--touch-id":
			out = append(out, "Touch ID each time")
		case strings.HasPrefix(f, "--for"):
			out = append(out, "which commands get it")
		}
	}
	if len(out) == 0 {
		return ""
	}
	return " (" + strings.Join(out, ", ") + ")"
}

func describeEvent(e audit.Entry) string {
	key := strings.Join(e.Tokens, ", ")
	who := actorName(e)
	switch e.Event {
	case "check":
		return "checked " + key
	case "add":
		return who + " added " + key
	case "rotate":
		return who + " replaced " + key
	case "edit":
		return who + " changed " + firstNonEmpty(key, "settings") + editWords(e.Command)
	case "remove":
		return who + " deleted " + key
	case "trust":
		return who + " approved " + tilde(e.Cwd)
	case "untrust":
		return who + " withdrew the approval of " + tilde(e.Cwd)
	case "request":
		return who + " asked for " + key
	case "failed":
		return who + " could not use " + key
	}
	return who + ": " + e.Event
}

func countUses(es []audit.Entry, keys []string) (n int) {
	for _, e := range es {
		if e.Event == "access" && slices.ContainsFunc(e.Tokens, func(t string) bool { return slices.Contains(keys, t) }) {
			n++
		}
	}
	return n
}

func exampleUse(e audit.Entry) string {
	if len(e.Tokens) == 0 {
		return "ocluso run -t NAME -- COMMAND"
	}
	return "ocluso run -t " + e.Tokens[0] + " -- COMMAND"
}

func firstWord(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return s
}

func shortCmd(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 60 {
		return s[:59] + "…"
	}
	return s
}

// span is a duration the way people say it: 41 s, 6 min, 2 h.
func span(d time.Duration) string {
	switch {
	case d < time.Second:
		return fmt.Sprintf("%d ms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// explainEarlierBlock: a use that came after the same agent was refused the same
// key says so, and what you changed in between.
func explainEarlierBlock(out *traceOut, focus audit.Entry, earlier, before []audit.Entry) {
	var block *audit.Entry
	for i := len(earlier) - 1; i >= 0; i-- {
		e := earlier[i]
		if e.Event == "access" && e.Actor == focus.Actor && slices.ContainsFunc(e.Tokens, func(t string) bool { return slices.Contains(focus.Tokens, t) }) {
			return // it got the key before this, too
		}
		if e.Event == "denied" && e.Actor == focus.Actor && slices.ContainsFunc(e.Tokens, func(t string) bool { return slices.Contains(focus.Tokens, t) }) {
			block = &earlier[i]
			break
		}
	}
	if block == nil {
		return
	}
	why, _ := blockWhy(*block)
	s := "It was blocked " + span(focus.Time.Sub(block.Time)) + " before (" + why + ")."
	for i := len(before) - 1; i >= 0; i-- {
		c := before[i]
		if c.Time.Before(block.Time) {
			break
		}
		switch c.Event {
		case "edit":
			s += " You changed " + firstNonEmpty(strings.Join(c.Tokens, ", "), "it") + " at " + c.Time.Local().Format("15:04") + editWords(c.Command) + "."
		case "trust":
			s += " You approved " + tilde(c.Cwd) + " at " + c.Time.Local().Format("15:04") + "."
		case "request":
			s += " " + out.Who + " asked for it at " + c.Time.Local().Format("15:04") + " (" + c.Result + ")."
		default:
			continue
		}
		break
	}
	out.Then = strings.TrimSpace(s + " " + out.Then)
}

// A flag points at something in a session that is worth a look. It says what
// happened and why it stands out; whether it was wrong is for a person to say.
type traceFlag struct {
	Kind  string `json:"kind"`  // read | sends | folder | keys | shown
	Level string `json:"level"` // warn | note
	Text  string `json:"text"`
	Ref   string `json:"ref,omitempty"` // the entry it is about, if one
}

// Programs that send what they are given somewhere else.
var sendsOut = map[string]bool{"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "socat": true, "http": true, "https": true, "xh": true, "telnet": true, "scp": true, "rsync": true, "ftp": true, "sftp": true}

var urlHostRe = regexp.MustCompile(`(?i)\b(?:https?|ftp|wss?)://([a-z0-9.-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?`)

// outHosts returns the hosts a command names, if one of its programs sends data out.
func outHosts(cmd string) []string {
	f := strings.Fields(cmd)
	sends := false
	for _, w := range f {
		if sendsOut[filepath.Base(strings.Trim(w, `"'(;|&`))] {
			sends = true
		}
	}
	if !sends {
		return nil
	}
	var out []string
	for _, m := range urlHostRe.FindAllStringSubmatch(cmd, -1) {
		if h := strings.ToLower(m[1]); !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

func traceFlags(session, all []audit.Entry) []traceFlag {
	flags := []traceFlag{}
	if len(session) == 0 {
		return flags
	}
	start := session[0].Time
	who := actorName(session[0])
	// What was normal before this session: which hosts got which key, which folders used it.
	hosts, folders, uses := map[string]bool{}, map[string]map[string]bool{}, map[string]int{}
	recorded := map[string]bool{} // keys with hosts noted before: only then is a host new
	for _, e := range all {
		if !e.Time.Before(start) {
			continue
		}
		if e.Event == "end" { // hosts recorded with --record-hosts
			for _, k := range e.Tokens {
				for _, h := range e.Hosts {
					hosts[k+"\x00"+h] = true
					recorded[k] = true // there is something to compare with
				}
			}
			continue
		}
		if e.Event != "access" {
			continue
		}
		for _, k := range e.Tokens {
			for _, h := range outHosts(e.Command) {
				hosts[k+"\x00"+h] = true
			}
			if folders[k] == nil {
				folders[k] = map[string]bool{}
			}
			folders[k][e.Cwd] = true
			uses[k]++
		}
	}
	var reads []audit.Entry
	tried := map[string]bool{}
	sent, newFolder, shown := map[string]bool{}, map[string]bool{}, 0
	for _, e := range session {
		for _, k := range e.Tokens {
			if e.Event == "access" || e.Event == "denied" {
				tried[k] = true
			}
		}
		switch e.Event {
		case "denied":
			if _, kind := blockWhy(e); kind == "read" {
				reads = append(reads, e)
			}
		case "access":
			if e.Actor == "human" || e.Actor == "" {
				break // what you did yourself is yours to judge
			}
			for _, k := range e.Tokens {
				for _, h := range outHosts(e.Command) {
					if !hosts[k+"\x00"+h] && !sent[k+"\x00"+h] {
						sent[k+"\x00"+h] = true
						flags = append(flags, traceFlag{"sends", "warn", fmt.Sprintf("%s went with %s to %s, which no command sent it to before", k, filepath.Base(firstWord(e.Command)), h), traceRef(e)})
					}
				}
				if uses[k] >= 3 && e.Cwd != "" && !scratchDir(e.Cwd) && !folders[k][e.Cwd] && !newFolder[k] {
					newFolder[k] = true
					flags = append(flags, traceFlag{"folder", "note", fmt.Sprintf("%s was used in %s for the first time; it was used %s elsewhere before", k, tilde(e.Cwd), plural(uses[k], "time")), traceRef(e)})
				}
			}
		case "end":
			if e.Actor == "human" || e.Actor == "" {
				break
			}
			for _, k := range e.Tokens {
				for _, h := range e.Hosts {
					if recorded[k] && !hosts[k+"\x00"+h] && !sent[k+"\x00"+h] {
						sent[k+"\x00"+h] = true
						flags = append(flags, traceFlag{"sends", "warn", fmt.Sprintf("%s connected to %s while it had %s; no command with that key did before", filepath.Base(firstWord(e.Command)), h, k), traceRef(e)})
					}
				}
			}
		}
		if e.Event == "end" && e.Hidden > 0 && e.Actor != "human" {
			shown += int(e.Hidden)
		}
	}
	if len(reads) >= 2 {
		flags = append(flags, traceFlag{"read", "warn", fmt.Sprintf("%s tried to see, copy or list keys %s in this session; each time it was stopped", who, plural(len(reads), "time")), traceRef(reads[0])})
	} else if len(reads) == 1 {
		flags = append(flags, traceFlag{"read", "note", who + " tried once to see, copy or list a key, and was stopped", traceRef(reads[0])})
	}
	if len(tried) >= 4 {
		ks := slices.Sorted(maps.Keys(tried))
		flags = append(flags, traceFlag{"keys", "warn", fmt.Sprintf("%s used or tried %d different keys in this session: %s", who, len(ks), strings.Join(ks, ", ")), ""})
	}
	if shown > 0 {
		flags = append(flags, traceFlag{"shown", "note", fmt.Sprintf("A key showed up in command output %s and was hidden; a command printed it", plural(shown, "time")), ""})
	}
	slices.SortStableFunc(flags, func(a, b traceFlag) int {
		if a.Level == b.Level {
			return 0
		}
		if a.Level == "warn" {
			return -1
		}
		return 1
	})
	return flags
}

// scratchDir: a temporary folder, which agents make and leave all the time. A
// key used there for the first time is no news.
func scratchDir(p string) bool {
	if h := os.Getenv("HOME"); h != "" && strings.HasPrefix(p+"/", strings.TrimSuffix(h, "/")+"/") {
		return false // yours, wherever your home is
	}
	for _, pre := range []string{"/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/"} {
		if strings.HasPrefix(p+"/", pre) {
			return true
		}
	}
	return false
}

// explainHandout covers the keys Ocluso hands to a program once, on request,
// rather than to a command it runs: those have no end to wait for.
func explainHandout(out *traceOut, focus audit.Entry, key string) bool {
	asker := ""
	if p := strings.TrimSpace(focus.Parent); p != "" {
		if i := strings.IndexByte(p, '['); i > 0 {
			p = p[:i]
		}
		asker = " It was asked by " + p + "."
	}
	_, target, _ := strings.Cut(focus.Command, " -> ")
	switch focus.Via {
	case "aws":
		profile := strings.TrimPrefix(focus.Command, "temporary key for AWS profile ")
		out.Summary = "An AWS tool got a temporary key for the profile " + profile
		out.Why = "Your AWS profile " + profile + " is a login kept in Ocluso. AWS tools ask Ocluso for keys, and each gets a temporary one made from " + key + ", never the key itself." + asker
	case "git":
		out.Summary = "git got " + key + " for " + firstNonEmpty(target, "a server")
		out.Why = "Ocluso is git's credential helper there: git asks it each time it talks to " + firstNonEmpty(target, "that server") + ", and gets " + key + " for that one request." + asker
	case "kube":
		client := firstWord(focus.Command)
		out.Summary = client + " got " + key + " for the cluster at " + firstNonEmpty(target, "its server")
		out.Why = "Ocluso signs " + client + " in to that Kubernetes cluster: it asks Ocluso each time it needs to, and gets " + key + " for that." + asker
	case "send":
		out.Summary = key + " went to a copy elsewhere, through " + firstWord(focus.Command)
		out.Why = "A copy of " + key + " was written or updated somewhere else, with ocluso send or while replacing the key."
	case "mcp-server":
		out.Summary = "An MCP server got " + key + " when it started"
		out.Why = "You moved this MCP server's keys into Ocluso, so it gets them each time an app starts it." + asker
	default:
		return false
	}
	return true
}

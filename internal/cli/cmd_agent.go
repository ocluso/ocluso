package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/agent"
	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/clip"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/health"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/rcscan"
	"github.com/ocluso/ocluso/internal/setup"
	"github.com/ocluso/ocluso/internal/shims"
	"github.com/ocluso/ocluso/internal/store"
)

// --- setup / teardown --------------------------------------------------------

func (a *App) setupOptions(p *args) (setup.Options, error) {
	bin := p.str("bin")
	if bin == "" {
		var err error
		if bin, err = selfPath(); err != nil {
			return setup.Options{}, err
		}
	}
	for _, c := range p.multi("only") {
		ok := c == "mcp" // files added with `mcp add --file`
		for _, k := range setup.Components {
			ok = ok || k == c
		}
		if !ok {
			guess := ""
			if n := nearest(c, setup.Components); n != "" {
				guess = " Did you mean " + n + "?"
			}
			return setup.Options{}, usagef("there is no tool called%s.%s Tools: %s", firstNonEmpty(typed(c), " that"), guess, strings.Join(setup.Components, ", "))
		}
	}
	return setup.Options{Home: config.Home(), ConfigDir: config.Dir(), Bin: bin, Shell: os.Getenv("SHELL"),
		Only: p.multi("only"), Now: a.Now()}, nil
}

var setupSpecs = []spec{{"yes", "y", kBool}, {"dry-run", "n", kBool}, {"diff", "d", kBool}, {"json", "", kBool}, {"only", "", kMulti}, {"agents-only", "", kBool}, {"bin", "", kString}, {"status", "", kBool}}

// teardownSpecs is setup's without what only setup can mean.
var teardownSpecs = withoutSpec(setupSpecs, "agents-only")

func withoutSpec(l []spec, name string) []spec {
	var out []spec
	for _, s := range l {
		if s.long != name {
			out = append(out, s)
		}
	}
	return out
}

func (a *App) cmdSetup(in []string, isSetup bool) error {
	specs := setupSpecs
	if !isSetup {
		specs = teardownSpecs
	}
	p, err := parse(in, specs, false)
	if err != nil {
		return err
	}
	o, err := a.setupOptions(p)
	if err != nil {
		return err
	}
	if p.has("status") {
		st := setup.Status(o)
		if p.has("json") {
			return json.NewEncoder(a.Stdout).Encode(st)
		}
		for _, c := range setup.Components {
			a.printf("%-15s %s\n", c, st[c])
		}
		return nil
	}
	if !p.has("dry-run") {
		if err := a.guardSetup(isSetup); err != nil {
			return err
		}
	}
	if p.has("agents-only") {
		switch {
		case len(o.Only) > 0:
			return usagef("--agents-only and --only say two different things: give one")
		case terminalConnected(o):
			return errors.New(terminalAlready)
		}
		o.Skip = []string{"shell"}
	}
	var changes []setup.Change
	if isSetup {
		if f, err := a.load(); err == nil && !p.has("dry-run") {
			if err := a.ownChange(f, func() error {
				_, _, err := shims.Sync(config.ShimDir(), o.Bin, f.Commands())
				return err
			}); err != nil {
				return err
			}
		}
		if changes, err = setup.PlanSetup(o); err != nil && len(o.Only) == 0 {
			// One tool's settings file ocluso can't edit must not keep the rest from being connected.
			var left []string
			changes, left, err = a.planStartSetup(&o)
			for _, l := range left {
				a.eprintf("ocluso: %s\n", printable(l))
			}
		}
	} else {
		changes, err = setup.PlanTeardown(o)
	}
	if err != nil {
		return err
	}
	verb := map[bool]string{true: "setup", false: "teardown"}[isSetup]
	if p.has("json") {
		if err := json.NewEncoder(a.Stdout).Encode(map[string]any{"changes": changes, "dry_run": p.has("dry-run")}); err != nil {
			return err
		}
	} else {
		if len(changes) == 0 {
			if isSetup {
				if names := a.wantedNames(o); len(names) > 0 {
					a.printf("Nothing to change: ocluso is already set up for %s.\n", strings.Join(names, ", "))
				} else {
					a.printf("Nothing to change: no AI tool that ocluso connects was found here.\n")
				}
				if !p.has("dry-run") {
					return a.keepTerminalChoice(o, true)
				}
				a.sayTerminalLeftOut(o)
			} else {
				a.printf("Nothing to remove: no ocluso changes found.\n")
				a.noteWrappedMCP()
				a.noteConverted()
				a.noteLogins()
			}
			return nil
		}
		a.printSetupSummary(changes, isSetup)
		if !isSetup { // before the question, while there is a way back
			a.printf("\n")
			a.noteWrappedMCP()
			a.noteConverted()
			a.noteLogins()
		}
		if p.has("diff") {
			a.printSetupDiff(changes)
		}
		if p.has("dry-run") {
			a.printf("\nDry run: nothing was changed.")
			if !p.has("diff") {
				a.printf(" To see every line: ocluso %s --dry-run --diff", verb)
			}
			a.printf("\n")
		}
	}
	if p.has("dry-run") {
		return nil
	}
	if len(changes) == 0 { // --json: the words were left out above, the choice still counts
		if isSetup {
			return a.keepTerminalChoice(o, false)
		}
		return nil
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return fmt.Errorf("not applied: review it (ocluso %s --dry-run, add --diff for every line) and re-run with --yes", verb)
		}
		for asked := false; ; asked = true {
			// Offered where the list above shows the shell file beside an AI tool's.
			agentsOnly := isSetup && !p.has("only") && canLeaveTerminal(o, changes)
			options := "[y] yes   [d] show every changed line   [N] no"
			if asked || p.has("diff") {
				options = "[y] yes   [N] no"
			}
			if agentsOnly {
				options = strings.Replace(options, "[y] yes", "[y] yes   [a] yes, but leave my terminal as it is", 1)
			}
			ans := a.choose("\nApply?  " + options + ": ")
			if ans == "d" || ans == "diff" {
				a.printSetupDiff(changes)
				continue
			}
			if ans == "a" && agentsOnly {
				if changes, err = a.leaveTerminalOut(&o, changes); err != nil {
					return err
				}
				break
			}
			if ans != "y" && ans != "yes" {
				return errors.New("aborted; nothing changed")
			}
			break
		}
	}
	kept := rcscan.Backups(config.BackupDir())
	if err := a.ownChange(nil, func() error { return setup.Apply(o, changes, isSetup) }); err != nil {
		return err
	}
	if isSetup {
		noteVersion()
	}
	a.audit(audit.Entry{Event: verb, Via: "cli", Result: fmt.Sprintf("%d file(s) changed", len(changes))})
	say := !p.has("json")
	if isSetup {
		if say {
			a.printf("Done. Copies of the files as they were, with the keys ocluso recognised blanked out: %s\n", filepath.Join(config.Dir(), "backups"))
			if terminalLeft(o) {
				a.printf("Quit and reopen your AI apps to pick it up. Undo everything: ocluso teardown\n")
			} else {
				a.printf("Open a new terminal (or `exec $SHELL`), and quit and reopen your AI apps to pick it up. Undo everything: ocluso teardown\n")
			}
			if claudeHooksOff() {
				a.printf("Note: %s.\n", claudeHooksNote)
			}
		}
		return a.keepTerminalChoice(o, say)
	}
	if say {
		a.printf("Removed ocluso's shell/agent integration. Your tokens are still in the keychain.\n")
		left := rcscan.Backups(config.BackupDir())
		if n := len(kept) - len(left); n > 0 {
			a.printf("Deleted %s setup had kept of these files.\n", plural(n, "copy"))
		}
		if len(o.Only) == 0 && len(left) > 0 {
			a.printf("Still in %s: %s of files ocluso changed. One can be the only copy of a file that is gone, and can hold a key: look, then delete the folder.\n", tilde(config.BackupDir()), plural(len(left), "copy"))
		}
	}
	// Whoever disconnects the terminal alone wants ocluso for their AI agents
	// only: a plain `ocluso setup` must not put it back, and doctor must not
	// call it missing. With nothing else connected there is nothing to keep.
	if len(o.Only) > 0 && contains(o.Only, "shell") && anyAgentConnected(o) {
		if err := a.ownChange(nil, func() error { return setup.SetSkip(o, "shell", true) }); err != nil {
			return err
		}
		if say {
			a.terminalLeftWords(o)
		}
	}
	return nil
}

// terminalConnected reports whether ocluso's lines are in the shell file.
func terminalConnected(o setup.Options) bool {
	st := setup.Status(o)["shell"]
	return st == "set up" || strings.HasPrefix(st, "partial")
}

// canLeaveTerminal reports whether a setup that is about to be applied can
// be had for AI agents only: it would connect a terminal that isn't
// connected yet, and an AI tool as well.
func canLeaveTerminal(o setup.Options, changes []setup.Change) bool {
	if contains(o.Skip, "shell") || terminalConnected(o) {
		return false
	}
	sh, tool := false, false
	for _, c := range changes {
		sh, tool = sh || c.Component == "shell", tool || c.Component != "shell"
	}
	return sh && tool
}

// leaveTerminal takes the shell out of what o connects.
func leaveTerminal(o *setup.Options) {
	o.Skip = append(o.Skip, "shell")
	if len(o.Only) == 0 {
		return
	}
	var rest []string
	for _, c := range o.Only { // set by planStartSetup, when one tool could not be planned
		if c != "shell" {
			rest = append(rest, c)
		}
	}
	o.Only = rest
}

// terminalAlready answers --agents-only where the terminal is connected.
const terminalAlready = "your terminal is connected already, and setup takes nothing away. To have ocluso for your AI agents only: ocluso teardown --only shell"

// leaveTerminalOut is the answer "yes, but not my terminal" to a plan: it
// names the shell files that stay as they are and plans the rest again.
func (a *App) leaveTerminalOut(o *setup.Options, changes []setup.Change) ([]setup.Change, error) {
	var left []string
	for _, c := range changes {
		if c.Component == "shell" {
			left = append(left, c.Display)
		}
	}
	leaveTerminal(o)
	rest, err := setup.PlanSetup(*o)
	if err != nil {
		return nil, err
	}
	a.printf("Left out: %s\n", strings.Join(left, ", "))
	return rest, nil
}

// terminalLeft reports whether a setup with o leaves the user's terminal alone.
func terminalLeft(o setup.Options) bool { return !setup.Wanted(o)["shell"] }

// anyAgentConnected reports whether an AI tool is connected.
func anyAgentConnected(o setup.Options) bool {
	for c, st := range setup.Status(o) {
		if c != "shell" && (st == "set up" || strings.HasPrefix(st, "partial")) {
			return true
		}
	}
	return false
}

// keepTerminalChoice remembers what a setup that went through says about the
// user's terminal: left out (--agents-only, or that answer), or wanted again
// (--only shell). It then says where a left-out terminal stands.
func (a *App) keepTerminalChoice(o setup.Options, say bool) error {
	var err error
	switch {
	case contains(o.Skip, "shell"):
		err = a.ownChange(nil, func() error { return setup.SetSkip(o, "shell", true) })
	case contains(o.Only, "shell"):
		err = a.ownChange(nil, func() error { return setup.SetSkip(o, "shell", false) })
	}
	if err == nil && say {
		a.sayTerminalLeftOut(o)
	}
	return err
}

// sayTerminalLeftOut tells a user who left their terminal out what that
// means there, and the way back.
func (a *App) sayTerminalLeftOut(o setup.Options) {
	if !contains(o.Skip, "shell") && !setup.LeftOut(o, "shell") || contains(o.Only, "shell") {
		return
	}
	a.terminalLeftWords(o)
}

// terminalLeftWords says what a left-out terminal means, and the way back.
func (a *App) terminalLeftWords(o setup.Options) { a.printf("%s", terminalLeftText(o, nil)) }

// terminalLeftText is what a left-out terminal means, also for the AI tools
// that find ocluso's commands through the shell file: all but Claude Code,
// which puts them first itself. moved names the keys that `start` took out of
// the shell files just now: the terminal had those by itself until then.
func terminalLeftText(o setup.Options, moved []string) string {
	text := "Your terminal is left as it is: ocluso is not in your shell file. There, start what needs a key with: ocluso run -- COMMAND\n"
	if len(moved) > 0 {
		text = "Ocluso is not in your shell file, so your terminal no longer gets the keys it moved by itself. There, start what needs one with: ocluso run -- COMMAND\n"
		var held []string
		for _, n := range moved {
			if os.Getenv(n) != "" && !contains(held, n) {
				held = append(held, n)
			}
		}
		if len(held) > 0 {
			them := "them"
			if len(held) == 1 {
				them = "it"
			}
			text += "This terminal still holds " + plural(len(held), "key") + " until you close it. To drop " + them + " now, paste:\n\n  unset " + strings.Join(held, " ") + "\n\n"
		}
	}
	var through []string
	for _, t := range setup.Tools(o) {
		if setup.UsesShell(t.ID) && t.Status != "not_installed" {
			through = append(through, t.Name)
		}
	}
	if len(through) > 0 {
		verb := "finds"
		if len(through) > 1 {
			verb = "find"
		}
		text += fmt.Sprintf("%s %s ocluso's commands through your shell file, so there too a command gets its key with `ocluso run -- COMMAND` or ocluso's own tool. Claude Code needs no shell file for that.\n", andList(through), verb)
	}
	return text + "To connect it after all: ocluso setup --only shell\n"
}

// shownTool is a component's name in a sentence.
func shownTool(c string) string {
	if c == "shell" {
		return "your shell"
	}
	return setup.ToolNames[c]
}

func (a *App) wantedNames(o setup.Options) []string {
	var out []string
	want := setup.Wanted(o)
	for _, c := range setup.Components {
		if want[c] {
			out = append(out, shownTool(c))
		}
	}
	return out
}

// --- guard & hooks -----------------------------------------------------------

func (a *App) guardContext() agent.GuardContext {
	gc := agent.GuardContext{}
	if f, err := a.load(); err == nil {
		gc.ManagedEnv = f.AllEnvNames()
	}
	fs := rcscan.Scan(config.Home())
	gc.RCExported = rcscan.Names(fs)
	gc.RCFiles = rcscan.FilesWithFindings(fs)
	gc.ClipboardHot = clip.Hot(config.ClipboardMarker(), a.Now())
	return gc
}

func (a *App) cmdGuard(in []string) error {
	p, err := parse(in, []spec{{"path", "", kString}, {"json", "", kBool}}, true)
	if err != nil {
		return err
	}
	gc := a.guardContext()
	var d agent.Decision
	if p.has("path") {
		a.decoyInTool("Read", []string{p.str("path")}, "", "", "guard")
		d = agent.EvaluatePath(p.str("path"), gc)
	} else {
		cmd := strings.Join(append(p.pos, p.after...), " ")
		if cmd == "" {
			return usagef("usage: ocluso guard -- 'shell command'  |  ocluso guard --path FILE")
		}
		if d = a.decoyDeny(cmd, ""); !d.Deny {
			d = agent.Evaluate(cmd, gc)
		}
	}
	if p.has("json") {
		json.NewEncoder(a.Stdout).Encode(d)
	} else if d.Deny {
		a.printf("DENY (%s)\n%s\n", d.Rule, d.Reason)
	} else {
		a.printf("allow\n")
	}
	if d.Deny {
		return exitError{exitErr, ""}
	}
	return nil
}

func (a *App) cmdHook(in []string) error {
	if len(in) != 1 {
		return usagef("usage: ocluso hook claude-pre-tool-use|claude-session-start|codex-pre-tool-use|codex-session-start|cursor-before-shell")
	}
	// Only agents run hooks, whatever the environment says.
	for prefix, name := range hookAgents {
		if strings.HasPrefix(in[0], prefix) && !a.Agent {
			a.Agent, a.AgentName = true, name
		}
	}
	if strings.HasSuffix(in[0], "-session-start") || strings.HasSuffix(in[0], "-pre-tool-use") || strings.Contains(in[0], "-before-") {
		a.healShims() // before the agent's command runs
	}
	raw, _ := io.ReadAll(io.LimitReader(a.Stdin, 4<<20))
	var input map[string]any
	_ = json.Unmarshal(raw, &input)
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	a.session = audit.PlainID(firstNonEmpty(str(input, "session_id"), str(input, "conversation_id")))
	switch in[0] {
	case "claude-pre-tool-use", "codex-pre-tool-use": // Codex uses the same tool names and JSON
		actor := map[bool]string{true: "codex", false: "claude-code"}[in[0] == "codex-pre-tool-use"]
		toolInput, _ := input["tool_input"].(map[string]any)
		gc := a.guardContext()
		var d agent.Decision
		cwd := str(input, "cwd")
		switch str(input, "tool_name") {
		case "Bash":
			if d = a.decoyDeny(str(toolInput, "command"), cwd); !d.Deny {
				d = agent.Evaluate(str(toolInput, "command"), gc)
			}
		case "Read":
			a.decoyInTool("Read", []string{str(toolInput, "file_path")}, "", cwd, "hook")
			d = agent.EvaluatePath(str(toolInput, "file_path"), gc)
		case "Grep", "Glob":
			a.decoyInTool(str(input, "tool_name"), []string{str(toolInput, "path")}, str(toolInput, "pattern"), cwd, "hook")
			d = agent.EvaluatePath(str(toolInput, "path"), gc)
		case "Write", "Edit", "MultiEdit", "NotebookEdit":
			d = evaluateWrite(firstNonEmpty(str(toolInput, "file_path"), str(toolInput, "notebook_path")), str(input, "cwd"), toolInput)
		}
		if d.Deny {
			cmd := str(toolInput, "command")
			if cmd == "" {
				cmd = str(input, "tool_name") + " " + firstNonEmpty(str(toolInput, "file_path"), str(toolInput, "path"))
			}
			a.audit(audit.Entry{Event: "denied", Via: "hook", Actor: firstNonEmpty(a.AgentName, actor), Command: cmd,
				Cwd: str(input, "cwd"), Result: "guard: " + d.Rule})
			return json.NewEncoder(a.Stdout).Encode(map[string]any{
				"hookSpecificOutput": map[string]any{
					"hookEventName":            "PreToolUse",
					"permissionDecision":       "deny",
					"permissionDecisionReason": d.Reason,
				},
			})
		}
		return nil
	case "claude-session-start":
		a.conversationStarted(firstNonEmpty(str(input, "cwd"), a.workDir()))
		a.lockdownSweep(firstNonEmpty(str(input, "cwd"), a.workDir()), "claude-code") // the hook runs outside the sandbox
		if envFile := os.Getenv("CLAUDE_ENV_FILE"); envFile != "" {
			if fh, err := os.OpenFile(envFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				fmt.Fprintf(fh, "export PATH=%s:\"$PATH\"\nexport OCLUSO_AGENT=claude-code\n", shellQuote(config.ShimDir()))
				fh.Close()
			}
		}
		a.printf("%s", a.agentBriefing())
		return nil
	case "codex-session-start":
		a.conversationStarted(firstNonEmpty(str(input, "cwd"), a.workDir()))
		a.lockdownSweep(firstNonEmpty(str(input, "cwd"), a.workDir()), "codex")
		return json.NewEncoder(a.Stdout).Encode(map[string]any{
			"hookSpecificOutput": map[string]any{"hookEventName": "SessionStart", "additionalContext": a.agentBriefing()},
		})
	case "cursor-before-shell":
		d := a.decoyDeny(str(input, "command"), str(input, "cwd"))
		if !d.Deny {
			d = agent.Evaluate(str(input, "command"), a.guardContext())
		}
		out := map[string]any{"continue": true, "permission": "allow"}
		if d.Deny {
			a.audit(audit.Entry{Event: "denied", Via: "hook", Actor: "cursor", Command: str(input, "command"), Cwd: str(input, "cwd"), Result: "guard: " + d.Rule})
			out = map[string]any{"continue": true, "permission": "deny", "userMessage": "ocluso blocked a command that would read a token value (" + d.Rule + ").", "agentMessage": d.Reason}
		}
		return json.NewEncoder(a.Stdout).Encode(out)
	}
	return a.moreHooks(in[0], input)
}

type agentDecision = agent.Decision

func (a *App) evaluate(command string) agent.Decision {
	if strings.TrimSpace(command) == "" {
		return agent.Decision{}
	}
	if d := a.decoyDeny(command, ""); d.Deny {
		return d
	}
	return agent.Evaluate(command, a.guardContext())
}

// judgeGemini applies the guard to Gemini CLI's tools.
func (a *App) judgeGemini(tool string, in map[string]any, cwd string) (agent.Decision, string) {
	str := func(k string) string { s, _ := in[k].(string); return s }
	switch tool {
	case "run_shell_command":
		return a.evaluate(str("command")), str("command")
	case "write_file", "replace":
		if all, _ := in["allow_multiple"].(bool); all {
			in["replace_all"] = true
		}
		return evaluateWrite(str("file_path"), cwd, in), tool + " " + str("file_path")
	}
	paths := []string{str("file_path"), str("dir_path")}
	many, _ := in["include"].([]any)
	for _, p := range many {
		s, _ := p.(string)
		paths = append(paths, s)
	}
	a.decoyInTool(tool, paths, firstNonEmpty(str("pattern"), str("query")), cwd, "hook")
	gc := a.guardContext()
	for _, p := range paths {
		if d := agent.EvaluatePath(p, gc); p != "" && d.Deny {
			return d, tool + " " + p
		}
	}
	return agent.Decision{}, ""
}

// evaluateWrite judges a Write or Edit by the file it would leave behind.
func evaluateWrite(path, cwd string, in map[string]any) agent.Decision {
	if strings.HasPrefix(path, "~/") {
		path = filepath.Join(config.Home(), path[2:])
	} else if path != "" && !filepath.IsAbs(path) {
		path = filepath.Join(cwd, path)
	}
	real := path // a link may lead into ocluso's folder
	if r, err := filepath.EvalSymlinks(path); err == nil {
		real = r
	} else if r, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		real = filepath.Join(r, filepath.Base(path))
	}
	dir, _ := filepath.EvalSymlinks(config.Dir())
	for _, p := range []string{path, real} {
		if d := agent.EvaluateWritePath(p, config.Dir(), dir); d.Deny {
			return d
		}
	}
	base, parent := filepath.Base(path), filepath.Base(filepath.Dir(path))
	if !(parent == ".claude" && (base == "settings.json" || base == "settings.local.json") || base == "hooks.json" && (parent == ".codex" || parent == ".cursor") ||
		base == "settings.json" && parent == ".gemini" || base == "ocluso.json" && parent == "hooks" || base == "config.json" && (parent == "devin" || parent == ".junie")) {
		return agent.Decision{}
	}
	b, _ := os.ReadFile(path)
	after := string(b)
	if c, ok := in["content"].(string); ok {
		after = c
	}
	edits, _ := in["edits"].([]any)
	for _, e := range append([]any{in}, edits...) {
		m, _ := e.(map[string]any)
		from, _ := m["old_string"].(string)
		to, _ := m["new_string"].(string)
		n := 1
		if all, _ := m["replace_all"].(bool); all {
			n = -1
		}
		if from != "" {
			after = strings.Replace(after, from, to, n)
		} else if to != "" && after == "" {
			after = to
		}
	}
	return agent.EvaluateSettings(string(b), after)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// agentBriefing is injected into agent sessions: names and usage, never values.
func (a *App) agentBriefing() string {
	f, err := a.load()
	if err != nil || len(f.Tokens) == 0 {
		return "ocluso is installed (API tokens live in the OS keychain). No tokens are stored yet.\n"
	}
	var b strings.Builder
	b.WriteString("ocluso: API tokens are available to commands without exposing values. Available tokens (names only):\n")
	for _, t := range f.Tokens {
		line := fmt.Sprintf("  - %s (as $%s)", t.Name, strings.ReplaceAll(t.EnvSummary(), ", ", ", $"))
		if len(t.Commands) > 0 {
			line += " auto-injected into: " + strings.Join(t.Commands, ", ")
		}
		if t.AgentDenied && len(t.AgentsAllowed) == 0 {
			line += " [OFF-LIMITS to agents: ask the user]"
		} else if why := a.barred(t); why != "" {
			line += " [" + why + ": ask the user]"
		} else if a.needsApproval(t.Name) {
			line += " [a person at the company must approve each use; the command waits up to 5 minutes for that]"
		}
		r := health.Evaluate(t, a.Now(), f.EffectiveWarnDays(t))
		if r.Level != health.OK {
			line += " [" + r.Status + "]"
		}
		b.WriteString(line + "\n")
	}
	for _, c := range usesIn(f, ".") {
		b.WriteString("In this folder " + c.from + " is the token " + c.to + " (the user's choice; applied automatically).\n")
	}
	if gate, _ := a.lookupProject("."); gate.proj != nil {
		if gate.blocked() {
			b.WriteString("This repo's " + project.FileName + " requests: " + requestedForAgent(f, gate.proj.TokenNames()) + ". The user has NOT approved it on this machine, so these are not injected. " +
				"Ask the user to run `ocluso trust` here (you cannot), or pass tokens explicitly with -t.\n")
		} else {
			b.WriteString("This repo's " + project.FileName + " declares: " + strings.Join(gate.proj.TokenNames(), ", ") + "\n")
		}
	}
	b.WriteString(a.envBriefing(f))
	b.WriteString("Run commands normally (shims inject tokens) or `ocluso run -t NAME -- <cmd>`. Never try to print or read a value.\n")
	return b.String()
}

// printSetupSummary lists the files a setup or teardown would touch, one
// line each: what happens, where, what ocluso keeps there, and how much.
func (a *App) printSetupSummary(changes []setup.Change, isSetup bool) {
	verb := map[bool]string{true: "setup", false: "teardown"}[isSetup]
	files := "files"
	if len(changes) == 1 {
		files = "file"
	}
	a.printf("ocluso %s will change %d %s:\n\n", verb, len(changes), files)
	wPath, wWhat := 0, 0
	for _, c := range changes {
		wPath, wWhat = max(wPath, len(c.Display)), max(wWhat, len(c.What))
	}
	word := map[string]string{"create": "create", "modify": "edit", "delete": "delete", "restore": "restore"}
	for _, c := range changes {
		count := ""
		if c.Added > 0 {
			count = fmt.Sprintf("+%d", c.Added)
		}
		if c.Removed > 0 {
			count = strings.TrimSpace(count + fmt.Sprintf(" -%d", c.Removed))
		}
		a.printf("  %-7s  %-*s  %-*s  %s\n", firstNonEmpty(word[c.Action], c.Action), wPath, c.Display, wWhat, c.What, count)
		if c.Note != "" {
			a.printf("           note: %s\n", c.Note)
		}
	}
	if isSetup {
		a.printf("\nOnly ocluso's own lines are added or changed; the rest of each file stays as it is.\nBackups are kept, and `ocluso teardown` undoes all of it.\n")
	} else {
		a.printf("\nOnly what `ocluso setup` added is removed, and then the copies it kept of these files. Your tokens stay in the keychain.\n")
	}
}

// printSetupDiff prints every changed line as a unified diff per file.
func (a *App) printSetupDiff(changes []setup.Change) {
	a.printf("\n")
	for _, c := range changes {
		a.printf("# [%s] %s %s\n", c.Component, c.Action, c.Path)
		if c.Note != "" {
			a.printf("# note: %s\n", c.Note)
		}
		a.printf("%s\n", c.Diff)
	}
}

// choose asks a question on the terminal and returns the lower-cased answer.
func (a *App) choose(q string) string {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return ""
	}
	defer tty.Close()
	fmt.Fprint(tty, q)
	line, _ := bufio.NewReader(tty).ReadString('\n')
	return strings.ToLower(strings.TrimSpace(line))
}

// --- rc scan -------------------------------------------------------------------

func (a *App) cmdScanRC(in []string) error {
	// --no-compare reads no stored values (so 1Password never prompts).
	p, err := parse(in, []spec{{"json", "", kBool}, {"no-compare", "", kBool}}, false)
	if err != nil {
		return err
	}
	compare := !p.has("no-compare")
	fs := rcscan.Scan(config.Home())
	type view struct {
		rcscan.Finding
		StoredAs string `json:"stored_as,omitempty"`
		Match    string `json:"match,omitempty"` // same | replaced | different | not-stored | unknown (--no-compare)
		// ReplacedAt is when the value on this line was rotated out (match "replaced").
		ReplacedAt *time.Time `json:"replaced_at,omitempty"`
	}
	var views []view
	f, _ := a.load()
	if !a.stdinTTY() {
		defer a.background()()
	}
	kr, _ := a.keyring()
	stored := map[string]string{}
	if compare && f != nil && kr != nil && len(fs) > 0 {
		for _, t := range f.Tokens {
			if v, err := kr.Get(t.Name); err == nil {
				stored[t.Name] = v
			}
		}
	}
	for _, x := range fs {
		v := view{Finding: x, Match: "not-stored"}
		if f != nil {
			if t := f.ByEnv(x.Name); t != nil {
				v.StoredAs, v.Match = t.Name, "different"
				if _, read := stored[t.Name]; !read {
					v.Match = "unknown"
				}
				if x.Value != "" && stored[t.Name] == x.Value {
					v.Match = "same"
				}
			}
			if v.Match != "same" && x.Value != "" {
				for n, sv := range stored {
					if sv == x.Value {
						v.StoredAs, v.Match = n, "same"
					}
				}
			}
		}
		if f != nil && v.Match != "same" && x.Value != "" {
			if t, at := f.Retired(x.Value); t != nil {
				v.StoredAs, v.Match, v.ReplacedAt = t.Name, "replaced", &at
			}
		}
		views = append(views, v)
	}
	if p.has("json") {
		if views == nil {
			views = []view{}
		}
		json.NewEncoder(a.Stdout).Encode(map[string]any{"findings": views})
	} else if len(views) == 0 {
		a.printf("No tokens exported in shell startup files. 👍\n")
	} else {
		a.printf("Tokens exported in shell startup files leak into EVERY process you start, including AI agents:\n\n")
		for _, v := range views {
			a.printf("  %s:%d  %s  (%s: %s)\n", v.File, v.Line, v.Name, v.Kind, v.Reason)
			switch v.Match {
			case "replaced":
				a.printf("      OLD value of %s, replaced on %s -> safe to remove if nothing needs it: ocluso cleanup %s:%d\n", v.StoredAs, v.ReplacedAt.Local().Format("2 Jan 2006"), v.File, v.Line)
			case "same":
				a.printf("      already stored in ocluso as %s -> delete this line yourself\n", v.StoredAs)
			case "unknown":
				a.printf("      ocluso has %s for this variable -> check it is current, then delete this line\n", v.StoredAs)
			case "different":
				a.printf("      ocluso has %s with a DIFFERENT value -> check which is current, then delete this line\n", v.StoredAs)
			default:
				a.printf("      move it: ocluso add %s --from-rc %s:%d   then delete this line\n", v.Name, v.File, v.Line)
			}
		}
		a.printf("\nocluso does not edit these files for you.\n")
	}
	if len(views) > 0 {
		return exitError{exitErr, ""}
	}
	return nil
}

// --- project -------------------------------------------------------------------

func (a *App) cmdProject(in []string) error {
	if len(in) == 0 {
		return usagef("usage: ocluso project init [KEY...] [--commands tofu,terraform] [--agents-md] | check | show")
	}
	switch in[0] {
	case "init":
		p, err := parse(in[1:], []spec{{"commands", "", kMulti}, {"force", "f", kBool}, {"agents-md", "", kBool}, {"json", "", kBool}}, false)
		if err != nil {
			return err
		}
		if p.has("json") {
			return a.projectInitJSON()
		}
		if err := refuseKeyName(p.pos...); err != nil {
			return err
		}
		abs, err := filepath.Abs(project.FileName)
		if err != nil {
			return err
		}
		if fi, err := os.Lstat(project.FileName); err == nil {
			if !fi.Mode().IsRegular() {
				return fmt.Errorf("%s exists and is not a regular file (a symlink?); remove it first", project.FileName)
			}
			if !p.has("force") {
				return fmt.Errorf("%s already exists (use --force to overwrite)", project.FileName)
			}
		}
		f, err := a.load()
		if err != nil {
			return err
		}
		names := p.pos
		if len(names) == 0 {
			if names, err = a.chooseProjectKeys(f, filepath.Dir(abs)); err != nil {
				return err
			}
		}
		// What gets approved is exactly what was typed here, never what a
		// re-read of the file returns.
		written := &project.Project{Path: abs, Tokens: names, Commands: p.multi("commands"), Env: map[string]string{}}
		if err := written.Validate(); err != nil {
			return err
		}
		if err := notAKey(f, names); err != nil {
			return err
		}
		if !p.has("commands") && a.atTerminal() {
			if written.Commands, err = a.chooseProjectCommands(filepath.Dir(abs)); err != nil {
				return err
			}
		}
		if err := writeFileNoFollow(project.FileName, []byte(project.Render(written.Tokens, written.Commands))); err != nil {
			return err
		}
		a.printf("Wrote %s (names only, safe to commit). It asks for %s.\n", project.FileName, displayNames(names))
		if a.Agent || !a.atTerminal() {
			a.printNotStored(f, names)
		}
		if p.has("agents-md") {
			if err := a.writeAgentsMD(written.Tokens); err != nil {
				return err
			}
		}
		if err := a.trustWritten(written); err != nil || a.Agent {
			return err
		}
		defer a.offerProjectDecoy(filepath.Dir(abs))
		return a.finishInit(written)
	case "show", "check":
		gate, err := a.lookupProject(".")
		if err != nil {
			return err
		}
		proj := gate.proj
		if dir, ok := projectDir(); ok && in[0] == "check" {
			if f, err := a.load(); err == nil {
				defer a.printMissing(f, dir)
			}
		}
		if proj == nil {
			return fmt.Errorf("no %s found in this directory or its parents", project.FileName)
		}
		f, err := a.load()
		if err != nil {
			return err
		}
		a.printf("%s\n", project.Printable(proj.Path))
		a.printf("  %s\n", trustLine(gate))
		if len(proj.Commands) > 0 {
			a.printf("  auto-inject for: %s\n", strings.Join(proj.Commands, ", "))
		}
		worst := health.OK
		if l := unlinkedCommands(f, proj.Commands); len(l) > 0 && !gate.blocked() {
			a.printf("  %s won't get them by %s. Fix: ocluso shims add %s\n", strings.Join(l, ", "), map[bool]string{true: "itself", false: "themselves"}[len(l) == 1], strings.Join(l, " "))
			worst = health.Warning
		}
		if gate.blocked() {
			worst = health.Warning // present and healthy is not enough: it will not be injected
		}
		if !a.stdinTTY() {
			defer a.background()()
		}
		kr, _ := a.keyring()
		for _, n := range proj.TokenNames() {
			t := f.Get(n)
			if contains(gate.open, n) {
				a.printf("  %-24s NOT SET UP  (finish with: ocluso trust)\n", n)
				worst = health.Critical
				continue
			}
			if u := f.Get(gate.uses[n]); u != nil {
				t = u
			}
			if t == nil {
				if fix := wrongName(f, []string{n}); fix != "" {
					a.printf("  %-24s MISSING  %s\n", n, fix)
				} else {
					a.printf("  %-24s MISSING  (add it: ocluso add %s)\n", n, n)
				}
				worst = health.Critical
				continue
			}
			if in[0] == "check" && kr != nil {
				if t.AWSProfile != "" || t.From != "" {
					// nothing stored here
				} else if _, err := kr.Get(t.Name); err != nil && !notNow(err) {
					a.printf("  %-24s MISSING VALUE in keychain (%v)\n", n, err)
					worst = health.Critical
					continue
				}
			}
			r := health.Evaluate(t, a.Now(), f.EffectiveWarnDays(t))
			worst = health.Worst(worst, r.Level)
			a.printf("  %-24s %s  $%s\n", n, healthLabel(r), strings.ReplaceAll(t.EnvSummary(), ", ", ", $"))
		}
		for env, tok := range proj.Env {
			a.printf("  alias $%s -> %s\n", env, tok)
		}
		if in[0] == "check" && worst != health.OK {
			return exitError{int(worst), ""}
		}
		return nil
	}
	return usagef("unknown project subcommand %q", in[0])
}

// writeFileNoFollow replaces path with data without writing through a
// symlink: the data goes to a new file that is renamed over path.
func writeFileNoFollow(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ocluso-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// trustWritten approves a declaration the user has just written with
// `project init`: they typed its contents, so there is nothing to review.
// An agent's file is left for the user to approve.
func (a *App) trustWritten(proj *project.Project) error {
	if a.Agent {
		a.printf("Not trusted yet: ask the user to run `ocluso trust` here before its tokens are injected.\n")
		return nil
	}
	if err := project.UpdateTrust(config.TrustedProjects(), func(tr *project.Trust) error {
		tr.Allow(proj, a.Now())
		return nil
	}); err != nil {
		a.eprintf("ocluso: warning: the file was written but could not be marked trusted (%v).\n  Fix or delete %s, then run `ocluso trust` here.\n", err, config.TrustedProjects())
		return nil
	}
	a.audit(audit.Entry{Event: "trust", Via: "cli", Tokens: proj.TokenNames(), Cwd: filepath.Dir(proj.Path),
		Result: "trusted " + project.FileName + " written by project init"})
	a.printf("Trusted on this machine.\n")
	return nil
}

// --- shims -------------------------------------------------------------------

func (a *App) cmdShims(in []string) error {
	if len(in) == 0 {
		in = []string{"list"}
	}
	bin, err := selfPath()
	if err != nil {
		return err
	}
	switch in[0] {
	case "list":
		f, err := a.load()
		if err != nil {
			return err
		}
		a.printf("shim dir: %s\n", config.ShimDir())
		for _, c := range shims.List(config.ShimDir()) {
			var by []string
			for _, t := range f.Tokens {
				if c == dockerHelper && strings.HasPrefix(t.Login, loginDocker+":") {
					by = append(by, t.Name)
				}
				for _, x := range t.Commands {
					if x == c {
						by = append(by, t.Name)
					}
				}
			}
			without := ""
			if keyOptional(f, c) {
				without = "   (key optional)"
			}
			a.printf("  %-14s %s%s\n", c, firstNonEmpty(strings.Join(by, ", "), "(project tokens only)"), without)
		}
		if !strings.Contains(":"+os.Getenv("PATH")+":", ":"+config.ShimDir()+":") {
			a.printf("note: the shim dir is not on your PATH; run `ocluso setup` (or use `ocluso run`).\n")
		}
		return nil
	case "sync":
		f, err := a.load()
		if err != nil {
			return err
		}
		var added, removed []string
		if err := a.ownChange(f, func() (err error) {
			added, removed, err = shims.Sync(config.ShimDir(), bin, f.Commands())
			return err
		}); err != nil {
			return err
		}
		a.printf("shims synced (added: %v, removed: %v)\n", added, removed)
		return nil
	case "add", "rm":
		if err := a.refuseOrLoosen(in[0] == "rm", "changing shims"); err != nil {
			return err
		}
		if len(in) < 2 {
			return usagef("usage: ocluso shims %s CMD...", in[0])
		}
		return a.update(func(f *store.File) error {
			set := map[string]bool{}
			for _, c := range f.Settings.ExtraShims {
				set[c] = true
			}
			for _, c := range in[1:] {
				if !store.ValidCommandName(c) {
					return usagef("invalid command name %q", c)
				}
				set[c] = in[0] == "add"
			}
			f.Settings.ExtraShims = nil
			for c, ok := range set {
				if ok {
					f.Settings.ExtraShims = append(f.Settings.ExtraShims, c)
				}
			}
			sort.Strings(f.Settings.ExtraShims)
			return a.ownChange(f, func() error {
				_, _, err := shims.Sync(config.ShimDir(), bin, f.Commands())
				return err
			})
		})
	case "optional", "required":
		return a.cmdShimsOptional(in[0] == "optional", in[1:])
	}
	return usagef("unknown shims subcommand %q", in[0])
}

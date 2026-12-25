package cli

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/rcscan"
	"github.com/ocluso/ocluso/internal/setup"
)

// cmdMCPAdd connects one AI app. `setup` already connects those it knows;
// this is for doing one of them, or any other app that takes MCP servers.
func (a *App) cmdMCPAdd(in []string) error {
	p, err := parse(in, []spec{{"file", "", kString}, {"yes", "y", kBool}, {"dry-run", "n", kBool}, {"diff", "d", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 1 || len(p.pos) == 1 && p.has("file") {
		return usagef("usage: ocluso mcp add [TOOL | --file FILE] [--dry-run] [--yes]")
	}
	none, _ := parse(nil, setupSpecs, false)
	o, err := a.setupOptions(none)
	if err != nil {
		return err
	}
	if len(p.pos) == 1 {
		id := toolID(p.pos[0])
		if id == "" {
			a.howToConnect(o, "ocluso doesn't know "+printable(p.pos[0])+".")
			return nil
		}
		if !setup.Detected(o)[id] {
			return fmt.Errorf("%s was not found on this computer. Open it once, then run this again", setup.ToolNames[id])
		}
		args := []string{"--only", id}
		for _, f := range []string{"yes", "dry-run", "diff"} {
			if p.has(f) {
				args = append(args, "--"+f)
			}
		}
		return a.cmdSetup(args, true)
	}
	if !p.has("file") {
		a.howToConnect(o, "")
		return nil
	}
	if !p.has("dry-run") {
		if err := a.refuseAgent("changing an app's MCP settings"); err != nil {
			return err
		}
	}
	path, err := filepath.Abs(p.str("file"))
	if err != nil {
		return err
	}
	changes, err := setup.PlanMCPFile(o, path)
	if err != nil {
		return fmt.Errorf("%w. Paste this inside \"mcpServers\" yourself:\n  %s", err, setup.MCPSnippet(o.Bin))
	}
	if len(changes) == 0 {
		es, _ := setup.ListMCP(setup.MCPConfig{Path: path})
		ours := false
		for _, e := range es {
			ours = ours || setup.IsOclusoMCP(e)
		}
		if !ours {
			return fmt.Errorf("%s already has another server called ocluso; nothing was changed. Take it out, then run this again", printable(tilde(path)))
		}
		a.printf("Nothing to change: ocluso is already in %s.\n", printable(tilde(path)))
		return nil
	}
	a.printSetupSummary(changes, true)
	if rcscan.InGitRepo(path) {
		a.printf("This file is in a git repository: teammates would get a path that may not exist on their computer.\n")
	}
	if p.has("diff") {
		a.printSetupDiff(changes)
	}
	if p.has("dry-run") {
		a.printf("\nDry run: nothing was changed.\n")
		return nil
	}
	if !p.has("yes") {
		if !a.stdinTTY() {
			return errors.New("nothing changed: review it with --dry-run, then run it again with --yes")
		}
		if !a.confirm("\nAdd it?") {
			return errors.New("aborted; nothing changed")
		}
	}
	if err := setup.Apply(o, changes, true); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "setup", Via: "cli", Result: "added ocluso to " + path})
	a.printf("Done. Quit and reopen the app. Undo: ocluso teardown --only mcp\n")
	return nil
}

func toolID(s string) string {
	s = strings.ToLower(strings.NewReplacer(" ", "-", "_", "-").Replace(strings.TrimSpace(s)))
	if id := map[string]string{"claude-code": "claude", "vs-code": "vscode", "code": "vscode", "copilot": "vscode", "gemini-cli": "gemini", "devin": "windsurf", "junie": "jetbrains", "jetbrains-junie": "jetbrains"}[s]; id != "" {
		return id
	}
	if s != "shell" && setup.ToolNames[s] != "" {
		return s
	}
	return ""
}

func (a *App) howToConnect(o setup.Options, first string) {
	if first != "" {
		a.printf("%s\n\n", first)
	}
	a.printf("`ocluso setup` connects Claude Code, Codex, Cursor, Claude Desktop, Gemini CLI, Windsurf, VS Code, opencode, JetBrains (Junie), Zed, Cline, Amp and goose.\n\n"+
		"Any other app that takes MCP servers:\n"+
		"  ocluso mcp add --file SETTINGS.json\n\n"+
		"Or paste this inside \"mcpServers\" in its settings:\n  %s\n\n"+
		"Or, if it asks for a command:\n  %s mcp\n", setup.MCPSnippet(o.Bin), quoteIfNeeded(o.Bin))
}

func quoteIfNeeded(s string) string {
	if simpleArg.MatchString(s) {
		return s
	}
	return shellQuote(s)
}

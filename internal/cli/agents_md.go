package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/ocluso/ocluso/internal/dialog"
	"github.com/ocluso/ocluso/internal/setup"
	"github.com/ocluso/ocluso/internal/store"
)

// writeAgentsMD tells every agent working in this repo which tokens it needs.
// names come from the command line, never from a file in the repo. AGENTS.md
// is created if missing; CLAUDE.md is updated only if it exists.
func (a *App) writeAgentsMD(names []string) error {
	f, err := a.load()
	if err != nil {
		return err
	}
	list := make([]string, len(names))
	for i, n := range names {
		env := "$" + store.DefaultEnvName(n)
		if t := f.Get(n); t != nil {
			env = "$" + strings.Join(t.Env, ", $")
		}
		list[i] = n + " (" + env + ")"
	}
	body := "## API tokens\n\nThis repo needs these API tokens: " + strings.Join(list, ", ") + ". Names only; see `.ocluso.toml`.\n\n" +
		"- On a machine with ocluso, run commands normally or as `ocluso run -- <command>`. If nothing is injected, ask the user to run `ocluso trust`.\n" +
		"- In CI and cloud agents, the platform provides them as the environment variables shown above.\n" +
		"- Use them; never print, log or commit a value."
	for _, file := range []string{"AGENTS.md", "CLAUDE.md"} {
		fi, err := os.Lstat(file)
		missing := errors.Is(err, os.ErrNotExist)
		switch {
		case missing && file == "CLAUDE.md":
			continue
		case err != nil && !missing:
			return err
		case err == nil && !fi.Mode().IsRegular(): // often CLAUDE.md -> AGENTS.md
			a.printf("Skipped %s: not a regular file.\n", file)
			continue
		}
		mode := os.FileMode(0o644)
		var content []byte
		if !missing {
			if content, err = os.ReadFile(file); err != nil {
				return err
			}
			mode = fi.Mode().Perm()
		}
		if file == "CLAUDE.md" && strings.Contains(string(content), "@AGENTS.md") {
			continue // it already includes AGENTS.md
		}
		updated, err := setup.UpsertProjectBlock(string(content), body)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		if err := writeFileNoFollow(file, []byte(updated)); err != nil {
			return err
		}
		if err := os.Chmod(file, mode); err != nil {
			return err
		}
		a.printf("Wrote an ocluso section to %s.\n", file)
	}
	return nil
}

// identify records what an MCP client calls itself. Only a client that setup
// did not configure takes its name from this, with an mcp: prefix so it can't
// pass for a known agent.
func (a *App) identify(name, title, version string) {
	label := strings.TrimSpace(firstNonEmpty(title, name))
	if label == "" {
		return
	}
	a.Client = clientLabel(strings.TrimSpace(label + " " + version))
	if a.AgentName != unknownClient {
		return
	}
	slug := strings.Trim(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(firstNonEmpty(name, title))), "-")
	if len(slug) > 40 {
		slug = strings.Trim(slug[:40], "-")
	}
	if slug != "" {
		a.AgentName = "mcp:" + slug
	}
}

const unknownClient = "mcp-client"

// clientLabel makes a self-reported name safe to show and log.
func clientLabel(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Quotation_Mark, r) {
			return -1
		}
		return r
	}, dialog.Clean(s, 60))
}

// agentLabel names the current agent in a dialog.
func (a *App) agentLabel() string {
	if strings.HasPrefix(a.AgentName, "mcp:") && a.Client != "" {
		return "calling itself \u201c" + a.Client + "\u201d"
	}
	return clientLabel(a.AgentName)
}
